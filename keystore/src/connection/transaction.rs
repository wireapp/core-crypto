//! This module manages the lifecycle of keystore transactions.
//!
//! The keystore holds the transaction lock for the life of the SQLite transaction. Writes run on the
//! database's connection as they are issued, locking it only for that long. The keystore's [`Transaction`] wrapper can
//! be shared across async tasks, which requires `Send` and `Sync`.

use std::{ops::Deref, sync::Arc};

use parking_lot::MutexGuard;
use rusqlite::Connection;

use crate::{
    CryptoKeystoreError, CryptoKeystoreResult, Database, Transaction, UniqueArc,
    transaction::{TransactionConnection, TransactionUse},
    unique_arc::UniqueWeak,
};

/// A connection to the database: reached through a transaction or directly.
#[derive(derive_more::From)]
pub(crate) enum ConnectionGuard<'a> {
    Transaction(TransactionConnection<'a>),
    Database(MutexGuard<'a, Connection>),
    Borrowed(&'a Connection),
}

impl Deref for ConnectionGuard<'_> {
    type Target = Connection;

    fn deref(&self) -> &Self::Target {
        match self {
            ConnectionGuard::Transaction(transaction_connection) => transaction_connection.deref(),
            ConnectionGuard::Database(mutex_guard) => mutex_guard.deref(),
            ConnectionGuard::Borrowed(connection) => connection,
        }
    }
}

/// These impls control the keystore transaction lifecycle.
impl Database {
    /// Waits for the current transaction to be committed or rolled back, then starts a new one.
    ///
    /// With the `cross-process-lock` feature enabled, this also waits on transactions running
    /// against the same database in other processes.
    pub async fn new_transaction(self: &Arc<Self>) -> CryptoKeystoreResult<UniqueArc<Transaction>> {
        let lock_guard = self.transaction_lock.acquire().await?;
        Transaction::new(lock_guard, self.clone()).await
    }

    /// Start a new transaction if no other transaction is currently in progress.
    ///
    /// If a transaction is currently in progress, this will produce a `TransactionInProgress` error.
    /// With the `cross-process-lock` feature enabled, a transaction in progress in another process
    /// counts too.
    pub async fn try_new_immediate_transaction(self: &Arc<Self>) -> CryptoKeystoreResult<UniqueArc<Transaction>> {
        let lock_guard = self
            .transaction_lock
            .try_acquire()?
            .ok_or(CryptoKeystoreError::TransactionInProgress)?;
        Transaction::new(lock_guard, self.clone()).await
    }

    /// Do an operation on a new keystore transaction on this database.
    ///
    /// This is a convenience method abstracting over the transaction lifecycle;
    /// it creates a new transaction (including waiting for any existing transaction to finish),
    /// then performs its operation.
    ///
    /// If the operation succeeds, the transaction is committed.
    /// Otherwise, it is rolled back.
    pub async fn transactionally<R>(
        self: &Arc<Self>,
        operation: impl AsyncFnOnce(&Transaction) -> CryptoKeystoreResult<R>,
    ) -> CryptoKeystoreResult<R> {
        let lock_guard = self.transaction_lock.acquire().await?;
        let transaction = Transaction::new(lock_guard, self.clone()).await?;

        let result = operation(&transaction).await;
        if result.is_ok() {
            transaction.commit().await?;
        } else {
            transaction.rollback()?;
        }

        result
    }

    /// The connection on which to perform a database operation.
    ///
    /// There is only one connection, so when a transaction is in flight, this sees its uncommitted
    /// writes. If SQLite rolled that transaction back by itself, this fails until its owner lets go of it.
    ///
    /// It is the caller's responsibility to ensure that mutating operations are only performed
    /// via a transaction!
    ///
    /// The returned type is deliberately `!Send` because it guards a synchronous lock;
    /// holding that lock across an await point would wedge the database.
    ///
    /// The lock is not reentrant: drop the guard before using or dropping a transaction on the
    /// same thread.
    pub(crate) async fn conn(&self) -> CryptoKeystoreResult<ConnectionGuard<'_>> {
        self.check_conn(self.conn.lock())
    }

    /// The connection on which to perform a read, without waiting for a lock.
    ///
    /// This is the same connection as [`Self::conn`]. Where that would wait for a lock, this fails with
    /// [`CryptoKeystoreError::Busy`] instead.
    pub(crate) fn try_conn(&self) -> CryptoKeystoreResult<ConnectionGuard<'_>> {
        self.check_conn(self.conn.try_lock().ok_or(CryptoKeystoreError::Busy)?)
    }

    fn check_conn<'a>(&self, conn: MutexGuard<'a, Connection>) -> CryptoKeystoreResult<ConnectionGuard<'a>> {
        let transaction_exists = || {
            let transaction = self.transaction.lock();
            transaction.as_ref().is_some_and(UniqueWeak::is_alive)
        };
        if conn.is_autocommit() && transaction_exists() {
            return Err(CryptoKeystoreError::UnexpectedRollback);
        }
        Ok(conn.into())
    }

    /// Ensure a transaction exists, passing it to the operation.
    ///
    /// If a transaction is already in progress, perform the operation and pass on its result
    /// without affecting the transaction lifecycle at all, whether or not the operation succeeded.
    ///
    /// NOTE: if the transaction was already in progress, its owner must not commit it until
    /// the operation here has completed: that fails, and rolls the transaction back.
    ///
    /// If a transaction was _not_ already in progress, create one and then perform the operation.
    /// If the operation succeeded, commit the transaction; otherwise, roll it back.
    /// Then return the result.
    ///
    /// If the operation succeeded but the commit failed, the commit error masks the operation's
    /// success.
    ///
    /// Because the operation and therefore this overall function can return an arbitrary error type,
    /// and there is not necessarily a direct relation between [`CryptoKeystoreError`] and `E`,
    /// this function requires an explicit mapping function to be provided.
    ///
    /// NOTE: Because of TOCTOU, there is an interval between when we check if an existing
    /// transaction exists, and when we create our own. If a separate process creates a transaction
    /// during that interval, then this function must wait for that external transaction to
    /// complete before it can acquire the transaction lock. This might be surprising, but isn't
    /// worth putting in the effort to change; it's not strictly a bug.
    pub async fn ensure_transaction<T, E>(
        self: &Arc<Self>,
        operation: impl AsyncFnOnce(&Transaction) -> Result<T, E>,
        map_err: impl Fn(CryptoKeystoreError) -> E,
    ) -> Result<T, E> {
        #[derive(derive_more::Deref, derive_more::From)]
        enum TxHandle {
            /// Someone else created this transaction and we keep its owner from committing it
            Borrowed(#[deref(forward)] TransactionUse),
            /// We created this transaction and need to commit it ourselves
            Owned(#[deref(forward)] UniqueArc<Transaction>),
        }

        // the lock is only held for this statement
        let weak = self.transaction.lock().clone();
        // still waiting on `Option::async_map`, `Option::async_and_then`
        let existing = match weak {
            Some(weak) => weak.upgrade_without_type_erasure().await,
            None => None,
        };
        // a transaction which ended since then is as good as none
        let existing = existing.and_then(TransactionUse::new);
        let handle: TxHandle = match existing {
            Some(existing) => existing.into(),
            None => self.new_transaction().await.map_err(&map_err)?.into(),
        };

        let result = operation(&handle).await;

        if let TxHandle::Owned(tx) = handle {
            if result.is_ok() {
                tx.commit().await.map_err(&map_err)?;
            } else {
                tx.rollback().map_err(&map_err)?;
            }
        }

        result
    }
}
