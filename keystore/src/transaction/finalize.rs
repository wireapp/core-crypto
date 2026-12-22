//! Methods which terminate the lifecycle of a [`Transaction`]

use std::sync::atomic::Ordering;

use rusqlite::Connection;

use super::Transaction;
use crate::{CryptoKeystoreError, CryptoKeystoreResult};

impl Transaction {
    /// Execute rollback. Abstracted here because there are two paths to this destination.
    fn execute_rollback(conn: &Connection) -> CryptoKeystoreResult<()> {
        if !Self::is_active(conn) {
            return Ok(());
        }

        let mut stmt = conn.prepare_cached("ROLLBACK TRANSACTION")?;
        // rollback doesn't tell us how many rows were changed, so ignore it
        stmt.execute([])?;

        Ok(())
    }
}

impl Transaction {
    /// End this transaction by performing an operation on the connection. If that fails, roll back.
    ///
    /// Either way the next transaction can start, even if somebody still has a handle on this one.
    fn end(
        &self,
        conn: &Connection,
        operation: impl FnOnce(&Connection) -> CryptoKeystoreResult<()>,
    ) -> CryptoKeystoreResult<()> {
        let mut lock_guard = self.lock_guard.lock();
        if lock_guard.is_none() {
            return Err(CryptoKeystoreError::TransactionEnded);
        }

        let result = operation(conn);
        if result.is_err() {
            // the first error is the interesting one
            let _ = Self::execute_rollback(conn);
        }

        // Clear these before anybody else can lock the connection. This has to happen in this order: once the
        // lock guard is gone, the next transaction may start.
        *self.database.transaction.lock() = None;
        *lock_guard = None;

        result
    }

    /// Persists all the operations in the database.
    ///
    /// Waits for operations which borrowed this transaction, so they must not wait for the commit in turn.
    pub async fn commit(&self) -> CryptoKeystoreResult<()> {
        loop {
            // start listening before checking, so we can't miss the last use ending in between
            let use_ended = self.use_ended.listen();
            if let Some(result) = self.try_commit() {
                return result;
            }
            use_ended.await;
        }
    }

    /// `None` if an operation which borrowed this transaction is still running.
    fn try_commit(&self) -> Option<CryptoKeystoreResult<()>> {
        // a new use needs this lock, too, so there can't be one until we're done
        let conn = self.database.conn.lock();
        if self.uses.load(Ordering::Relaxed) > 0 {
            return None;
        }
        Some(self.end(&conn, |conn| {
            let mut stmt = conn.prepare_cached("COMMIT TRANSACTION")?;
            stmt.execute([])?;
            Ok(())
        }))
    }

    /// Roll back this transaction in the database.
    ///
    /// Unlike dropping the transaction, this works while there are other handles on it, and reports errors.
    pub fn rollback(&self) -> CryptoKeystoreResult<()> {
        self.end(&self.database.conn.lock(), Self::execute_rollback)
    }
}

impl Drop for Transaction {
    fn drop(&mut self) {
        // This might wait for another thread to finish reading, but not for longer than that.
        // It does nothing if the transaction has already ended.
        let _ = self.rollback();
    }
}
