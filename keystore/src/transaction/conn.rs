use std::{
    ops::Deref,
    sync::{Arc, atomic::Ordering},
};

use parking_lot::MutexGuard;
use rusqlite::Connection;

use super::Transaction;
use crate::{CryptoKeystoreError, CryptoKeystoreResult};

/// A guard over the connection belonging to an in-flight transaction.
///
/// Derefs to the [`Connection`] on which `BEGIN IMMEDIATE` was issued, so reads through it
/// see the transaction's uncommitted writes and writes through it join the transaction.
pub struct TransactionConnection<'a> {
    guard: MutexGuard<'a, Connection>,
}

impl Deref for TransactionConnection<'_> {
    type Target = Connection;

    fn deref(&self) -> &Connection {
        &self.guard
    }
}

impl Transaction {
    /// Guard over this transaction's connection.
    ///
    /// Errors if this transaction has ended, or if SQLite has already rolled it back under us.
    pub fn conn(&self) -> CryptoKeystoreResult<TransactionConnection<'_>> {
        let guard = self.database.conn.lock();
        // Check this first: the active transaction on this connection might be somebody else's by now.
        if self.lock_guard.lock().is_none() {
            return Err(CryptoKeystoreError::TransactionEnded);
        }
        if !Self::is_active(&guard) {
            return Err(CryptoKeystoreError::UnexpectedRollback);
        }
        Ok(TransactionConnection { guard })
    }
}

/// Keeps a transaction from being committed while an operation which doesn't own it is using it.
#[derive(derive_more::Deref)]
pub(crate) struct TransactionUse(#[deref(forward)] Arc<Transaction>);

impl TransactionUse {
    /// `None` if the transaction has already ended.
    pub(crate) fn new(transaction: Arc<Transaction>) -> Option<Self> {
        {
            // committing locks the connection too, so it either sees this use or has already happened
            let _conn = transaction.database.conn.lock();
            transaction.lock_guard.lock().as_ref()?;
            transaction.uses.fetch_add(1, Ordering::Relaxed);
        }
        Some(Self(transaction))
    }
}

impl Drop for TransactionUse {
    fn drop(&mut self) {
        self.0.uses.fetch_sub(1, Ordering::Relaxed);
        self.0.use_ended.notify(usize::MAX);
    }
}
