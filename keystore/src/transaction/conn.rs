use std::ops::Deref;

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
