use std::ops::Deref;

use parking_lot::MutexGuard;
use rusqlite::Connection;

use super::Transaction;
use crate::{CryptoKeystoreError, CryptoKeystoreResult, unique_arc::ArcWithReadGuard};

/// Keeps the wrapper alive for as long as this guard exists.
///
/// - `None` when the caller already holds a [`&Transaction`][Transaction], where borrowck provides the same guarantee.
/// - `Some` when the caller upgraded a weak reference; this holds the reference for the duration that this connection
///   is held, ensuring that it stays alive.
type Keepalive = Option<ArcWithReadGuard<Transaction>>;

/// A guard over the connection belonging to an in-flight transaction.
///
/// Derefs to the [`Connection`] on which `BEGIN IMMEDIATE` was issued, so reads through it
/// see the transaction's uncommitted writes and writes through it join the transaction.
///
/// Field order is load-bearing, for the same reason as [`ArcWithReadGuard`]: `guard` must be
/// released before `_keepalive`. Were `_keepalive` to drop first it could drop the wrapper's
/// last strong reference, and [`Transaction::drop`] would then block trying to lock a
/// mutex we still hold.
pub struct TransactionConnection<'a> {
    guard: MutexGuard<'a, Connection>,
    _keepalive: Keepalive,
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
    /// Errors if SQLite has already rolled this transaction back under us.
    pub fn conn(&self) -> CryptoKeystoreResult<TransactionConnection<'_>> {
        let guard = self.database.conn.lock();
        if !Self::is_active(&guard) {
            return Err(CryptoKeystoreError::UnexpectedRollback);
        }
        Ok(TransactionConnection { guard })
    }
}

impl TransactionConnection {
    /// As [`Transaction::conn`], for callers who reached the transaction
    /// through a weak reference and must keep it alive.
    pub(crate) fn shared(wrapper: ArcWithReadGuard<Transaction>) -> CryptoKeystoreResult<Self> {
        let guard = wrapper.conn.lock_arc();
        Self::new(guard, Some(wrapper))
    }
}
