//! Methods which terminate the lifecycle of a [`Transaction`]

use rusqlite::Connection;

use super::Transaction;
use crate::{CryptoKeystoreError, CryptoKeystoreResult, UniqueArc};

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

impl UniqueArc<Transaction> {
    /// Consume this arc-wrapper and drop the internal transaction, first performing an operation
    /// on the connection.
    async fn consume(
        self,
        operation: impl FnOnce(&Connection) -> CryptoKeystoreResult<()>,
    ) -> CryptoKeystoreResult<()> {
        let transaction = UniqueArc::into_inner(self).await;

        // clear the weak reference to this transaction
        *transaction.database.transaction.lock() = None;

        // if this fails, dropping the transaction rolls it back
        operation(&transaction.database.conn.lock())
    }

    /// Persists all the operations in the database.
    pub async fn commit(self) -> Result<(), CryptoKeystoreError> {
        self.consume(|conn| {
            let mut stmt = conn.prepare_cached("COMMIT TRANSACTION")?;
            stmt.execute([])?;
            Ok(())
        })
        .await
    }

    /// Roll back this transaction in the database.
    ///
    /// There are two differences between manual rollback and implicit:
    ///
    /// - manual rollback clears the database's weak transaction ref
    /// - manual rollback permits propagation of db-level errors
    pub async fn rollback(self) -> CryptoKeystoreResult<()> {
        self.consume(Transaction::execute_rollback).await
    }
}

impl Drop for Transaction {
    fn drop(&mut self) {
        // a dropped wrapper has rollback behavior, but we can't clear the weak arc
        // in the database. that's fine, that's why it was weak in the first place.

        // This might wait for another thread to finish reading, but not for longer than that.
        // It does nothing if the transaction has already ended.
        let _ = Self::execute_rollback(&self.database.conn.lock());
    }
}
