pub(crate) mod encryption;
mod fetch_from_database;
#[cfg(feature = "cross-process-lock")]
mod file_lock;
mod filesystem;
#[cfg(target_os = "unknown")]
pub(crate) mod idb_migration;
#[cfg(target_os = "ios")]
pub(crate) mod ios_wal_compat;
#[cfg(target_os = "unknown")]
mod legacy_opfs;
mod mls;
#[cfg(target_os = "unknown")]
mod os_unknown;
mod transaction;
mod transaction_lock;

use std::sync::Arc;

use parking_lot::Mutex;
use rusqlite::Connection;
#[cfg(feature = "log-queries")]
use rusqlite::trace::{TraceEvent, TraceEventCodes};

#[cfg(target_os = "unknown")]
pub use self::idb_migration::{delete_legacy_idb, legacy_idb_exists};
pub use self::mls::{deser, ser};
pub(crate) use self::{
    filesystem::Filesystem,
    mls::{convert, deser_exact, raw_bytes},
    transaction::ConnectionGuard,
    transaction_lock::{TransactionGuard, TransactionLock},
};
pub use crate::migrations::migrate_db_key_type_to_bytes;
use crate::{CryptoKeystoreResult, DatabaseKey, Transaction, migrations::MigrationTarget, unique_arc::UniqueWeak};

#[cfg(feature = "log-queries")]
fn log_query(event: TraceEvent) {
    if let TraceEvent::Stmt(_, sql) = event {
        log::info!("{sql}")
    }
}

// Intentionally not `Clone`; outer users should wrap this entire thing in an `Arc` (or `Arc<Mutex<Option<Self>>>`
// etc) as required for their desired semantics.
#[derive(derive_more::Debug)]
pub struct Database {
    // internal connection; mutexed in order to ensure unique access and provide `Sync`.
    //
    // Only locked for one synchronous operation at a time, never for the life of a transaction:
    // `transaction_lock` is what keeps transactions apart.
    //
    // Lock order: this lock comes before `transaction` and before the locks in `Transaction`.
    pub(crate) conn: Mutex<Connection>,
    // handler with which to delete the database;
    // mutexed to provide `Sync`
    pub(crate) filesystem: Mutex<Box<dyn Filesystem>>,
    #[debug(skip)]
    pub(crate) transaction: Mutex<Option<UniqueWeak<Transaction>>>,
    // ensures at most one transaction is in flight against this database at a time
    transaction_lock: TransactionLock,
    // `PRAGMA data_version` as of the start of the last transaction, if there was one.
    // Only `update_data_version` uses it, while the transaction holds the connection.
    last_data_version: Mutex<Option<i64>>,
}

impl Database {
    /// Open an encrypted `Database` at the provided location.
    ///
    /// This function is the internal implementation for [`Self::open`]; that method should be generally preferred.
    #[cfg_attr(not(target_os = "unknown"), expect(clippy::unused_async))]
    async fn open_internal(
        path: &str,
        database_key: &DatabaseKey,
    ) -> CryptoKeystoreResult<(Connection, Box<dyn Filesystem>)> {
        #[cfg(target_os = "unknown")]
        let (conn, filesystem) = { os_unknown::open(path, database_key).await? };

        #[cfg(not(target_os = "unknown"))]
        let (conn, filesystem) = {
            let exists = std::fs::exists(path)?;
            let mut conn = Connection::open(path)?;
            if exists {
                encryption::decrypt(&mut conn, database_key)?;
            } else {
                encryption::key(&mut conn, database_key)?;
            }

            // ? iOS WAL journaling fix; see details here: https://github.com/sqlcipher/sqlcipher/issues/255
            // Use the caller-provided path here rather than `Connection::path()`, which SQLite
            // canonicalizes. The iOS WAL compatibility salt is keyed by the path, so changing a
            // relative path into an absolute one would make existing databases use the wrong salt.
            #[cfg(target_os = "ios")]
            if !path.is_empty() {
                ios_wal_compat::handle_ios_wal_compat(&conn, path)?;
            }

            (conn, filesystem::NativeFs)
        };

        let filesystem = Box::new(filesystem);
        Ok((conn, filesystem))
    }

    /// Set up the database from a connection
    ///
    /// The connection must already be configured for encryption if appropriate.
    ///
    /// Sets appropriate pragmas and performs migrations and general initialization work.
    #[cfg(test)]
    async fn init(
        conn: Connection,
        filesystem: Box<dyn Filesystem>,
        migration_target: MigrationTarget,
    ) -> CryptoKeystoreResult<Self> {
        let transaction_lock = TransactionLock::new(conn.path().unwrap_or_default())?;
        // SQL migrations and their meta migrations commit separately. Keep other processes
        // out for the entire initialization, including reading the current schema version.
        let _guard = transaction_lock.acquire().await?;
        Self::init_with_lock(conn, filesystem, migration_target, transaction_lock)
    }

    /// Initialize while holding `transaction_lock`, or with a private in-memory connection.
    fn init_with_lock(
        mut conn: Connection,
        filesystem: Box<dyn Filesystem>,
        migration_target: MigrationTarget,
        transaction_lock: TransactionLock,
    ) -> CryptoKeystoreResult<Self> {
        #[cfg(feature = "log-queries")]
        conn.trace_v2(TraceEventCodes::SQLITE_TRACE_STMT, Some(log_query))?;
        conn.pragma_update(None, "foreign_keys", "ON")?;

        // path is an empty string for in-memory databases
        if let Some(path) = conn.path()
            && !path.is_empty()
        {
            // Enable WAL journaling mode when not in memory
            conn.pragma_update(None, "journal_mode", "wal")?;
        }

        crate::migrations::run_migrations(&mut conn, migration_target)?;

        let conn = Mutex::new(conn);

        Ok(Self {
            conn,
            filesystem: filesystem.into(),
            transaction: Default::default(),
            transaction_lock,
            last_data_version: Default::default(),
        })
    }

    /// Open an encrypted Sqlite `Database` at the provided location.
    ///
    /// The database is encrypted via sqlcipher. When compiled with `target_os = "unknown"`,
    /// it is stored in OPFS, and WAL uses exclusive locking and an in-memory index.
    /// Otherwise, it is stored at a path in the local filesystem.
    pub async fn open(path: &str, database_key: &DatabaseKey) -> CryptoKeystoreResult<Arc<Self>> {
        let transaction_lock = TransactionLock::new(path)?;
        // SQL migrations and their meta migrations commit separately. Keep other processes
        // out for the entire initialization, including reading the current schema version.
        let _guard = transaction_lock.acquire().await?;
        let (conn, filesystem) = Self::open_internal(path, database_key).await?;
        Self::init_with_lock(conn, filesystem, MigrationTarget::Latest, transaction_lock).map(Into::into)
    }

    /// Open an in-memory `Database`.
    ///
    /// In-memory databases are never encrypted.
    pub fn open_in_memory() -> CryptoKeystoreResult<Arc<Self>> {
        let connection = Connection::open_in_memory()?;
        Self::init_with_lock(
            connection,
            Box::new(filesystem::Nop),
            MigrationTarget::Composite,
            TransactionLock::new("")?,
        )
        .map(Into::into)
    }

    /// Open an encrypted `Database` at the provided location.
    ///
    /// Acts as `open`, but only migrates to the specified schema version.
    ///
    /// Note: this is known to work because `Self::open_internal` will only ever perform
    /// a partial migration when `target_os = "unknown"`, where this function is not defined.
    /// Use caution when adjusting the cfg flags here!
    #[cfg(all(test, not(target_os = "unknown")))]
    pub(crate) async fn open_at_schema_version(
        path: &str,
        database_key: &DatabaseKey,
        migration_target: MigrationTarget,
    ) -> CryptoKeystoreResult<Self> {
        let (conn, filesystem) = Self::open_internal(path, database_key).await?;
        Self::init(conn, filesystem, migration_target).await
    }

    /// Wait for any running transaction to finish, then change the encryption key for this database.
    pub async fn update_key(&self, new_key: &DatabaseKey) -> CryptoKeystoreResult<()> {
        // a transaction doesn't keep the connection locked between operations, so locking that isn't enough
        let _transaction_guard = self.transaction_lock.acquire().await?;
        encryption::rekey(&mut self.conn.lock(), new_key)
    }

    /// Wait for any running transaction to finish, then take the connection out of this database,
    /// preventing this from being used again.
    ///
    /// The returned guard keeps other processes out for as long as the caller holds it, so that
    /// teardown is not interleaved with somebody else's transaction.
    async fn take(self) -> CryptoKeystoreResult<(Connection, Box<dyn Filesystem>, TransactionGuard)> {
        let guard = self.transaction_lock.acquire().await?;
        Ok((self.conn.into_inner(), self.filesystem.into_inner(), guard))
    }

    // Close this database connection
    pub async fn close(self) -> CryptoKeystoreResult<()> {
        let (conn, _fs, _guard) = self.take().await?;
        conn.close().map_err(|(_conn, err)| err)?;
        Ok(())
    }

    /// Close and remove this database.
    ///
    /// This deletes the database, including its encryption key.
    /// Future opens will always succeed with any arbitrary encryption key; they will
    /// simply open an empty database.
    pub async fn wipe(self) -> CryptoKeystoreResult<()> {
        let (conn, fs, _guard) = self.take().await?;
        conn.execute_batch(
            "
            PRAGMA writable_schema = 1;
            DELETE FROM sqlite_master WHERE type IN ('table', 'index', 'trigger');
            PRAGMA writable_schema = 0;
            VACUUM;
        ",
        )?;
        let location = conn.path().map(ToOwned::to_owned);
        conn.close().map_err(|(_conn, err)| err)?;
        if let Some(path) = location {
            // not in-memory
            fs.delete(&path).await?;
            // `_guard` is still alive, so we unlink the lock file while still holding it; that
            // keeps a peer from acquiring the fresh lock file before the database is really gone.
            #[cfg(feature = "cross-process-lock")]
            file_lock::remove_lock_file(&path).await?;
        }
        Ok(())
    }

    /// Get the value of SQLite's `PRAGMA data_version` and compute `externally_modified` from it.
    ///
    /// Returns `true` when the database knows that an external connection changed database state
    /// since the last time this was called.
    ///
    /// `conn` must be this database's connection.
    ///
    /// See: <https://www.sqlite.org/pragma.html#pragma_data_version>
    pub(crate) fn update_data_version(&self, conn: &Connection) -> rusqlite::Result<bool> {
        let data_version = conn.pragma_query_one(None, "data_version")?;
        let mut last_data_version = self.last_data_version.lock();
        let externally_modified =
            last_data_version.is_some_and(|stored_data_version| stored_data_version != data_version);
        *last_data_version = Some(data_version);
        Ok(externally_modified)
    }

    /// Get the location of the database.
    ///
    /// Returns None if the database is in-memory.
    pub async fn location(&self) -> Option<String> {
        self.conn
            .lock()
            .path()
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
    }
}

#[cfg(all(test, not(target_os = "unknown")))]
mod tests {
    use futures_lite::future;

    use crate::{
        CryptoKeystoreError, Database, DatabaseKey,
        entities::ConsumerData,
        traits::{EntityDatabaseMutation as _, FetchFromDatabase as _},
    };

    /// A transaction doesn't keep the connection locked between its operations, so changing the key has to
    /// wait for the transaction itself.
    #[macro_rules_attribute::apply(smol_macros::test)]
    async fn update_key_waits_for_the_transaction_in_flight() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("keystore.db");
        let path = path.to_str().expect("temp dir path is utf-8");
        let new_key = DatabaseKey::generate();
        let database = Database::open(path, &DatabaseKey::generate()).await.unwrap();

        let transaction = database.new_transaction().await.unwrap();
        let mut update_key = Box::pin(database.update_key(&new_key));
        assert!(
            future::poll_once(&mut update_key).await.is_none(),
            "the key changed while a transaction was in flight"
        );

        ConsumerData::from(b"some data".to_vec()).save(&*transaction).unwrap();
        transaction.commit().await.unwrap();
        update_key.await.unwrap();

        drop(database);
        Database::open(path, &new_key).await.unwrap();
    }

    /// If SQLite rolls a transaction back under us, reads through the database must not carry on as if
    /// it had ended. They fail until its owner lets go of it.
    #[macro_rules_attribute::apply(smol_macros::test)]
    async fn reads_fail_while_a_transaction_which_sqlite_rolled_back_still_exists() {
        let database = Database::open_in_memory().unwrap();
        let transaction = database.new_transaction().await.unwrap();
        transaction.conn().unwrap().execute_batch("ROLLBACK").unwrap();

        assert!(matches!(
            database.conn().await,
            Err(CryptoKeystoreError::UnexpectedRollback)
        ));

        drop(transaction);
        database.conn().await.unwrap();
    }

    /// Nothing may commit half of an operation which borrowed the transaction.
    #[macro_rules_attribute::apply(smol_macros::test)]
    async fn commit_waits_for_an_operation_which_uses_the_transaction() {
        let database = Database::open_in_memory().unwrap();
        let transaction = database.new_transaction().await.unwrap();

        let mut commit = Box::pin(transaction.commit());
        database
            .ensure_transaction(
                async |borrowed| {
                    assert!(future::poll_once(&mut commit).await.is_none());
                    // the operation can still use the transaction, even by borrowing it again
                    database
                        .ensure_transaction(
                            async |borrowed| ConsumerData::from(b"some data".to_vec()).save(borrowed),
                            |err| err,
                        )
                        .await?;
                    assert!(borrowed.exists::<ConsumerData>().await?);
                    assert!(future::poll_once(&mut commit).await.is_none());
                    Ok::<_, CryptoKeystoreError>(())
                },
                |err| err,
            )
            .await
            .unwrap();
        commit.await.unwrap();

        // the lock was released, although the handle still exists
        let next = database.try_new_immediate_transaction().await.unwrap();
        next.rollback().unwrap();
        assert!(database.exists::<ConsumerData>().await.unwrap());
    }
}
