//! SQLite ownership and entry on Wasm, where synchronous I/O can suspend through JSPI.
//!
//! The entry guard covers whole SQLite operations and must precede synchronous
//! connection locks. It is not held for the lifetime of a keystore transaction.
//! Native builds use rusqlite's connection and their existing locking behavior,
//! in a small wrapping struct.

#[cfg(not(target_os = "unknown"))]
#[derive(Debug, derive_more::Deref, derive_more::DerefMut)]
pub(crate) struct ManagedConnection {
    #[deref]
    #[deref_mut]
    inner: rusqlite::Connection,
    last_data_version: Option<i64>,
}

#[cfg(not(target_os = "unknown"))]
impl From<rusqlite::Connection> for ManagedConnection {
    fn from(inner: rusqlite::Connection) -> Self {
        Self {
            inner,
            last_data_version: None,
        }
    }
}

#[cfg(not(target_os = "unknown"))]
impl ManagedConnection {
    pub(crate) fn into_inner(self) -> rusqlite::Connection {
        self.inner
    }

    /// Get the value of SQLite's `PRAGMA data_version` and compute `externally_modified` from it.
    ///
    /// Returns `true` when the database knows that an external connection changed database state
    /// since the last time this was called.
    ///
    /// See: <https://www.sqlite.org/pragma.html#pragma_data_version>
    pub(crate) fn update_data_version(&mut self) -> rusqlite::Result<bool> {
        let data_version = self.inner.pragma_query_one(None, "data_version")?;
        let externally_modified = self
            .last_data_version
            .is_some_and(|stored_data_version| stored_data_version != data_version);
        self.last_data_version = Some(data_version);
        Ok(externally_modified)
    }
}

#[cfg(not(target_os = "unknown"))]
pub(crate) struct SqliteGuard;

#[cfg(not(target_os = "unknown"))]
impl SqliteGuard {
    pub(crate) fn lock() -> Self {
        Self
    }
}

#[cfg(target_os = "unknown")]
pub(crate) use wasm::ManagedConnection;

#[cfg(target_os = "unknown")]
pub(crate) use super::opfs_vfs::{SqliteGuard, defer};

/// Drop the connection lock before releasing the SQLite entry guard.
pub(crate) struct Guarded<T> {
    pub(crate) inner: T,
    pub(crate) _sqlite: SqliteGuard,
}

impl<T: std::ops::Deref> std::ops::Deref for Guarded<T> {
    type Target = T::Target;

    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

#[cfg(target_os = "unknown")]
mod wasm {
    use std::ops::{Deref, DerefMut};

    use super::{SqliteGuard, defer};
    use crate::{
        CryptoKeystoreResult, DatabaseKey,
        connection::{opfs_vfs, os_unknown},
    };

    #[derive(Debug)]
    pub(crate) struct ManagedConnection {
        // Empty after closing and until a replacement has opened successfully.
        inner: Option<rusqlite::Connection>,
        recovery: Option<RecoveryState>,
    }

    #[derive(Debug)]
    struct RecoveryState {
        path: String,
        key: DatabaseKey,
        generation: u32,
    }

    impl From<rusqlite::Connection> for ManagedConnection {
        fn from(conn: rusqlite::Connection) -> Self {
            Self {
                inner: Some(conn),
                recovery: None,
            }
        }
    }

    impl Deref for ManagedConnection {
        type Target = rusqlite::Connection;

        fn deref(&self) -> &Self::Target {
            self.inner.as_ref().expect("connection is open")
        }
    }

    impl DerefMut for ManagedConnection {
        fn deref_mut(&mut self) -> &mut Self::Target {
            self.inner.as_mut().expect("connection is open")
        }
    }

    impl ManagedConnection {
        pub(in crate::connection) fn enable_recovery(&mut self, path: &str, key: &DatabaseKey) {
            self.recovery = Some(RecoveryState {
                path: path.to_owned(),
                key: key.clone(),
                generation: opfs_vfs::timeout_generation(),
            });
        }

        pub(in crate::connection) fn remember_key(&mut self, key: &DatabaseKey) {
            if let Some(recovery) = &mut self.recovery {
                recovery.key = key.clone();
            }
        }

        pub(in crate::connection) async fn recover_if_needed(&mut self) -> CryptoKeystoreResult<()> {
            let Self { inner, recovery } = self;
            let Some(recovery) = recovery else {
                return Ok(());
            };
            if inner.is_some() && recovery.generation == opfs_vfs::timeout_generation() {
                return Ok(());
            }

            Self::close_inner(inner)?;
            let (mut replacement, _) = os_unknown::open(&recovery.path, &recovery.key).await?;
            {
                let _sqlite = SqliteGuard::lock();
                replacement.pragma_update(None, "foreign_keys", "ON")?;
                replacement.pragma_update(None, "journal_mode", "wal")?;
            }
            *inner = replacement.inner.take();
            recovery.generation = opfs_vfs::timeout_generation();
            Ok(())
        }

        fn close_inner(inner: &mut Option<rusqlite::Connection>) -> rusqlite::Result<()> {
            let _sqlite = SqliteGuard::lock();
            let Some(conn) = inner.take() else { return Ok(()) };
            match conn.close() {
                Ok(()) => Ok(()),
                Err((conn, error)) => {
                    *inner = Some(conn);
                    Err(error)
                }
            }
        }

        pub(crate) fn close(mut self) -> Result<(), (Self, rusqlite::Error)> {
            Self::close_inner(&mut self.inner).map_err(|error| (self, error))
        }

        /// Noop for compat with the `not(target_os = "unknown")` version of `ManagedConnection`.
        ///
        /// OPFS sync access handles are exclusive and held for the connection's lifetime,
        /// so no other connection can read or write this DB.
        pub(crate) fn update_data_version(&mut self) -> rusqlite::Result<bool> {
            Ok(false)
        }
    }

    impl Drop for ManagedConnection {
        fn drop(&mut self) {
            if let Some(conn) = self.inner.take() {
                defer(move || {
                    if let Err((conn, error)) = conn.close() {
                        log::warn!(err:err = error; "failed to close SQLite connection");
                        drop(conn);
                    }
                });
            }
        }
    }
}

#[cfg(all(test, target_os = "unknown"))]
mod tests {
    use std::sync::Arc;

    use wasm_bindgen::JsValue;

    use crate::{Database, DatabaseKey};

    #[core_crypto_macros::jspi_wasm_bindgen_test]
    async fn drop_outside_jspi_rolls_back_and_closes_before_reopen() {
        let name = format!("managed-{}.db", uuid::Uuid::new_v4());
        let key = DatabaseKey::generate();
        let db = Database::open(&name, &key).await.unwrap();
        db.conn()
            .await
            .unwrap()
            .execute_batch("CREATE TABLE cleanup_probe(value INTEGER); INSERT INTO cleanup_probe VALUES (1);")
            .unwrap();
        let tx = db.new_transaction().await.unwrap();
        tx.conn()
            .unwrap()
            .execute("UPDATE cleanup_probe SET value=2", [])
            .unwrap();

        // Deliberately outside a promising export, as with a JavaScript finalizer:
        // `spawn_local` tasks are polled from a plain microtask callback.
        let mut owners = Some((db, tx));
        let dropped = js_sys::Promise::new(&mut |resolve, _reject| {
            let (db, tx) = owners.take().expect("promise executor runs once");
            wasm_bindgen_futures::spawn_local(async move {
                drop(tx);
                drop(db);
                resolve.call0(&JsValue::UNDEFINED).unwrap();
            });
        });
        wasm_bindgen_futures::JsFuture::from(dropped).await.unwrap();

        let db = Database::open(&name, &key).await.unwrap();
        assert_eq!(
            db.conn()
                .await
                .unwrap()
                .query_row("SELECT value FROM cleanup_probe", [], |row| row.get::<_, i64>(0))
                .unwrap(),
            1
        );
        assert_eq!(
            db.conn()
                .await
                .unwrap()
                .pragma_query_value(None, "journal_mode", |row| row.get::<_, String>(0))
                .unwrap(),
            "wal"
        );
        Arc::into_inner(db).unwrap().wipe().await.unwrap();
    }

    #[core_crypto_macros::jspi_wasm_bindgen_test]
    async fn rekey_keeps_wal_and_reopens_with_the_new_key() {
        let name = format!("rekey-{}.db", uuid::Uuid::new_v4());
        let old_key = DatabaseKey::generate();
        let new_key = DatabaseKey::generate();
        let db = Database::open(&name, &old_key).await.unwrap();
        db.conn()
            .await
            .unwrap()
            .execute_batch("CREATE TABLE rekey_probe(value INTEGER); INSERT INTO rekey_probe VALUES (7)")
            .unwrap();
        db.update_key(&new_key).await.unwrap();
        assert_eq!(
            db.conn()
                .await
                .unwrap()
                .pragma_query_value(None, "journal_mode", |row| row.get::<_, String>(0))
                .unwrap(),
            "wal"
        );
        Arc::into_inner(db).unwrap().close().await.unwrap();
        assert!(Database::open(&name, &old_key).await.is_err());
        let db = Database::open(&name, &new_key).await.unwrap();
        assert_eq!(
            db.conn()
                .await
                .unwrap()
                .query_row("SELECT value FROM rekey_probe", [], |row| row.get::<_, i64>(0))
                .unwrap(),
            7
        );
        Arc::into_inner(db).unwrap().wipe().await.unwrap();
    }

    #[core_crypto_macros::jspi_wasm_bindgen_test]
    async fn dropped_transaction_releases_connection_for_the_next_transaction() {
        let name = format!("rollback-{}.db", uuid::Uuid::new_v4());
        let db = Database::open(&name, &DatabaseKey::generate()).await.unwrap();
        db.conn()
            .await
            .unwrap()
            .execute_batch("CREATE TABLE rollback_probe(value INTEGER)")
            .unwrap();
        let tx = db.new_transaction().await.unwrap();
        tx.conn()
            .unwrap()
            .execute("INSERT INTO rollback_probe VALUES (1)", [])
            .unwrap();
        drop(tx);
        let tx = db.new_transaction().await.unwrap();
        assert_eq!(
            tx.conn()
                .unwrap()
                .query_row("SELECT count(*) FROM rollback_probe", [], |row| row.get::<_, i64>(0))
                .unwrap(),
            0
        );
        tx.commit().await.unwrap();
        Arc::into_inner(db).unwrap().wipe().await.unwrap();
    }
}
