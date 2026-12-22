mod conn;
mod fetch_from_database;
mod finalize;
mod mls;
#[cfg(feature = "proteus-keystore")]
mod proteus;
mod savepoint;

use std::sync::{Arc, atomic::AtomicUsize};

use event_listener::Event;
use parking_lot::Mutex;
use rusqlite::Connection;

pub use self::mls::{MlsReadConnection, MlsStorage};
pub(crate) use self::{
    conn::{TransactionConnection, TransactionUse},
    mls::MigrationStorage,
};
use crate::{CryptoKeystoreResult, Database, UniqueArc, connection::TransactionGuard, entities::InboxMessage};

/// This is a guard over an in-flight transaction.
///
/// In a perfect world we'd be able to use [`rusqlite::Transaction`], but that type
/// is intentionally `!Send + !Sync`, which prevents us from being able to keep a
/// long-lived transaction around.
///
/// Dropping the transaction without committing performs an implicit rollback.
///
/// This type is always wrapped in a [`UniqueArc`], which keeps things efficient,
/// at the cost of prohibiting `Clone`. In case you need to share this around,
/// there are weak references available via [`UniqueArc::downgrade`].
/// Alternately, wrap the entire thing in an `Arc<Mutex<Option<UniqueArc<Self>>>>` or similar.
/// Just be aware that you'll need to take the unique arc out in order to commit.
pub struct Transaction {
    /// Ensures that only one transaction is ever live simultaneously. Sqlite already gives us that
    /// protection, but we can `.await` this guard instead of just catching the error if we try to double-up.
    ///
    /// `None` once this transaction has ended. Only changes while the connection is locked.
    lock_guard: Mutex<Option<TransactionGuard>>,
    /// The database whose connection this transaction runs on.
    ///
    /// The connection is locked separately for each operation. The compiler ensures we don't hold its
    /// guard over an await point, which would deadlock everything; `lock_guard` is what keeps other
    /// transactions out in between.
    database: Arc<Database>,
    /// How many operations which don't own this transaction are using it, see [`TransactionUse`].
    uses: AtomicUsize,
    /// Notified whenever one of the `uses` ends.
    use_ended: Event,
    /// Whether the database detected external modifications to the connection when this transaction
    /// was created.
    ///
    /// If there is only a single live connection to the database, this will never be `true`.
    /// That can only happen if multiple connections are interleaving transactions on the DB.
    externally_modified: bool,
    /// The current max arrival sequence of any inbox message.
    ///
    /// This transaction may feel like an odd place to store this, given that an inbox message is an
    /// entity and its arrival sequence is more like business logic than like database management.
    ///
    /// The argument is that the transaction is the correct place to store it because it holds an exclusive
    /// lock over the database: while a transaction is live, no other task or process can insert new
    /// inbox messages, except via this transaction. So storing the arrival sequence here works.
    inbox_message_max_arrival_sequence: Mutex<u64>,
}

impl Transaction {
    /// Instantiate a new transaction.
    ///
    /// Requires a transaction lock guard to ensure that only one exists at a time.
    pub(crate) async fn new(
        lock_guard: TransactionGuard,
        database: Arc<Database>,
    ) -> CryptoKeystoreResult<UniqueArc<Self>> {
        let inbox_message_max_arrival_sequence = {
            let conn = database.conn.lock();
            // initialize the DB-level transaction before doing any construction work on the type-level
            // transaction; failure here invalidates everything to follow. We don't need to worry about
            // concurrency; we already hold the lock guard.
            let mut stmt = conn.prepare_cached("BEGIN IMMEDIATE TRANSACTION")?;
            stmt.execute([])?;

            InboxMessage::max_arrival_sequence(&conn)
        };

        let mut transaction = Self {
            lock_guard: Mutex::new(Some(lock_guard)),
            database,
            uses: AtomicUsize::new(0),
            use_ended: Event::new(),
            externally_modified: false,
            inbox_message_max_arrival_sequence: Default::default(),
        };
        // we have to set these after initialization so that a sqlite failure causes a rollback
        transaction.inbox_message_max_arrival_sequence = inbox_message_max_arrival_sequence?.into();
        transaction.externally_modified = {
            let conn = transaction.conn()?;
            transaction.database.update_data_version(&conn)?
        };
        let transaction = UniqueArc::from(transaction);

        let weak = UniqueArc::downgrade(&transaction);

        {
            let mut transaction_guard = transaction.database.transaction.lock();
            // this transaction guard may be `None` if the database is new or the previous transaction
            // was committed.
            // it may be `Some(_)` if the previous transaction was rolled back by means of dropping the
            // `UniqueArc<Transaction>`. either way, it's correct to simply replace it without checking the
            // previous value.
            *transaction_guard = Some(weak);
        }

        Ok(transaction)
    }

    /// `true` when the transaction is active.
    ///
    /// You'd think that given the presence of this wrapper, you could assume that a transaction
    /// is active: instantiating one creates a transaction, and the consuming methods close it.
    /// However, Sqlite can sometimes automatically roll back transactions without telling the
    /// user:
    ///
    /// <https://sqlite.org/c3ref/get_autocommit.html>
    ///
    /// > The only way to find out whether SQLite automatically rolled back the transaction
    /// > after an error is to use this function.
    fn is_active(conn: &Connection) -> bool {
        !conn.is_autocommit()
    }

    /// Whether the database detected external modifications to the connection when this transaction
    /// was created.
    ///
    /// If there is only a single live connection to the database, this will never return `true`.
    /// That can only happen if multiple connections are interleaving transactions on the DB.
    pub fn externally_modified(&self) -> bool {
        self.externally_modified
    }

    /// Get the next arrival sequence number for an inbox message.
    ///
    /// Multiple calls will return increasing integers. It's fine if any given conversation
    /// has gaps between messages; only the relative ordering matters.
    ///
    /// Not idempotent, but the u64 space is big enough that it shouldn't matter.
    pub fn inbox_message_next_arrival_sequence(&self) -> u64 {
        let mut guard = self.inbox_message_max_arrival_sequence.lock();
        *guard += 1;
        *guard
    }
}

/// [`Transaction::externally_modified`] must report commits made through another connection to the
/// same database, and nothing else.
#[cfg(all(test, not(target_os = "unknown")))]
mod external_modification_tests {
    use std::{path::Path, sync::Arc};

    use crate::{Database, DatabaseKey, entities::ConsumerData, traits::EntityDatabaseMutation as _};

    /// Two handles on the same database file, each with its own connection, as two processes would
    /// have.
    async fn two_handles(dir: &Path) -> (Arc<Database>, Arc<Database>) {
        let path = dir.join("keystore.db");
        let path = path.to_str().expect("temp dir path is utf-8");
        let key = DatabaseKey::generate();
        (
            Database::open(path, &key).await.unwrap(),
            Database::open(path, &key).await.unwrap(),
        )
    }

    /// Commit a write through `database`.
    async fn write(database: &Arc<Database>) {
        let transaction = database.new_transaction().await.unwrap();
        ConsumerData::from(b"some data".to_vec()).save(&*transaction).unwrap();
        transaction.commit().await.unwrap();
    }

    /// Start and commit an empty transaction on `database`, returning what it reported.
    async fn externally_modified(database: &Arc<Database>) -> bool {
        let transaction = database.new_transaction().await.unwrap();
        let externally_modified = transaction.externally_modified();
        transaction.commit().await.unwrap();
        externally_modified
    }

    #[macro_rules_attribute::apply(smol_macros::test)]
    async fn own_commits_are_not_external_modifications() {
        let dir = tempfile::tempdir().unwrap();
        let (database, _other) = two_handles(dir.path()).await;

        // initialize the data_version state
        externally_modified(&database).await;
        write(&database).await;

        assert!(!externally_modified(&database).await);
    }

    #[macro_rules_attribute::apply(smol_macros::test)]
    async fn another_connections_commit_is_an_external_modification() {
        let dir = tempfile::tempdir().unwrap();
        let (database, other) = two_handles(dir.path()).await;

        externally_modified(&database).await;
        write(&other).await;

        assert!(externally_modified(&database).await);
    }

    #[macro_rules_attribute::apply(smol_macros::test)]
    async fn external_modification_is_reported_once() {
        let dir = tempfile::tempdir().unwrap();
        let (database, other) = two_handles(dir.path()).await;

        externally_modified(&database).await;
        write(&other).await;
        externally_modified(&database).await;

        assert!(!externally_modified(&database).await);
    }

    #[macro_rules_attribute::apply(smol_macros::test)]
    async fn another_connections_rollback_is_not_an_external_modification() {
        let dir = tempfile::tempdir().unwrap();
        let (database, other) = two_handles(dir.path()).await;

        externally_modified(&database).await;
        let transaction = other.new_transaction().await.unwrap();
        ConsumerData::from(b"some data".to_vec()).save(&*transaction).unwrap();
        transaction.rollback().unwrap();

        assert!(!externally_modified(&database).await);
    }

    #[macro_rules_attribute::apply(smol_macros::test)]
    async fn another_connections_read_only_transaction_is_not_an_external_modification() {
        let dir = tempfile::tempdir().unwrap();
        let (database, other) = two_handles(dir.path()).await;

        externally_modified(&database).await;
        externally_modified(&other).await;

        assert!(!externally_modified(&database).await);
    }
}
