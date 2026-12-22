//! This module contains the primitives to enable transactional support on a higher level within the
//! [Session]. All mutating operations need to be done through a [TransactionContext].

use std::sync::Arc;

use async_lock::{Mutex, MutexGuardArc};
use core_crypto_keystore::{
    CryptoKeystoreError, Database,
    entities::ConsumerData,
    traits::{EntityDatabaseMutation as _, FetchFromDatabase as _},
};
pub use error::{Error, Result};
use log::info;
use parking_lot::RwLock;
use wire_e2e_identity::pki_env::PkiEnvironment;

use crate::{
    ClientId, ConversationId, CoreCrypto, KeystoreError, MlsTransport, OpenMlsError, RecursiveError, Session,
    mls::{self, conversation_cache::ConversationCache},
    mls_provider::MlsProvider,
};
pub mod conversation;
mod credential;
mod decrypt;
pub mod e2e_identity;
mod error;
mod inner_guard;
pub mod key_package;
#[cfg(feature = "proteus")]
pub mod proteus;
mod savepoint;
#[cfg(test)]
pub mod test_utils;

/// This struct provides transactional support for Core Crypto.
///
/// This struct provides mutable access to the internals of Core Crypto. Every operation that
/// causes data to be persisted needs to be done through this struct. This struct will buffer all
/// operations in memory and when [TransactionContext::finish] is called, it will persist the data into
/// the keystore.
///
/// Due to uniffi's design, we can't force the context to be dropped after the transaction is
/// committed. To work around that keep everything important in `TransactionContextInner`;
/// see `inner` and `take_inner`.
#[derive(Debug, Clone)]
pub struct TransactionContext {
    /// Only locked to clone or take the `Arc`. Each operation holds its own clone while it runs, so taking
    /// it from here keeps new operations from starting, but does not stop the ones in flight.
    inner: Arc<RwLock<Option<Arc<TransactionContextInner>>>>,
}

#[derive(derive_more::Debug)]
pub(crate) struct TransactionContextInner {
    core_crypto: Arc<CoreCrypto>,
    pending_epoch_changes: Arc<Mutex<Vec<(ConversationId, u64)>>>,
    /// Conversations whose in-memory state may have changed in this transaction, in order, with
    /// repeats. A savepoint rollback restores the ones added after the savepoint started.
    touched_conversations: Mutex<Vec<ConversationId>>,
    #[debug(skip)]
    transaction: Arc<core_crypto_keystore::Transaction>,
}

impl CoreCrypto {
    /// Creates a new transaction. All operations that persist data will be
    /// buffered in memory and when [TransactionContext::finish] is called, the data will be persisted
    /// in a single database transaction.
    pub async fn new_transaction(self: &Arc<Self>) -> Result<TransactionContext> {
        TransactionContext::new(self.clone()).await
    }
}

impl TransactionContext {
    /// Clear the MLS and Proteus caches so accesses are forced to read from DB state.
    async fn clear_caches(core_crypto: &CoreCrypto) {
        // don't hold the lock while waiting for the cache
        let session = core_crypto.mls.read().await.clone();
        if let Some(session) = session {
            session.conversation_cache.lock().await.clear();
        }
        #[cfg(feature = "proteus")]
        if let Some(proteus) = core_crypto.proteus.lock().await.as_mut() {
            proteus.clear_session_cache();
        }
    }

    async fn new(core_crypto: Arc<CoreCrypto>) -> Result<Self> {
        let transaction = core_crypto
            .database
            .new_transaction()
            .await
            .map_err(KeystoreError::wrap("creating new transaction"))?;
        if transaction.externally_modified() {
            info!("on initializing a new transaction, DB connection detected external modification; clearing caches");
            Self::clear_caches(&core_crypto).await;
        }
        Ok(Self {
            inner: Arc::new(RwLock::new(Some(Arc::new(TransactionContextInner {
                core_crypto,
                pending_epoch_changes: Default::default(),
                touched_conversations: Default::default(),
                transaction,
            })))),
        })
    }

    pub(crate) async fn session(&self) -> Result<Arc<Session>> {
        let inner = self.inner()?;
        inner.core_crypto.mls.read().await.as_ref().cloned().ok_or(
            RecursiveError::context("Getting mls session from transaction context")(
                mls::session::Error::MlsNotInitialized,
            )
            .into(),
        )
    }

    #[cfg(test)]
    pub(crate) async fn set_session_if_exists(&self, new_session: &Arc<Session>) {
        let Ok(inner) = self.inner() else {
            return;
        };
        let mut guard = inner.core_crypto.mls.write().await;
        if guard.as_ref().is_some() {
            *guard = Some(new_session.clone())
        }
    }

    pub(crate) async fn mls_transport(&self) -> Result<Arc<dyn MlsTransport + 'static>> {
        Ok(self.session().await?.transport.clone())
    }

    /// Clones the [MlsProvider].
    pub async fn mls_provider(&self) -> Result<MlsProvider> {
        Ok(self.session().await?.mls_provider.clone())
    }

    pub(crate) fn database(&self) -> Result<Arc<Database>> {
        let inner = self.inner()?;
        Ok(inner.core_crypto.database.clone())
    }

    pub(crate) async fn pki_environment(&self) -> Result<Arc<PkiEnvironment>> {
        let inner = self.inner()?;
        inner
            .core_crypto
            .pki_environment
            .read()
            .await
            .as_ref()
            .map(Clone::clone)
            .ok_or(Error::PkiEnvironmentUnset)
    }

    pub(crate) async fn mls_groups(&self) -> Result<MutexGuardArc<ConversationCache>> {
        Ok(self.session().await?.conversation_cache.lock_arc().await)
    }

    pub(crate) async fn queue_epoch_changed(&self, conversation_id: ConversationId, epoch: u64) -> Result<()> {
        let inner = self.inner()?;
        inner.pending_epoch_changes.lock().await.push((conversation_id, epoch));
        Ok(())
    }

    /// Commits the transaction, meaning it takes all the enqueued operations and persist them into
    /// the keystore. After that the internal state is switched to invalid, causing errors if
    /// something is called from this object.
    ///
    /// If another operation is still running on this transaction, this rolls back instead, and fails with
    /// [`Error::OperationInFlight`].
    pub async fn finish(&self) -> Result<()> {
        let (inner, operation_in_flight) = self.take_inner()?;
        let TransactionContextInner {
            core_crypto,
            pending_epoch_changes,
            transaction: tx,
            ..
        } = &*inner;

        let commit_result = if operation_in_flight {
            // We can't wait for the operation, and committing now might persist only a part of it.
            let _ = tx.rollback();
            Err(Error::OperationInFlight)
        } else {
            tx.commit()
                .await
                .map_err(KeystoreError::wrap("commiting transaction"))
                .map_err(Into::into)
        };

        if commit_result.is_ok() {
            // release both locks before awaiting: the observer is foreign code
            let session = core_crypto.mls.read().await.clone();
            if let Some(session) = session {
                // We need owned values, so we could just clone the conversation ids, but we don't need the events
                // anymore, so taking the vector works, too.
                let epoch_changes = std::mem::take(&mut *pending_epoch_changes.lock().await);
                for (conversation_id, epoch) in epoch_changes {
                    session.notify_epoch_changed(conversation_id, epoch).await;
                }
            }
            // if not, we still drop the pending changes at the end of this function
        } else {
            // Commit failed: the keystore is back to its pre-transaction state, but the in-memory
            // caches may have absorbed mutations that never made it to disk. Clear them
            // so subsequent reads load fresh state from the keystore.
            Self::clear_caches(core_crypto).await;
        }

        commit_result
    }

    /// Aborts the transaction, meaning it discards all the enqueued operations.
    /// After that the internal state is switched to invalid, causing errors if
    /// something is called from this object.
    ///
    /// Operations which are still running fail the next time they use the database.
    pub async fn abort(&self) -> Result<()> {
        let (inner, _) = self.take_inner()?;

        // Don't rely on dropping the transaction: an operation in flight would keep it alive.
        let rollback_result = inner
            .transaction
            .rollback()
            .map_err(KeystoreError::wrap("rolling back transaction"))
            .map_err(Into::into);

        // Drop any in-memory state mutated during this transaction; it never reached
        // the keystore and would otherwise diverge from disk after rollback.
        Self::clear_caches(&inner.core_crypto).await;

        rollback_result
    }

    /// Initializes the MLS client of [super::CoreCrypto].
    pub async fn mls_init(&self, session_id: ClientId, transport: Arc<dyn MlsTransport>) -> Result<()> {
        let database = self.database()?;
        let pki_env = self.pki_environment().await.ok();
        let mls_provider = MlsProvider::new_with_pki_env(database.clone(), pki_env);
        let session = Session::new(session_id.clone(), mls_provider, database.into(), transport);
        self.set_mls_session(session).await?;

        Ok(())
    }

    /// Set the `mls_session` Arc (also sets it on the transaction's CoreCrypto instance)
    pub(crate) async fn set_mls_session(&self, session: Arc<Session>) -> Result<()> {
        let inner = self.inner()?;
        let mut guard = inner.core_crypto.mls.write().await;
        *guard = Some(session);
        Ok(())
    }

    /// see [Session::id]
    pub async fn client_id(&self) -> Result<ClientId> {
        let session = self.session().await?;
        Ok(session.id())
    }

    /// Generates a random byte array of the specified size
    pub async fn random_bytes(&self, len: usize) -> Result<Vec<u8>> {
        use openmls_traits::random::OpenMlsRand as _;
        self.mls_provider()
            .await?
            .crypto()
            .random_vec(len)
            .map_err(OpenMlsError::wrap("generating random vector"))
            .map_err(Into::into)
    }

    /// Set arbitrary data to be retrieved by [TransactionContext::get_data].
    /// This is meant to be used as a check point at the end of a transaction.
    /// The data should be limited to a reasonable size.
    pub fn set_data(&self, data: Vec<u8>) -> Result<()> {
        let inner = self.inner()?;
        ConsumerData::from(data)
            .save(inner.transaction())
            .map_err(KeystoreError::wrap("saving consumer data"))?;
        Ok(())
    }

    /// Get the data that has previously been set by [TransactionContext::set_data].
    /// This is meant to be used as a check point at the end of a transaction.
    pub async fn get_data(&self) -> Result<Option<Vec<u8>>> {
        let inner = self.inner()?;
        match inner.transaction.get_unique::<ConsumerData>().await {
            Ok(maybe_data) => Ok(maybe_data.map(Arc::unwrap_or_clone).map(Into::into)),
            Err(CryptoKeystoreError::NotFound(..)) => Ok(None),
            Err(err) => Err(KeystoreError::wrap("finding unique consumer data")(err).into()),
        }
    }
}

impl TransactionContextInner {
    pub(crate) fn transaction(&self) -> &core_crypto_keystore::Transaction {
        &self.transaction
    }
}
