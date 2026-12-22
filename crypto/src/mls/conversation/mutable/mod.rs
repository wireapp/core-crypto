mod commit;
pub(crate) mod decrypt;
mod encrypt;
mod group_mutation;
mod history_sharing;
mod merge;
mod own_commit;
mod proposal;
mod record_epoch_data;
mod reinit;
mod tnt;
mod wipe;

use std::sync::Arc;

use core_crypto_keystore::Database;
use openmls::prelude::group_info::GroupInfo;

pub use self::tnt::TargetedMessagePolicy;
pub(crate) use self::tnt::TntMessageCounter;
use super::{Error, Result};
use crate::{
    GroupInfoBundle, MlsProvider, MlsTransport, RecursiveError, Session,
    mls::{conversation::Conversation, credential::Credential},
    transaction_context::{TransactionContext, inner_guard::InnerGuard},
};

/// A mutable view of an MLS conversation.
///
/// The conversation is ultimately owned by the conversation
/// cache, but we take an `Arc` here so that we don't have to tie
/// the lifetime of the guard to the cache.
///
/// More generally, the conversation guard gives us convenient mutable accesses to a single
/// conversation. This in turn means that we don't have to duplicate the entire
/// conversation API on `TransactionContext`.
///
/// Finishing the transaction waits until this is dropped.
#[derive(Debug, derive_more::Constructor, derive_more::Deref)]
pub struct ConversationMut {
    #[deref(forward)]
    inner: Arc<Conversation>,
    tx_context: TransactionContext,
    /// Most operations on a conversation use the transaction several times, and some send something in between.
    _running_operation: InnerGuard,
}

impl ConversationMut {
    async fn transport(&self) -> Result<Arc<dyn MlsTransport>> {
        self.tx_context
            .mls_transport()
            .await
            .map_err(RecursiveError::context("getting transport for conversation guard"))
            .map_err(Into::into)
    }

    fn database(&self) -> Result<Arc<Database>> {
        self.tx_context
            .database()
            .map_err(RecursiveError::context("getting database from context"))
            .map_err(Into::into)
    }

    async fn mls_provider(&self) -> Result<MlsProvider> {
        self.tx_context
            .mls_provider()
            .await
            .map_err(RecursiveError::context(
                "acquiring mls provider for conversation guard from tx context",
            ))
            .map_err(Into::into)
    }

    pub(crate) async fn credential(&self) -> Result<Arc<Credential>> {
        self.find_current_credential()
            .await
            .map_err(|_| Error::IdentityInitializationError)
    }

    /// Get access to the MLS session for this guard
    pub(super) async fn session(&self) -> Result<Arc<Session>> {
        self.tx_context
            .session()
            .await
            .map_err(RecursiveError::context("getting session from transaction context"))
            .map_err(Into::into)
    }

    fn group_info(group_info: Option<GroupInfo>) -> Result<GroupInfoBundle> {
        let group_info = group_info.ok_or(Error::MissingGroupInfo)?;
        GroupInfoBundle::try_new_full_plaintext(group_info)
    }
}

#[cfg(test)]
mod test_utils {
    use super::ConversationMut;
    use crate::mls::conversation::Conversation;

    impl ConversationMut {
        /// Replaces the MLS group in memory with the one from keystore.
        pub async fn drop_and_restore(&mut self) {
            let session = self.tx_context.session().await.unwrap();
            let id = self.id();

            let conversation = Conversation::load(&session, id).await.unwrap().unwrap();
            self.tx_context.mls_groups().await.unwrap().insert(conversation);
        }
    }
}
