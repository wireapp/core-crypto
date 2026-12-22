mod clients;
mod commit_delay;
mod credential;
mod duplicate;
mod e2ei;
mod history_sharing;
mod persistence;

use std::sync::{Arc, Weak};

use core_crypto_keystore::{
    Transaction, ancillary::ConversationIdRef as KeystoreConversationIdRef, entities::PersistedMlsGroup,
};
use openmls::group::MlsGroup;
use parking_lot::{RwLock, RwLockReadGuard};

use super::{ConversationIdRef, Error, Result, SecretKey, group_metadata};
use crate::{
    CipherSuite, ConversationConfiguration, ConversationId, CredentialRef, ExternalSender, KeystoreError, OpenMlsError,
    PendingStatus, Session, mls::TntMessageCounter,
};

#[derive(derive_more::Constructor, derive_more::Deref, derive_more::DerefMut, derive_more::Debug)]
pub(crate) struct MlsGroupState {
    #[deref]
    #[deref_mut]
    group: MlsGroup,
    /// The count of transient messages plus targeted messages sent (hereafter `tx`) this epoch.
    /// Supposed to be used when encrypting tnt messages only, and to be reset whenever the mls epoch is
    /// incremented. Do not access this field directly, use [MlsGroupState::obtain_tnt_message_tx_counter] and
    /// [MlsGroupState::reset_tnt_message_tx_counter] only.
    ///
    /// The purpose of these counters is replay protection on the recipient side: we provide the count when sending a
    /// message to a receiver, and they check if the counter is greater than any they've seen before.
    tnt_message_tx_counter: TntMessageCounter,
    /// This group is in a pending state, not yet finalized and ready to process messages.
    pub(crate) pending_status: PendingStatus,
}

impl MlsGroupState {
    pub(crate) fn mls_group(&self) -> &MlsGroup {
        &self.group
    }

    /// Get the transient message sender (tx) counter bound to this conversation after incrementing it.
    pub(in crate::mls::conversation) fn obtain_tnt_message_tx_counter(&mut self) -> Result<TntMessageCounter> {
        self.tnt_message_tx_counter.increment()?;
        Ok(self.tnt_message_tx_counter)
    }

    pub(in crate::mls::conversation) fn reset_tnt_message_tx_counter(&mut self) {
        self.tnt_message_tx_counter = Default::default();
    }

    /// Write what core-crypto keeps about this group to its row.
    ///
    /// openmls writes the group's own state as it changes, so this only covers the credential we present, whether
    /// the group is pending, and the tnt message counter. The row must already exist.
    pub(crate) async fn persist(&self, tx: &Transaction) -> Result<()> {
        let group = self.mls_group();

        // While we are an active member the group itself tells us which credential we present. Once
        // we have been evicted it no longer does: our leaf is gone from the ratchet tree, and our
        // former slot may even have been recycled by a member added in the same commit, in which
        // case `own_leaf_index` resolves to *their* leaf and we would link this conversation to
        // their credential. Being evicted doesn't change which credential we used, so we leave the
        // recorded one alone.
        let credential = if group.is_active() {
            Some(group_metadata::current_credential_pk(group, tx).await?)
        } else {
            None
        };

        PersistedMlsGroup::update_own_columns(
            tx,
            KeystoreConversationIdRef::new(group.group_id().as_slice()),
            credential.as_ref(),
            self.pending_status.is_pending(),
            self.tnt_message_tx_counter.into(),
        )
        .map_err(KeystoreError::wrap("persisting mls group"))?;

        Ok(())
    }
}

/// A Conversation exposes the read-only interface of an MLS conversation.
#[derive(Debug, derive_more::Constructor)]
pub struct Conversation {
    pub(in crate::mls::conversation) id: ConversationId,
    pub(in crate::mls::conversation) group: RwLock<MlsGroupState>,
    configuration: RwLock<ConversationConfiguration>,
    session: Weak<Session>,
}

impl Conversation {
    /// Returns the conversation's ID
    pub fn id(&self) -> &ConversationIdRef {
        self.id.as_ref()
    }

    /// Returns an immutable guard over the underlying MLS group
    pub(crate) async fn group(&self) -> RwLockReadGuard<'_, MlsGroupState> {
        self.group.read().await
    }

    /// Returns the conversation's configuration
    pub async fn configuration(&self) -> RwLockReadGuard<'_, ConversationConfiguration> {
        self.configuration.read().await
    }

    /// Returns current epoch of the MLS group
    pub async fn epoch(&self) -> u64 {
        self.group().await.epoch().as_u64()
    }

    /// Returns this conversation's cipher suite
    pub async fn cipher_suite(&self) -> CipherSuite {
        self.configuration().await.cipher_suite
    }

    /// Returns a reference to the credential used in this conversation
    pub async fn credential_ref(&self) -> Result<CredentialRef> {
        let credential = self
            .find_current_credential()
            .await
            .map_err(|_| Error::IdentityInitializationError)?;
        Ok(CredentialRef::from_credential(&credential))
    }

    /// Upgrades a reference to this conversation's session.
    ///
    /// Be _very careful_ about cloning the returned `Arc`. A conversation only holds a weak reference to ensure
    /// we don't form a reference cycle; don't let the produced `Arc` outlive this conversation, or these cycles
    /// will be reintroduced.
    pub(in crate::mls::conversation) fn session(&self) -> Result<Arc<Session>> {
        self.session.upgrade().ok_or(Error::SessionDropped)
    }

    /// Derives a new key from the one in the group, to be used elsewhere.
    ///
    /// # Arguments
    /// * `key_length` - the length of the key to be derived. If the value is higher than the bounds of `u16` or the
    ///   context hash * 255, an error will be returned
    ///
    /// # Errors
    /// OpenMls secret generation error
    pub async fn export_secret_key(&self, key_length: usize) -> Result<SecretKey> {
        const EXPORTER_LABEL: &str = "exporter";
        const EXPORTER_CONTEXT: &[u8] = &[];
        self.group()
            .await
            .export_secret(
                self.session()?.mls_provider.crypto(),
                EXPORTER_LABEL,
                EXPORTER_CONTEXT,
                key_length,
            )
            .map(|secret| secret.as_slice().to_vec().into())
            .map_err(OpenMlsError::wrap("exporting secret key"))
            .map_err(Into::into)
    }

    /// Returns an iterator over all external senders present in an `MlsGroupState`.
    fn get_external_sender_from_group(group: &MlsGroup) -> impl Iterator<Item = ExternalSender> {
        group
            .extensions()
            .external_senders()
            .into_iter()
            .flatten()
            .cloned()
            .map(Into::into)
    }

    /// Returns the first external sender present in this group.
    ///
    /// This should be used to initialize a subconversation
    pub async fn get_external_sender(&self) -> Result<ExternalSender> {
        let group = self.group().await;
        Self::get_external_sender_from_group(&group)
            .next()
            .ok_or(Error::MissingExternalSenderExtension)
    }
}

#[cfg(test)]
mod test_utils {
    use openmls::prelude::SignaturePublicKey;

    use super::*;

    impl Conversation {
        pub async fn signature_keys(&self) -> Vec<SignaturePublicKey> {
            let group = self.group().await;
            group
                .members()
                .map(|m| m.signature_key)
                .map(|mpk| SignaturePublicKey::from(mpk.as_slice()))
                .collect()
        }

        pub async fn encryption_keys(&self) -> Vec<Vec<u8>> {
            let group = self.group().await;
            group.members().map(|m| m.encryption_key).collect()
        }

        pub async fn extensions(&self) -> openmls::prelude::Extensions<openmls::prelude::GroupContext> {
            let group = self.group().await;
            group.extensions().to_owned()
        }
    }
}
