//! Bookkeeping for reinitializing a conversation (RFC 9420 §11.2).
//!
//! Merging a commit with a ReInit proposal suspends the group until its successor exists. openmls needs it again to
//! create or join the successor, so we store it next to the conversation.

use core_crypto_keystore::{
    entities::StoredReInitProposal,
    traits::{EntityDatabaseMutation as _, FetchFromDatabase as _},
};
use openmls::prelude::{KeyPackageIn, ReInitProposal};
use tls_codec::{Deserialize as _, Serialize as _};

use super::{ConversationMut, Error, Result};
use crate::{
    ConversationConfiguration, ConversationId, CredentialRef, DecryptedMessage, KeystoreError, OpenMlsError,
    PendingStatus, ReInit, RecursiveError, TlsCodecError, WireIdentity,
    mls::credential::validation::validate_key_packages,
};

impl ConversationMut {
    /// Create the successor of this conversation, after it committed to a reinit with [`Self::reinit`].
    ///
    /// Call this in a new transaction, once the transaction which sent the reinit commit has been committed. If
    /// creating the successor fails, the conversation stays suspended, and this can be retried.
    ///
    /// `credential_ref` must be in the cipher suite the conversation is reinitialized with. `key_packages` must be in
    /// that cipher suite too, one for each client in this conversation other than ours.
    ///
    /// Once the successor exists, this conversation is deleted. Returns the id of the successor.
    pub async fn complete_reinit(
        &mut self,
        credential_ref: &CredentialRef,
        key_packages: Vec<KeyPackageIn>,
    ) -> Result<ConversationId> {
        let proposal = self
            .reinit_proposal()
            .await?
            .ok_or(Error::CallerError("this conversation hasn't committed to a reinit"))?;
        if *credential_ref.cipher_suite() != proposal.ciphersuite() {
            return Err(Error::CallerError(
                "the credential is not in the cipher suite the conversation is reinitialized with",
            ));
        }
        let new_id = ConversationId::from(proposal.group_id().as_slice());
        let reinit_info = self
            .group()
            .await
            .reinit_info(proposal)
            .ok_or(Error::MlsGroupInvalidState(
                "a conversation which committed to a reinit must be suspended",
            ))?;

        let mls_provider = self.mls_provider().await?;
        let key_packages =
            validate_key_packages(&mls_provider, key_packages)
                .await
                .map_err(RecursiveError::mls_credential(
                    "validating the key packages of the members of the reinitialized conversation",
                ))?;
        let credential = credential_ref
            .load(&*self.database()?)
            .await
            .map_err(RecursiveError::mls_credential(
                "loading the credential for the reinitialized conversation",
            ))?;
        let configuration = ConversationConfiguration {
            cipher_suite: credential_ref.cipher_suite(),
            external_senders: self.configuration().await.external_senders.clone(),
        };

        let tx_context = self.tx_context.clone();
        let context_inner = tx_context
            .inner()
            .map_err(RecursiveError::context("getting tx context to complete a reinit"))?;
        // Creating the successor writes its row and state before the commit is sent. Bundle them, so that a failure
        // leaves neither behind, and the caller can retry even if they carry on with this transaction.
        context_inner
            .with_savepoint(
                "complete_reinit",
                async || {
                    if tx_context
                        .conversation_exists(&new_id, None)
                        .await
                        .map_err(RecursiveError::transaction("checking whether the successor exists"))?
                    {
                        return Err(Error::CallerError("the successor of this conversation already exists"));
                    }
                    tx_context
                        .insert_group_row(&new_id, &credential_ref.keystore_pk(), PendingStatus::Operational)
                        .map_err(RecursiveError::transaction("inserting the row of the successor"))?;

                    let (group, bundle) = ConversationConfiguration::as_openmls_reinit_builder()
                        .reinit(reinit_info)
                        .build_reinit(
                            &mls_provider.with_transaction(context_inner.transaction()),
                            &credential.signature_key_pair,
                            credential.to_mls_credential_with_key(),
                            key_packages,
                        )
                        .map_err(OpenMlsError::wrap("creating the successor of a reinitialized group"))?;
                    let commit = Self::commit_bundle(bundle)?;

                    let mut successor = tx_context
                        .persist_conversation_from_mls_group(group, configuration, PendingStatus::Operational)
                        .await
                        .map_err(RecursiveError::transaction("persisting the successor"))?;

                    // Once the commit is sent, the delivery service has the successor, and a retry would fail. So wipe
                    // first: if sending fails, the savepoint brings this conversation back.
                    self.wipe().await?;
                    successor.send_and_merge_commit(commit).await
                },
                Error::savepoint,
            )
            .await?;

        Ok(new_id)
    }

    /// Store the ReInit proposal this conversation committed to.
    pub(super) fn store_reinit_proposal(&self, proposal: &ReInitProposal) -> Result<()> {
        let proposal = proposal
            .tls_serialize_detached()
            .map_err(TlsCodecError::serialize("reinit proposal"))?;
        let inner = self
            .tx_context
            .inner()
            .map_err(RecursiveError::context("getting tx context to store reinit proposal"))?;
        StoredReInitProposal {
            conversation_id: self.id.as_ref().into(),
            proposal,
        }
        .save(inner.transaction())
        .map_err(KeystoreError::wrap("storing reinit proposal"))?;
        Ok(())
    }

    /// The ReInit proposal this conversation committed to, if it did.
    pub(crate) async fn reinit_proposal(&self) -> Result<Option<ReInitProposal>> {
        let inner = self
            .tx_context
            .inner()
            .map_err(RecursiveError::context("getting tx context to load reinit proposal"))?;
        let Some(stored) = inner
            .transaction()
            .get_borrowed::<StoredReInitProposal>(self.id.keystore())
            .await
            .map_err(KeystoreError::wrap("loading reinit proposal"))?
        else {
            return Ok(None);
        };

        ReInitProposal::tls_deserialize_exact(&stored.proposal)
            .map(Some)
            .map_err(TlsCodecError::deserialize("reinit proposal"))
            .map_err(Into::into)
    }

    /// What decrypting a commit to `proposal` produces.
    pub(super) fn reinit_message(&self, proposal: &ReInitProposal, identity: WireIdentity) -> DecryptedMessage {
        DecryptedMessage::ReInit(ReInit {
            old_conversation_id: self.id.clone(),
            new_conversation_id: ConversationId::from(proposal.group_id().as_slice()),
            cipher_suite: proposal.ciphersuite().into(),
            identity,
        })
    }
}
