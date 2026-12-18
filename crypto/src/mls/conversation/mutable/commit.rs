//! The methods in this module all produce or handle commits.

use std::{borrow::Borrow, collections::HashMap};

use openmls::{
    group::CommitMessageBundle,
    prelude::{
        CredentialWithKey, KeyPackage, KeyPackageIn, LeafNodeParameters, NewSignerBundle, Proposal, ReInitProposal,
    },
};
use openmls_traits::OpenMlsProvider as _;

use super::history_sharing::HistoryClientUpdateOutcome;
use crate::{
    CipherSuite, ClientId, ClientIdRef, Commit, ConversationConfiguration, ConversationId, CredentialRef,
    DecryptedMessage, GroupInfoBundle, OpenMlsError, RecursiveError,
    mls::{
        conversation::{ConversationMut, Error, Result, commit::CommitBundle},
        credential::{
            Credential, ext::CredentialExt as _, identity::credential_client_id, validation::validate_key_packages,
        },
    },
};

impl ConversationMut {
    pub(super) async fn send_and_merge_commit(&mut self, commit: CommitBundle) -> Result<()> {
        let history_client_update_result = self.update_history_client().await?;
        if history_client_update_result == HistoryClientUpdateOutcome::CommitSentAndMerged {
            return Ok(());
        }

        if let Err(send_err) = self.send_commit(commit).await {
            // If the delivery service may have accepted the commit, keep it pending: its commit for this epoch arrives
            // later, and either matches ours and merges it, or replaces it. On a rejection, clean up, but don't let
            // that cleanup result override the outer result.
            if Error::was_rejected_by_ds(&send_err)
                && let Err(cleanup_error) = self.clear_pending_commit().await
            {
                log::warn!(
                    cleanup_error:err;
                    "failed to clear the pending commit after the delivery service rejected it"
                );
            }
            return Err(send_err);
        }
        self.merge_commit().await.map(|_| ())
    }

    /// Merge the pending commit, returning the [`Commit`] or [`Reinit`][crate::Reinit] produced.
    ///
    /// This adapts [Self::commit_accepted] to return a type compatible with
    /// [crate::mls::conversation::ConversationMut::decrypt_message], and also
    /// ensures that the epoch change is propagated.
    pub(crate) async fn merge_commit(&mut self) -> Result<DecryptedMessage> {
        let reinit_proposal = self.commit_accepted().await?;

        self.tx_context
            .queue_epoch_changed(self.id.clone(), self.epoch().await)
            .await
            .map_err(RecursiveError::context("queueing epoch changed notification"))?;

        let group = self.group().await;

        let own_leaf = group
            .own_leaf_node()
            .ok_or(Error::MlsGroupInvalidState("own_leaf is None"))?;

        // We return self identity here, probably not necessary to check revocation
        let own_leaf_credential_with_key = CredentialWithKey {
            credential: own_leaf.credential().clone(),
            signature_key: own_leaf.signature_key().clone(),
        };
        let pki_env = self.mls_provider().await?.authentication_service().pki_env().await;
        let identity = own_leaf_credential_with_key
            .extract_identity(self.cipher_suite().await.signature_algorithm(), pki_env.as_deref())
            .await
            .map_err(RecursiveError::context("extracting identity"))?;

        let decrypted_message = match reinit_proposal {
            Some(reinit_proposal) => self.reinit_message(&reinit_proposal, identity),
            None => DecryptedMessage::Commit(Commit {
                is_active: group.is_active(),
                identity,
            }),
        };

        Ok(decrypted_message)
    }

    /// Send the commit via [crate::MlsTransport] and handle the response.
    pub(super) async fn send_commit(&mut self, commit: CommitBundle) -> Result<()> {
        let transport = self.transport().await?;

        transport
            .send_commit_bundle(commit)
            .await
            .map_err(RecursiveError::context("sending commit bundle"))
            .map_err(Into::into)
    }

    /// Adds new members to the group/conversation
    pub async fn add_members(&mut self, key_packages: Vec<KeyPackageIn>) -> Result<()> {
        let commit = self.add_members_inner(key_packages).await?;

        self.send_and_merge_commit(commit).await?;

        Ok(())
    }

    pub(super) async fn add_members_inner(&mut self, key_packages: Vec<KeyPackageIn>) -> Result<CommitBundle> {
        self.ensure_no_pending_commit().await?;
        let mls_provider = self.mls_provider().await?;
        let credential = self.credential().await?;

        let key_packages =
            validate_key_packages(&mls_provider, key_packages)
                .await
                .map_err(RecursiveError::mls_credential(
                    "validating the key packages of the members to add",
                ))?;

        self.mutate_group(async |provider, group, _| {
            let signer = &credential.signer();
            let (commit, welcome, group_info) = group.add_members(provider, signer, &key_packages).map_err(|err| {
                if Self::err_is_duplicate_signature_key(&err) {
                    Self::clients_with_duplicate_signature_keys(&key_packages)
                        .map(|affected_clients| Error::DuplicateSignature { affected_clients })
                        .unwrap_or_else(|e| e)
                } else {
                    OpenMlsError::wrap("group add members")(err).into()
                }
            })?;

            Ok(CommitBundle {
                commit,
                welcome: Some(welcome),
                group_info: Self::group_info(group_info)?,
                encrypted_message: None,
            })
        })
        .await
    }

    fn err_is_duplicate_signature_key(
        err: &openmls::prelude::AddMembersError<core_crypto_keystore::CryptoKeystoreError>,
    ) -> bool {
        matches!(
            err,
            openmls::prelude::AddMembersError::CreateCommitError(
                openmls::prelude::CreateCommitError::ProposalValidationError(
                    openmls::prelude::ProposalValidationError::DuplicateSignatureKey
                )
            )
        )
    }

    fn clients_with_duplicate_signature_keys(key_packages: &[KeyPackage]) -> Result<Vec<(ClientId, ClientId)>> {
        let mut seen_signature_keys = HashMap::new();
        let mut duplicate_pairs = Vec::new();

        for key_package in key_packages {
            let signature_key = key_package.leaf_node().signature_key().as_slice().to_vec();

            let client_id: ClientId = credential_client_id(key_package.leaf_node().credential())
                .map_err(RecursiveError::mls_credential("reading a member's identity"))?
                .as_slice()
                .try_into()
                .map_err(RecursiveError::context("client id from bytes"))?;

            if let Some(previous_client_id) = seen_signature_keys.insert(signature_key, client_id.clone()) {
                duplicate_pairs.push((previous_client_id, client_id));
            }
        }

        Ok(duplicate_pairs)
    }

    /// Removes clients from the group/conversation.
    ///
    /// # Arguments
    /// * `id` - group/conversation id
    /// * `clients` - list of client ids to be removed from the group
    pub async fn remove_members(&mut self, clients: &[impl Borrow<ClientIdRef>]) -> Result<()> {
        self.remove_members_or_history_clients(clients.iter().map(|e| e.borrow().as_ref()))
            .await
    }

    pub(crate) async fn remove_members_or_history_clients(
        &mut self,
        clients: impl Iterator<Item = &[u8]> + Clone,
    ) -> Result<()> {
        self.ensure_no_pending_commit().await?;
        let credential = self.credential().await?;
        let signer = &credential.signer();
        let (commit, welcome, group_info) = self
            .mutate_group(async |provider, group, _| {
                let members = group
                    .members()
                    .filter_map(|member| {
                        // A member whose identity can't be read isn't one of the clients to remove.
                        let identity = credential_client_id(&member.credential).ok()?;
                        clients
                            .clone()
                            .any(|client_id| client_id == identity.as_slice())
                            .then_some(member.index)
                    })
                    .collect::<Vec<_>>();
                group
                    .remove_members(provider, signer, &members)
                    .map_err(OpenMlsError::wrap("group remove members"))
                    .map_err(Into::into)
            })
            .await?;

        let group_info = Self::group_info(group_info)?;

        self.send_and_merge_commit(CommitBundle {
            commit,
            welcome,
            group_info,
            encrypted_message: None,
        })
        .await
    }

    /// Self updates the own leaf node and automatically commits. Pending proposals will be committed.
    pub async fn update_key_material(&mut self) -> Result<()> {
        let credential = self.credential().await?;
        let commit = self.set_credential_inner(&credential).await?;
        self.send_and_merge_commit(commit).await
    }

    /// Set the referenced credential for this conversation.
    pub async fn set_credential_by_ref(&mut self, credential_ref: &CredentialRef) -> Result<()> {
        let database = self.database()?;
        let credential = credential_ref
            .load(&*database)
            .await
            .map_err(RecursiveError::context("loading credential from ref"))?;
        let commit = self.set_credential_inner(&credential).await?;

        self.send_and_merge_commit(commit).await
    }

    /// Self updates the own leaf node with the given credential and automatically commits. Pending proposals will be
    /// committed.
    pub(crate) async fn set_credential_inner(&mut self, credential: &Credential) -> Result<CommitBundle> {
        self.ensure_no_pending_commit().await?;
        let current_credential = self.credential().await?;
        let new_credential = credential.clone();

        self.mutate_group(async |provider, group, _| {
            let leaf_node = group
                .own_leaf_node()
                .ok_or(Error::MlsGroupInvalidState("own leaf node not found"))?;
            let new_credential_with_key = new_credential.to_mls_credential_with_key();
            let credential_unchanged = leaf_node.credential() == &new_credential_with_key.credential
                && leaf_node.signature_key() == &new_credential_with_key.signature_key;

            // A self-update with an unchanged credential still renews our encryption key. A new credential comes with
            // its own signature key: the commit is signed with the key we have now, and our new leaf node with the
            // new one.
            let bundle = if credential_unchanged {
                group.self_update(provider, &current_credential.signer(), LeafNodeParameters::default())
            } else {
                group.self_update_with_new_signer(
                    provider,
                    &current_credential.signer(),
                    NewSignerBundle {
                        signer: &new_credential.signer(),
                        credential_with_key: new_credential_with_key,
                    },
                    LeafNodeParameters::default(),
                )
            }
            .map_err(OpenMlsError::wrap("group self update"))?;

            Self::commit_bundle(bundle)
        })
        .await
    }

    /// Our [CommitBundle] for a commit openmls has staged.
    pub(crate) fn commit_bundle(bundle: CommitMessageBundle) -> Result<CommitBundle> {
        let welcome = bundle.to_welcome_msg();
        let (commit, _, group_info) = bundle.into_contents();
        Ok(CommitBundle {
            welcome,
            commit,
            group_info: Self::group_info(group_info)?,
            encrypted_message: None,
        })
    }

    /// Commits all pending proposals of the group
    pub async fn commit_pending_proposals(&mut self) -> Result<()> {
        self.ensure_no_pending_commit().await?;
        let commit = self.commit_pending_proposals_inner().await?;
        let Some(commit) = commit else {
            return Ok(());
        };
        self.send_and_merge_commit(commit).await
    }

    pub(crate) async fn commit_pending_proposals_inner(&mut self) -> Result<Option<CommitBundle>> {
        if self.group().await.pending_proposals().next().is_none() {
            return Ok(None);
        }

        let credential = self.credential().await?;

        let (commit, welcome, openmls_group_info) = self
            .mutate_group(async |provider, group, _| {
                let signer = &credential.signer();
                group
                    .commit_to_pending_proposals(provider, signer)
                    .map_err(OpenMlsError::wrap("group commit to pending proposals"))
                    .map_err(Into::into)
            })
            .await?;
        let group_info = GroupInfoBundle::try_new_full_plaintext(
            openmls_group_info.expect("creating a commit always produces a group info"),
        )?;

        Ok(Some(CommitBundle {
            welcome,
            commit,
            group_info,
            encrypted_message: None,
        }))
    }

    pub(crate) async fn commit_inline_proposals(
        &mut self,
        proposals: impl IntoIterator<Item = Proposal>,
    ) -> Result<Option<CommitBundle>> {
        let mut proposals = proposals.into_iter().peekable();
        if proposals.peek().is_none() {
            return Ok(None);
        }

        let credential = self.credential().await?;

        self.mutate_group(async |provider, group, _| {
            let signer = &credential.signer();
            // Commit only these proposals; any pending ones stay pending.
            let bundle = group
                .commit_builder()
                .consume_proposal_store(false)
                .add_proposals(proposals)
                .load_psks(provider.storage())
                .map_err(OpenMlsError::wrap("loading psks for commit to inline proposals"))?
                .build(provider.rand(), provider.crypto(), signer, |_| true)
                .map_err(OpenMlsError::wrap("building commit to inline proposals"))?
                .stage_commit(provider)
                .map_err(OpenMlsError::wrap("staging commit to inline proposals"))?;
            Self::commit_bundle(bundle)
        })
        .await
        .map(Some)
    }

    /// Reinit the conversation. To switch cipher suites, provide a `cipher_suite` other than the current one.
    ///
    /// The successor keeps this conversation's external senders, so if there are any, `cipher_suite` must use the
    /// same signature scheme as the current one.
    pub async fn reinit(&mut self, new_id: ConversationId, cipher_suite: CipherSuite) -> Result<()> {
        // This conversation exists too, so this also refuses its own id. Once the commit is sent, nobody could create
        // or join a successor with an id that's taken, and the conversation would stay suspended.
        if self
            .tx_context
            .conversation_exists(&new_id, None)
            .await
            .map_err(RecursiveError::transaction(
                "checking whether the successor's id is taken",
            ))?
        {
            return Err(Error::CallerError(
                "the successor's id is taken by an existing conversation",
            ));
        }

        let reinit_proposal = {
            let group = self.group().await;
            let extensions = group.public_group().group_context().extensions().clone();
            // The successor keeps these extensions, so its external senders keep their keys. Those only verify in
            // the signature scheme they were made for.
            if extensions.external_senders().is_some_and(|senders| !senders.is_empty())
                && cipher_suite.signature_algorithm() != group.ciphersuite().signature_algorithm()
            {
                return Err(Error::CallerError(
                    "a conversation with external senders can't be reinitialized to another signature scheme",
                ));
            }

            let version = ConversationConfiguration::DEFAULT_PROTOCOL_VERSION;
            let group_id = openmls::group::GroupId::from_slice(new_id.as_ref().as_ref());
            ReInitProposal::new(group_id, version, *cipher_suite, extensions)
        };

        let commit_bundle = self
            .commit_inline_proposals([Proposal::re_init(reinit_proposal)])
            .await?
            .expect("we passed a proposal, so there is a commit");
        self.send_and_merge_commit(commit_bundle).await
    }
}
