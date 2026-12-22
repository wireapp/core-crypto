use std::sync::Arc;

use openmls::prelude::group_info::VerifiableGroupInfo;
use wire_e2e_identity::IdentityStatus;

use super::{
    CredentialType, DecryptedMessagesExt as _, MessageExt as _, MlsTransportTestExt, SessionContext, TestContext,
    TestError,
};
use crate::{
    ConversationId, CredentialRef, E2eiConversationState, RecursiveError,
    mls::{
        conversation::ConversationMut,
        credential::{Credential, ext::CredentialExt as _, identity::credential_client_id},
    },
};

mod commit;
pub(crate) mod operation_guard;
mod proposal;

use operation_guard::TestOperation;

#[derive(derive_more::AsRef)]
pub struct TestConversation<'a> {
    pub(crate) case: &'a TestContext,
    #[as_ref]
    pub(crate) id: ConversationId,
    pub(crate) members: Vec<&'a SessionContext>,
    history_client: Option<SessionContext>,
    proposals: Vec<TestOperation<'a>>,
    actor_index: Option<usize>,
}

impl<'a> TestConversation<'a> {
    /// Create a new test conversation with parameters inherited from the [TestContext].
    pub fn new(case: &'a TestContext, creator: &'a SessionContext) -> Self {
        Self::new_with_credential(case, creator, &creator.initial_credential)
    }

    /// Like [Self::new], but with the provided [CredentialType].
    pub fn new_with_credential(
        case: &'a TestContext,
        creator: &'a SessionContext,
        credential_ref: &CredentialRef,
    ) -> Self {
        let id = super::conversation_id();
        creator
            .transaction
            .new_conversation(&id, credential_ref, case.cfg.clone())
            .unwrap();

        Self {
            case,
            id,
            members: vec![creator],
            history_client: None,
            proposals: vec![],
            actor_index: None,
        }
    }

    /// Use this if you have created a conversation before and want to create a `TestConversation` instance of that
    /// conversation.
    pub async fn new_from_existing(
        case: &'a TestContext,
        id: ConversationId,
        members: impl Into<Vec<&'a SessionContext>>,
    ) -> Self {
        let conversation = Self {
            case,
            id,
            members: members.into(),
            history_client: None,
            proposals: vec![],
            actor_index: None,
        };
        assert!(conversation.is_functional_and_contains(conversation.members()).await);
        conversation
    }

    /// The [ConversationId] the underlying conversation was created with.
    pub fn id(&self) -> &ConversationId {
        &self.id
    }

    pub(crate) fn export_group_info(&self) -> VerifiableGroupInfo {
        let credential = self.credential();
        let conversation = self.guard();
        let group = &conversation.group();

        let gi = group
            .export_group_info(self.actor().session().mls_provider.crypto(), &credential.signer(), true)
            .unwrap();
        gi.group_info().unwrap()
    }

    /// Find the actor's credential used in this conversation.
    pub(crate) fn credential(&self) -> Arc<Credential> {
        let conversation = self.guard();
        conversation.find_current_credential().expect("expecting credential")
    }

    /// Count the members. Also, assert that the count is the same from the point of view of every member.
    pub async fn member_count(&self) -> usize {
        let member_count = self.members().count();

        let member_counts_match = futures_util::future::join_all(self.members().map(async |member| {
            let member_guard = self.guard_of(member);
            member_guard.members().len()
        }))
        .await
        .iter()
        .all(|count| *count == member_count);
        assert!(member_counts_match);
        member_count
    }

    /// Let a conversation member provide the member count (according to their current state).
    pub fn members_counted_by(&self, member: &SessionContext) -> usize {
        let member_guard = self.guard_of(member);
        member_guard.members().len()
    }

    /// Check if all provided members are members, according to the state maintained in [Self].
    pub fn are_members(&self, members_to_check: impl IntoIterator<Item = &'a SessionContext>) -> bool {
        let member_ids: Vec<_> = self.members().map(|member| member.get_client_id()).collect();
        for member in members_to_check.into_iter() {
            let id = member.get_client_id();
            if !member_ids.contains(&id) {
                return false;
            }
        }
        true
    }

    /// Convenience method to call [Self::are_members] with a single member.
    pub fn is_member(&self, member: &SessionContext) -> bool {
        self.are_members([member])
    }

    /// Check if the provided members are in the conversation and all members can talk to one another.
    pub async fn is_functional_and_contains(
        &self,
        members_to_check: impl IntoIterator<Item = &'a SessionContext>,
    ) -> bool {
        self.are_members(members_to_check) && self.is_functional().await
    }

    /// Check if all members can talk to one another.
    pub async fn is_functional(&self) -> bool {
        let result_futures = self.members().enumerate().flat_map(|(idx, member)| {
            self.members()
                .enumerate()
                .filter(move |(other_idx, _)| idx < *other_idx)
                .map(async move |(_, other_member)| self.can_talk(member, other_member))
        });

        futures_util::future::join_all(result_futures)
            .await
            .iter()
            .all(|members_can_talk| *members_can_talk)
    }

    fn try_one_way_communicate(
        &self,
        sender: &SessionContext,
        receiver: &SessionContext,
    ) -> crate::test_utils::Result<()> {
        let mut sender_guard = sender
            .transaction
            .conversation(&self.id)
            .map_err(RecursiveError::context("getting conversation by id"))?;
        let mut receiver_guard = receiver
            .transaction
            .conversation(&self.id)
            .map_err(RecursiveError::context("getting conversation by id"))?;
        let msg = b"Hello other";
        let encrypted = sender_guard
            .encrypt_message(msg)
            .map_err(RecursiveError::context("encrypting message; sender -> receiver"))?;
        let decrypted = receiver_guard
            .decrypt_message(encrypted)
            .map_err(RecursiveError::context("decrypting message; receiver <- sender"))?
            .into_single_decrypted()
            .into_application_message()
            .map_err(|_| TestError::ImplementationError)?
            .plaintext;

        assert_eq!(&msg[..], &decrypted[..]);
        Ok(())
    }

    /// Check if one member can exchange application messages with another
    pub(crate) fn can_talk(&self, member: &SessionContext, other_member: &SessionContext) -> bool {
        self.can_one_way_communicate(member, other_member) && self.can_one_way_communicate(other_member, member)
    }

    pub(crate) fn can_one_way_communicate(&self, sender: &SessionContext, receiver: &SessionContext) -> bool {
        self.try_one_way_communicate(sender, receiver).is_ok()
    }

    /// Get the current acting member, i.e., the member on whose behalf the following operation will be performed.
    /// After each operation, this will reset to the creator.
    pub fn actor(&self) -> &SessionContext {
        self.members[self.actor_index()]
    }

    fn actor_index(&self) -> usize {
        self.actor_index.unwrap_or_default()
    }

    /// Execute the next operation on bahalf of the provided member.
    /// This will reset to the conversation creator once the operation is distributed via
    /// [OperationGuard::notify_members] or finished via [OperationGuard::finish].
    pub fn acting_as(mut self, actor: &SessionContext) -> Self {
        let actor_index = self.member_index(actor);
        self.actor_index = Some(actor_index);
        self
    }

    /// All members of this conversation.
    ///
    /// The creator is always the first member returned (if they're still a member).
    pub fn members(&self) -> impl Iterator<Item = &SessionContext> {
        self.members.iter().copied().chain(self.history_client.as_ref())
    }

    /// Convenience function to get the mls transport of the actor.
    pub fn transport(&self) -> Arc<dyn MlsTransportTestExt> {
        self.actor().mls_transport()
    }

    /// Convenience function to get the conversation guard of this conversation.
    ///
    /// The guard belongs to the current actor.
    pub fn guard(&self) -> ConversationMut {
        self.guard_of(self.actor())
    }

    /// Get the conversation guard of this conversation, from the point of view of the
    /// member.
    pub fn guard_of(&self, member: &'a SessionContext) -> ConversationMut {
        member.transaction.conversation(&self.id).unwrap()
    }

    /// The verification state of the conversation, according to the state of [Self::actor].
    pub fn e2ei_state(&self) -> E2eiConversationState {
        self.e2ei_state_of(self.actor())
    }

    /// Like [Self::e2ei_state], but from the point of view of a different member.
    pub fn e2ei_state_of(&self, member: &'a SessionContext) -> E2eiConversationState {
        self.guard_of(member).e2ei_conversation_state().unwrap()
    }

    /// Like [Self::e2ei_state], but via the`GroupInfo exported by [Self::actor].
    pub fn e2ei_state_via_group_info(&self) -> E2eiConversationState {
        let gi = self.export_group_info();

        self.actor()
            .transaction
            .get_credential_in_use(gi, CredentialType::X509)
            .unwrap()
    }

    /// The pending proposal count of the actor
    pub fn pending_proposal_count(&self) -> usize {
        self.pending_proposal_count_of(self.actor())
    }

    /// The pending proposal count of a specific member
    pub fn pending_proposal_count_of(&self, member: &SessionContext) -> usize {
        let guard = self.guard_of(member);
        guard.group().pending_proposals().count()
    }

    /// Check if the conversation has pending proposals
    pub fn has_pending_proposals(&self) -> bool {
        let guard = self.guard();
        guard.group().pending_proposals().next().is_some()
    }

    /// Check if the conversation has a pending commit
    pub fn has_pending_commit(&self) -> bool {
        let guard = self.guard();
        guard.group().pending_commit().is_some()
    }

    fn member_index(&self, member: &SessionContext) -> usize {
        let member_id = member.session().id();

        // can't use `Iterator::position` because getting the id is async
        let mut member_idx = None;
        for (idx, member) in self.members().enumerate() {
            let joiner_id = member.session().id();
            if joiner_id == member_id {
                member_idx = Some(idx);
                break;
            }
        }

        member_idx.expect("could find the member in this conversation")
    }

    /// Get the actor's HPKE public key used in this conversation
    pub(crate) fn encryption_public_key(&self) -> Vec<u8> {
        let client_id = self.actor().get_client_id();
        let guard = self.guard();
        guard
            .group()
            .members()
            .find(|k| credential_client_id(&k.credential).unwrap().as_ref() == client_id.as_bytes())
            .unwrap()
            .encryption_key
    }

    /// Checks if the handle/name match with the conversation credential and the given credential
    pub(crate) fn verify_credential_handle_and_name(
        &self,
        new_handle: &str,
        new_display_name: &str,
        credential_ref: &CredentialRef,
    ) {
        let new_handle = format!("wireapp://%40{new_handle}@wire.com");
        // verify the identity in..
        // the MLS group
        let cid = self.actor().get_client_id();
        let guard = self.guard();
        let group_identities = guard.get_device_identities(std::slice::from_ref(&cid)).unwrap();
        let group_identity = group_identities.first().unwrap();
        assert_eq!(group_identity.client_id.clone().unwrap().as_bytes(), cid.as_bytes());
        assert_eq!(
            group_identity.x509_identity.as_ref().unwrap().display_name,
            new_display_name
        );
        assert_eq!(group_identity.x509_identity.as_ref().unwrap().handle, new_handle);
        assert_eq!(group_identity.status, IdentityStatus::Valid);
        assert!(!group_identity.thumbprint.is_empty());

        // the given credential ref
        let database = self.actor().transaction.database().unwrap();
        let credential = credential_ref.load(&*database).unwrap();
        let mls_credential_with_key = credential.to_mls_credential_with_key();
        let signature_scheme = self.case.signature_scheme();
        let session = self.actor().session();
        let pki_env = session.mls_provider.authentication_service().pki_env();
        let local_identity = mls_credential_with_key
            .extract_identity(signature_scheme, pki_env.as_deref())
            .unwrap();

        assert_eq!(&local_identity.client_id.unwrap().as_bytes(), &cid.as_bytes());
        assert_eq!(
            local_identity.x509_identity.as_ref().unwrap().display_name,
            new_display_name
        );
        assert_eq!(local_identity.x509_identity.as_ref().unwrap().handle, new_handle);
        assert_eq!(local_identity.status, IdentityStatus::Valid);
        assert!(!local_identity.thumbprint.is_empty());

        let signature_key = mls_credential_with_key.signature_key;
        let mls_credential = mls_credential_with_key.credential;
        let credential = openmls::prelude::CredentialWithKey {
            credential: mls_credential,
            signature_key,
        };

        assert_eq!(
            credential_client_id(&credential.credential).unwrap().as_ref(),
            cid.as_bytes()
        );
        let keystore_identity = credential
            .extract_identity(signature_scheme, pki_env.as_deref())
            .unwrap();
        assert_eq!(
            keystore_identity.x509_identity.as_ref().unwrap().display_name,
            new_display_name
        );
        assert_eq!(keystore_identity.x509_identity.as_ref().unwrap().handle, new_handle);
        assert_eq!(keystore_identity.status, IdentityStatus::Valid);
        assert!(!keystore_identity.thumbprint.is_empty());
    }
}
