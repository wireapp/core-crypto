use openmls::prelude::ExternalProposal;

use super::{
    super::{SessionContext, TestConversation},
    operation_guard::{AddGuard, OperationGuard, Proposal, TestOperation},
};
use crate::mls::credential::identity::credential_client_id;

impl<'a> TestConversation<'a> {
    /// Propose inviting a member and notify all members.
    pub fn invite_proposal_notify(self, session: &'a SessionContext) -> TestConversation<'a> {
        self.invite_proposal(session).notify_members()
    }

    /// Propose inviting a member.
    pub fn invite_proposal(self, new_member: &'a SessionContext) -> OperationGuard<'a, Proposal> {
        let proposer = self.actor();
        let key_package = new_member.new_keypackage(self.case);
        let mut guard = self.guard();
        let proposal = guard.propose_add_member(key_package.into()).unwrap();
        let proposer_index = self.member_index(proposer);
        OperationGuard::new(
            TestOperation::Add(AddGuard {
                new_members: vec![new_member],
            }),
            proposal,
            self,
            [proposer_index],
        )
    }

    /// Propose removing the member and notify all members.
    pub fn remove_proposal_notify(self, member: &'a SessionContext) -> TestConversation<'a> {
        self.remove_proposal(member).notify_members()
    }

    /// Propose removing the member.
    pub fn remove_proposal(self, member: &'a SessionContext) -> OperationGuard<'a, Proposal> {
        let mut guard = self.guard();
        let member_id = member.session().id();
        let member_index = guard
            .mutate_group_test(|_, group, _| {
                Ok(group
                    .members()
                    .find(|member| credential_client_id(&member.credential).unwrap().as_ref() == member_id.as_slice())
                    .map(|member| member.index)
                    .unwrap())
            })
            .unwrap();
        let proposal = guard.propose_remove_member(member_index).unwrap();

        let proposer_index = self.actor_index();
        OperationGuard::new(TestOperation::Remove(member), proposal, self, [proposer_index])
    }

    /// Like [Self::remove_proposal_notify], but by an external actor, the so-called external sender. We're using the
    /// sender index 0.
    pub fn external_remove_proposal_notify(
        self,
        external_actor: &'a SessionContext,
        member: &'a SessionContext,
    ) -> TestConversation<'a> {
        self.external_remove_proposal(external_actor, member).notify_members()
    }

    /// Like [Self::remove_proposal], but by an external actor, the so-called external sender. We're using the sender
    /// index 0.
    pub fn external_remove_proposal(
        self,
        external_actor: &'a SessionContext,
        to_remove: &'a SessionContext,
    ) -> OperationGuard<'a, Proposal> {
        self.external_remove_proposal_with_sender_index(external_actor, 0, to_remove)
    }

    /// Like [Self::external_remove_proposal], but with an explicitly set sender index.
    pub fn external_remove_proposal_with_sender_index(
        self,
        external_actor: &'a SessionContext,
        sender_index: u32,
        to_remove: &'a SessionContext,
    ) -> OperationGuard<'a, Proposal> {
        let client_id = to_remove.get_client_id();
        let to_remove_index = self
            .guard()
            .group()
            .members()
            .find(|k| credential_client_id(&k.credential).unwrap().as_ref() == client_id.as_slice())
            .unwrap()
            .index;
        let sender_index = openmls::prelude::SenderExtensionIndex::new(sender_index);

        let (cs, ct) = (self.case.cipher_suite(), self.case.credential_type);
        let cb = external_actor.find_any_credential(cs, ct);

        let group_id = openmls::group::GroupId::from_slice(self.id().as_ref().as_ref());
        let epoch = self.guard().epoch();
        let proposal = ExternalProposal::new_remove::<crate::mls_provider::MlsProviderRef<'_>>(
            to_remove_index,
            group_id,
            epoch.into(),
            &cb.signer(),
            sender_index,
        )
        .unwrap();
        OperationGuard::new(TestOperation::Remove(to_remove), proposal, self, [])
    }
}
