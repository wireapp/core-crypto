use log::info;
use obfuscate::Obfuscated;
use openmls::group::QueuedProposal;
use openmls_traits::OpenMlsProvider as _;

use crate::{
    DecryptedMessage, DecryptionOutcome, KeystoreError, Proposal, RejectionReason, WireIdentity,
    mls::conversation::{ConversationMut, Result},
};

/// Handle decryption of a proposal message.
pub(in crate::mls::conversation::mutable::decrypt) fn handle(
    conversation: &mut ConversationMut,
    proposal: QueuedProposal,
    identity: WireIdentity,
) -> Result<DecryptionOutcome> {
    // A proposal reference is a hash of the proposal, so a proposal already pending under this one is the same
    // proposal, received again.
    if conversation
        .group()
        .mls_group()
        .pending_proposals()
        .any(|pending| pending.proposal_reference_ref() == proposal.proposal_reference_ref())
    {
        return Ok(RejectionReason::DuplicateMessage.into());
    }

    let credentials = proposal.proposal().credentials_to_verify().collect::<Vec<_>>();
    if let Some(rejection) = conversation.validate_incoming_credentials(&credentials)? {
        return Ok(rejection.into());
    }

    conversation.mutate_group(|provider, group, id| {
        info!(
            group_id = id.to_owned(),
            sender = Obfuscated::from(proposal.sender()),
            proposals = Obfuscated::from(proposal.proposal());
            "Received proposal"
        );
        group
            .store_pending_proposal(provider.storage(), proposal)
            .map_err(KeystoreError::wrap("storing pending proposal"))?;
        Ok(())
    })?;

    let delay = conversation.compute_next_commit_delay();

    Ok(DecryptedMessage::Proposal(Proposal { delay, identity }).into())
}
