use log::info;
use obfuscate::Obfuscated;
use openmls::group::QueuedProposal;
use openmls_traits::OpenMlsProvider as _;

use crate::{
    DecryptedMessage, KeystoreError, Proposal, WireIdentity,
    mls::conversation::{ConversationMut, Result},
};

/// Handle decryption of a proposal message.
pub(in crate::mls::conversation::mutable::decrypt) async fn handle(
    conversation: &mut ConversationMut,
    proposal: QueuedProposal,
    identity: WireIdentity,
) -> Result<DecryptedMessage> {
    conversation
        .mutate_group(async |provider, group, id| {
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
        })
        .await?;

    let delay = conversation.compute_next_commit_delay().await;

    Ok(DecryptedMessage::Proposal(Proposal { delay, identity }))
}
