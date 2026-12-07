use log::info;
use obfuscate::Obfuscated;
use openmls::group::StagedCommit;

use crate::{
    Commit, DecryptedMessage, DecryptionOutcome, OpenMlsError, RecursiveError, WireIdentity,
    mls::conversation::{ConversationMut, Result},
};

/// Handle decryption of staged commit message.
pub(in crate::mls::conversation::mutable::decrypt) async fn handle(
    conversation: &mut ConversationMut,
    staged_commit: StagedCommit,
    identity: WireIdentity,
) -> Result<DecryptionOutcome> {
    if let Some(rejection) = conversation.validate_commit(&staged_commit).await? {
        return Ok(rejection.into());
    }

    // Merging consumes the staged commit, so take what we log about it first.
    let epoch = staged_commit.group_context().epoch().as_u64();
    let proposals = staged_commit.queued_proposals().cloned().collect::<Vec<_>>();
    let reinit_proposal = staged_commit.reinit_proposal().cloned();

    let (is_active, removed_members, added_members, group_id) = conversation
        .mutate_group(async |provider, group, id| {
            let removed_indices = staged_commit
                .remove_proposals()
                .map(|p| p.remove_proposal().removed())
                .collect::<Vec<_>>();

            let added_credentials = staged_commit
                .add_proposals()
                .map(|p| p.add_proposal().key_package().leaf_node().credential().to_owned())
                .collect::<Vec<_>>();

            let removed_members = ConversationMut::members_at_indices(removed_indices, group);

            group
                .merge_staged_commit(provider, staged_commit)
                .map_err(OpenMlsError::wrap("merge staged commit"))?;

            let added_members = group
                .members()
                .filter_map(|member| added_credentials.contains(&member.credential).then(|| member.clone()))
                .collect::<Vec<_>>();

            let is_active = group.is_active();
            let group_id = id.to_owned();

            Ok((is_active, removed_members, added_members, group_id))
        })
        .await?;

    if let Some(reinit_proposal) = &reinit_proposal {
        conversation.store_reinit_proposal(reinit_proposal)?;
    }

    info!(
        added = Obfuscated::from(&added_members),
        removed = Obfuscated::from(&removed_members),
        group_id,
        epoch,
        proposals:? = proposals.iter().map(Obfuscated::from).collect::<Vec<_>>();
        "Epoch advanced"
    );
    conversation
        .tx_context
        .queue_epoch_changed(conversation.id.to_owned(), epoch)
        .await
        .map_err(RecursiveError::context(
            "queueing epoch change notice handling staged commit",
        ))?;

    let decrypted = match reinit_proposal {
        Some(reinit_proposal) => conversation.reinit_message(&reinit_proposal, identity),
        None => DecryptedMessage::Commit(Commit { is_active, identity }),
    };
    Ok(decrypted.into())
}
