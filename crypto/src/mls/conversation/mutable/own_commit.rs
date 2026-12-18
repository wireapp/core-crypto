#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use crate::{CredentialRef, RejectionReason, test_utils::*};

    // If there’s a pending commit & it matches the incoming commit: mark pending commit as accepted
    #[apply(all_cred_cipher)]
    pub async fn should_succeed_when_incoming_commit_same_as_pending(case: TestContext) {
        if case.is_basic() {
            return;
        }
        let [alice] = case.sessions().await;
        Box::pin(async move {
            let x509_test_chain = alice.x509_chain_unchecked();

            let conversation = case.create_conversation([&alice]).await;

            assert!(!conversation.has_pending_commit().await);
            let epoch = conversation.guard().await.epoch().await;

            let intermediate_ca = x509_test_chain.find_local_intermediate_ca();

            // In this case Alice will try to rotate her credential but her commit will be denied
            // by the backend (because another commit from Bob had precedence)

            // Alice creates a new Credential, updating her handle/display_name
            let (new_handle, new_display_name) = ("new_alice_wire", "New Alice Smith");
            let credential = alice
                .save_new_credential(&case, new_handle, new_display_name, intermediate_ca)
                .await;

            // create a commit. This will also store it in the store
            let commit_guard = conversation.set_credential_unmerged(&credential).await;
            assert!(commit_guard.conversation().has_pending_commit().await);

            // since the pending commit is the same as the incoming one, it should succeed
            let conversation = commit_guard
                .notify_members_and_verify_sender_with_credential(&CredentialRef::from_credential(&credential))
                .await;

            let epoch_after_decrypt = conversation.guard().await.epoch().await;
            assert_eq!(epoch + 1, epoch_after_decrypt);

            // there are no proposals remaining
            assert!(!conversation.has_pending_proposals().await);

            // verify that we return the new identity
            let credential_ref = CredentialRef::from_credential(&credential);
            conversation
                .verify_credential_handle_and_name(new_handle, new_display_name, &credential_ref)
                .await;
        })
        .await
    }

    #[apply(all_cred_cipher)]
    pub async fn should_reject_own_commit_when_a_different_commit_is_pending(case: TestContext) {
        let [alice] = case.sessions().await;
        Box::pin(async move {
            let conversation = case.create_conversation([&alice]).await;

            assert!(!conversation.has_pending_commit().await);

            // create a first commit then discard it from the store to be able to create a second one
            let commit_guard = conversation.update_unmerged().await;
            let unmerged_commit = commit_guard.message();
            assert!(commit_guard.conversation().has_pending_commit().await);
            let conversation = commit_guard.finish();
            conversation.guard().await.clear_pending_commit().await.unwrap();
            assert!(!conversation.has_pending_commit().await);

            // create another commit for the sole purpose of having it in the store
            let commit_guard = conversation.update_unmerged().await;
            let unmerged_commit2 = commit_guard.message();
            assert_ne!(unmerged_commit, unmerged_commit2);
            let conversation = commit_guard.finish();

            let decrypt = conversation
                .guard()
                .await
                .decrypt_message(&unmerged_commit.to_bytes().unwrap())
                .await;
            assert!(matches!(
                decrypt.unwrap().into_single_rejected(),
                RejectionReason::OwnCommitDoesNotMatchPending
            ));
        })
        .await
    }

    #[apply(all_cred_cipher)]
    pub async fn should_reject_own_commit_when_pending_commit_was_cleared(case: TestContext) {
        let [alice] = case.sessions().await;
        Box::pin(async move {
            let conversation = case.create_conversation([&alice]).await;

            assert!(!conversation.has_pending_commit().await);

            // create a commit, have it in store...
            let commit_guard = conversation.update_unmerged().await;
            let conversation = commit_guard.conversation();
            assert!(conversation.has_pending_commit().await);

            // then delete the pending commit
            conversation.guard().await.clear_pending_commit().await.unwrap();
            assert!(!conversation.has_pending_commit().await);

            let (_, decrypt_self) = commit_guard.notify_member_fallible(&alice).await;
            assert!(matches!(
                decrypt_self.unwrap().into_single_rejected(),
                RejectionReason::OwnCommitWithoutPendingCommit
            ));
        })
        .await
    }

    /// Have Alice commit to adding Bob, and clear the commit. With only an add, it has no update path.
    async fn cleared_add_only_commit<'a>(
        conversation: TestConversation<'a>,
        bob: &'a SessionContext,
    ) -> (Vec<u8>, TestConversation<'a>) {
        let commit_guard = conversation
            .invite_proposal(bob)
            .await
            .finish()
            .commit_pending_proposals_unmerged()
            .await;
        let commit = commit_guard.message().to_bytes().unwrap();
        let conversation = commit_guard.finish();
        conversation.guard().await.clear_pending_commit().await.unwrap();
        (commit, conversation)
    }

    // Unlike `should_ignore_self_incoming_commit_when_no_pending_commit`: openmls can stage a commit of ours without an
    // update path, so with nothing pending, the commit the delivery service accepted is merged
    #[apply(all_cred_cipher)]
    async fn a_cleared_own_commit_without_an_update_path_is_merged(case: TestContext) {
        let [alice, bob] = case.sessions().await;
        let conversation = case.create_conversation([&alice]).await;
        let epoch = conversation.guard().await.epoch().await;

        let (commit, conversation) = cleared_add_only_commit(conversation, &bob).await;

        conversation.guard().await.decrypt_message(&commit).await.unwrap();

        assert_eq!(conversation.guard().await.epoch().await, epoch + 1);
        assert_eq!(conversation.members_counted_by(&alice).await, 2);
    }

    // OpenMLS can stage a cleared commit without an update path even when a different commit is pending.
    #[apply(all_cred_cipher)]
    async fn a_cleared_own_commit_without_an_update_path_does_not_replace_the_pending_one(case: TestContext) {
        let [alice, bob, charlie] = case.sessions().await;
        let conversation = case.create_conversation([&alice]).await;

        let (commit, conversation) = cleared_add_only_commit(conversation, &bob).await;
        // A different commit: committing only Bob again would make exactly the same commit.
        let conversation = conversation
            .invite_proposal(&charlie)
            .await
            .finish()
            .commit_pending_proposals_unmerged()
            .await
            .finish();

        let decrypt = conversation.guard().await.decrypt_message(&commit).await;

        assert!(matches!(
            decrypt.unwrap().into_single_rejected(),
            RejectionReason::OwnCommitDoesNotMatchPending
        ));
        assert!(conversation.has_pending_commit().await);
    }

    #[apply(all_cred_cipher)]
    pub async fn should_reject_when_tampering_with_incoming_own_commit_same_as_pending(case: TestContext) {
        let [alice] = case.sessions().await;
        let conversation = case.create_conversation([&alice]).await;
        Box::pin(async move {
            // No pending commit yet.
            assert!(!conversation.has_pending_commit().await);

            // Create the commit that we're going to tamper with.
            let commit_guard = conversation.update_unmerged().await;
            let add_bob_message = commit_guard.message();
            let conversation = commit_guard.conversation();

            // Now there is a pending commit.
            assert!(conversation.has_pending_commit().await);

            let commit_serialized = &mut add_bob_message.to_bytes().unwrap();

            // Tamper with the commit's membership tag, so that it is rejected for its invalid membership tag.
            //
            // The membership tag is located right at the end of PublicMessage,
            // see https://www.rfc-editor.org/rfc/rfc9420.html#section-6.2.
            // Here we modify the last byte of the membership tag.
            let offset = commit_serialized.len() - 1;
            commit_serialized[offset] ^= 0xff;

            let decryption_result = conversation.guard().await.decrypt_message(&*commit_serialized).await;
            assert!(matches!(
                decryption_result.unwrap().into_single_rejected(),
                RejectionReason::InvalidMembershipTag
            ));

            // There is still a pending commit.
            assert!(conversation.has_pending_commit().await);

            // Positive case: Alice decrypts the commit...
            assert!(
                conversation
                    .guard()
                    .await
                    .decrypt_message(&add_bob_message.to_bytes().unwrap())
                    .await
                    .is_ok()
            );

            // ...and has cleared the pending commit.
            assert!(!conversation.has_pending_commit().await);
        })
        .await
    }

    #[apply(all_cred_cipher)]
    async fn should_reject_own_commit_when_pending_commit_was_lost_in_a_crash(case: TestContext) {
        Box::pin(async move {
            let [mut alice, bob] = case.sessions().await;
            let conversation = case.create_conversation([&alice, &bob]).await;
            let conversation_id = conversation.id().to_owned();

            drop(conversation);
            // Commit the transaction here; this is the state alice will be in when reloading the app after crashing.
            alice.commit_transaction().await;
            let conversation =
                TestConversation::new_from_existing(&case, conversation_id.clone(), [&alice, &bob]).await;

            // Alice creates a commit but won't merge it immediately.
            // In the meantime, Bob merges that commit.
            let commit_guard = conversation.update_unmerged().await.notify_member(&bob).await;
            let unmerged_commit = commit_guard.message().to_bytes().unwrap();
            let _conversation = commit_guard.finish();

            // Alice's app may have crashed, for example, before receiving the success response from the DS.
            // Crash happens here; changes since the transaction commit are not persisted.
            alice.pretend_crash().await;

            // Alice receives her own commit after restarting. See WPB-17464 for recovery without a pending commit.
            let outcome = alice
                .transaction
                .conversation(&conversation_id)
                .await
                .unwrap()
                .decrypt_message(&unmerged_commit)
                .await
                .unwrap();
            assert!(matches!(
                outcome.into_single_rejected(),
                RejectionReason::OwnCommitWithoutPendingCommit
            ));
        })
        .await
    }

    // The delivery service accepted Alice's commit, but she never got its response. She must still be able to merge the
    // commit once the delivery service fans it out.
    #[apply(all_cred_cipher)]
    async fn own_commit_is_merged_after_a_lost_commit_response(case: TestContext) {
        let [mut alice, bob] = case.sessions().await;
        let conversation = case.create_conversation([&alice, &bob]).await;
        let id = conversation.id().clone();
        let transport = Arc::new(TransportWithLostCommitResponse::default());
        alice.replace_transport(transport.clone()).await;

        // An update commit has an update path, so openmls can't stage it as Alice's own without the pending commit.
        let err = conversation.guard().await.update_key_material().await.unwrap_err();
        assert!(innermost_source_matches!(
            err,
            crate::Error::ErrorDuringMlsTransport(message) if message == "commit response lost"
        ));
        let commit = transport.latest_commit().await.to_bytes().unwrap();

        let outcome = conversation
            .guard_of(&bob)
            .await
            .decrypt_message(&commit)
            .await
            .unwrap();
        assert!(outcome.into_single_decrypted().is_commit());
        let epoch = conversation.guard_of(&bob).await.epoch().await;
        drop(conversation);

        // Alice handles the send error and commits her transaction before receiving her own commit.
        alice.commit_transaction().await;
        let mut alice_conversation = alice.transaction.conversation(&id).await.unwrap();

        let outcome = alice_conversation.decrypt_message(&commit).await.unwrap();
        assert!(outcome.into_single_decrypted().is_commit());
        assert_eq!(alice_conversation.epoch().await, epoch);
        // This checks that Alice and Bob can talk to each other.
        TestConversation::new_from_existing(&case, id, [&alice, &bob]).await;
    }

    // The delivery service may have accepted another member's commit for the epoch instead of Alice's, whose response
    // she never got. That commit must replace hers.
    #[apply(all_cred_cipher)]
    async fn another_members_commit_replaces_own_commit_after_a_lost_commit_response(case: TestContext) {
        let [mut alice, bob] = case.sessions().await;
        let conversation = case.create_conversation([&alice, &bob]).await;
        let id = conversation.id().clone();
        alice
            .replace_transport(Arc::new(TransportWithLostCommitResponse::default()))
            .await;

        conversation.guard().await.update_key_material().await.unwrap_err();

        conversation.guard_of(&bob).await.update_key_material().await.unwrap();
        let bobs_commit = bob.mls_transport().await.latest_commit().await.to_bytes().unwrap();
        let epoch = conversation.guard_of(&bob).await.epoch().await;
        drop(conversation);

        // Alice handles the send error and commits her transaction before receiving Bob's commit.
        alice.commit_transaction().await;
        let mut alice_conversation = alice.transaction.conversation(&id).await.unwrap();
        assert!(
            alice_conversation.group().await.pending_commit().is_some(),
            "a lost commit response must leave the commit pending"
        );

        let outcome = alice_conversation.decrypt_message(&bobs_commit).await.unwrap();
        assert!(outcome.into_single_decrypted().is_commit());
        assert_eq!(alice_conversation.epoch().await, epoch);
        assert!(alice_conversation.group().await.pending_commit().is_none());
        // This checks that Alice and Bob can talk to each other.
        TestConversation::new_from_existing(&case, id, [&alice, &bob]).await;
    }
}
