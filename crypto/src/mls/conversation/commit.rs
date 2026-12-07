//! This table summarizes when an MLS group can create a commit or proposal:
//!
//! | can create handshake ? | 0 pend. Commit | 1 pend. Commit |
//! |------------------------|----------------|----------------|
//! | 0 pend. Proposal       | ✅              | ❌              |
//! | 1+ pend. Proposal      | ✅              | ❌              |

use openmls::prelude::MlsMessageOut;

use super::Result;
use crate::{GroupInfoBundle, TlsCodecError, mls::conversation::WelcomeMessage};

/// Returned when a commit is created
#[derive(Debug, Clone)]
pub struct CommitBundle {
    /// A welcome message if there are pending Add proposals
    pub welcome: Option<MlsMessageOut>,
    /// The commit message
    pub commit: MlsMessageOut,
    /// `GroupInfo` if the commit is merged
    pub group_info: GroupInfoBundle,
    /// An encrypted message to fan out to all other conversation members in the new epoch
    pub encrypted_message: Option<Vec<u8>>,
}

impl CommitBundle {
    /// Unpacks this struct and serializes the commit
    ///
    /// 0 -> welcome
    /// 1 -> message
    /// 2 -> public group state
    pub fn to_bytes_triple(self) -> Result<(Option<WelcomeMessage>, Vec<u8>, GroupInfoBundle)> {
        use openmls::prelude::tls_codec::Serialize as _;
        let welcome = self.welcome.map(Into::into);
        let commit = self
            .commit
            .tls_serialize_detached()
            .map_err(TlsCodecError::serialize("serialize commit"))?;
        Ok((welcome, commit, self.group_info))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        DeferralReason, RejectionReason, mls::conversation::Error, test_utils::*,
        transaction_context::Error as TransactionError,
    };

    mod add_members {
        use std::sync::Arc;

        use super::*;
        use crate::Credential;

        #[apply(all_cred_cipher)]
        async fn can_add_members_to_conversation(case: TestContext) {
            let [alice, bob] = case.sessions().await;
            Box::pin(async move {
                let conversation = case.create_conversation([&alice]).await;
                let id = conversation.id.clone();
                let bob_keypackage = bob.new_keypackage(&case).await;
                // First, abort commit transport
                alice
                    .replace_transport(Arc::<CoreCryptoTransportAbortProvider>::default())
                    .await;
                alice
                    .transaction
                    .conversation(&id)
                    .await
                    .unwrap()
                    .add_members(vec![bob_keypackage.clone().into()])
                    .await
                    .unwrap_err();

                // commit is not applied
                assert_eq!(conversation.member_count().await, 1);

                alice
                    .replace_transport(Arc::<CoreCryptoTransportSuccessProvider>::default())
                    .await;

                let conversation = conversation.invite_notify([&bob]).await;

                assert_eq!(*conversation.id(), id);
                assert_eq!(
                    conversation.guard().await.group().await.group_id().as_slice(),
                    id.as_ref().as_ref()
                );
                assert_eq!(conversation.member_count().await, 2);
                assert!(conversation.is_functional_and_contains([&alice, &bob]).await);
            })
            .await
        }

        #[apply(all_cred_cipher)]
        async fn should_fail_on_duplicate_signatures(case: TestContext) {
            let [alice, bob, carol] = case.sessions().await;
            Box::pin(async move {
                let conversation = case.create_conversation([&alice]).await;
                let id = conversation.id.clone();
                let bob_keypackage = bob.new_keypackage(&case).await;
                let bob_credential = bob.find_any_credential(case.cipher_suite(), case.credential_type).await;
                let carol_id = carol.get_client_id().await;
                let credential = Credential {
                    cipher_suite: case.cipher_suite(),
                    credential_type: CredentialType::Basic,
                    mls_credential: openmls::prelude::BasicCredential::new(carol_id.clone().into_inner()).into(),
                    signature_key_pair: bob_credential.signature_key_pair.clone(),
                    client_id: carol_id,
                    earliest_validity: 0,
                };
                let cred_ref = carol.add_credential(credential).await.unwrap();
                let carol_key_package = carol.new_keypackage_from_ref(cred_ref, None).await;
                let _affected_clients = [(carol.get_client_id().await, bob.get_client_id().await)];

                let error = alice
                    .transaction
                    .conversation(&id)
                    .await
                    .unwrap()
                    .add_members(vec![bob_keypackage.clone().into(), carol_key_package.clone().into()])
                    .await
                    .unwrap_err();

                assert!(matches!(
                    error,
                    Error::DuplicateSignature {
                        affected_clients: _affected_clients
                    }
                ));
            })
            .await
        }

        #[apply(all_cred_cipher)]
        async fn should_return_valid_welcome(case: TestContext) {
            let [alice, bob] = case.sessions().await;
            Box::pin(async move {
                let conversation = case.create_conversation([&alice, &bob]).await;
                assert!(conversation.is_functional_and_contains([&alice, &bob]).await);
            })
            .await
        }

        #[apply(all_cred_cipher)]
        async fn should_return_valid_group_info(case: TestContext) {
            let [alice, bob, guest] = case.sessions().await;
            Box::pin(async move {
                let conversation = case.create_conversation([&alice, &bob]).await;
                let commit_bundle = alice.mls_transport().await.latest_commit_bundle().await;
                let group_info = commit_bundle.group_info.get_group_info();
                let conversation = conversation
                    .external_join_via_group_info_notify(&guest, group_info)
                    .await;
                assert!(conversation.is_functional_and_contains([&alice, &bob, &guest]).await);
            })
            .await
        }
    }

    mod remove_members {
        use super::*;

        #[apply(all_cred_cipher)]
        async fn alice_can_remove_bob_from_conversation(case: TestContext) {
            let [alice, bob] = case.sessions().await;
            Box::pin(async move {
                let conversation = case.create_conversation([&alice, &bob]).await.remove_notify(&bob).await;
                let id = conversation.id().clone();

                let CommitBundle { welcome, .. } = alice.mls_transport().await.latest_commit_bundle().await;
                assert!(welcome.is_none());

                assert_eq!(conversation.member_count().await, 1);

                // But has been removed from the conversation
                assert!(matches!(
                bob.transaction.conversation(&id).await.unwrap_err(),
                TransactionError::ConversationNotFound(ref i)
                    if i == &id
                ));
                assert!(!conversation.can_talk(&alice, &bob).await);
            })
            .await;
        }

        #[apply(all_cred_cipher)]
        async fn should_return_valid_group_info(case: TestContext) {
            let [alice, bob, guest] = case.sessions().await;
            Box::pin(async move {
                let conversation = case.create_conversation([&alice, &bob]).await.remove_notify(&bob).await;
                let commit_bundle = alice.mls_transport().await.latest_commit_bundle().await;
                let group_info = commit_bundle.group_info.get_group_info();
                let conversation = conversation
                    .external_join_via_group_info_notify(&guest, group_info)
                    .await;

                assert!(conversation.is_functional_and_contains([&alice, &guest]).await);
                // because Bob has been removed from the group
                assert!(!conversation.can_talk(&alice, &bob).await);
            })
            .await;
        }
    }

    mod update_keying_material {
        use super::*;

        #[apply(all_cred_cipher)]
        async fn should_succeed(case: TestContext) {
            let [alice, bob] = case.sessions().await;
            Box::pin(async move {
                let conversation = case.create_conversation([&alice, &bob]).await;
                let init_count = alice.transaction.count_entities().await;

                let bob_keys = conversation.guard_of(&bob).await.encryption_keys().await;
                let alice_keys = conversation.guard().await.encryption_keys().await;
                assert!(alice_keys.iter().all(|a_key| bob_keys.contains(a_key)));

                let alice_key = conversation.encryption_public_key().await;

                // proposing the key update for alice
                let conversation = conversation.update_notify().await;
                let CommitBundle { welcome, .. } = alice.mls_transport().await.latest_commit_bundle().await;
                assert!(welcome.is_none());

                let alice_new_keys = conversation.guard().await.encryption_keys().await;
                assert!(!alice_new_keys.contains(&alice_key));

                let bob_new_keys = conversation.guard_of(&bob).await.encryption_keys().await;
                assert!(alice_new_keys.iter().all(|a_key| bob_new_keys.contains(a_key)));

                // ensuring both can encrypt messages
                assert!(conversation.is_functional_and_contains([&alice, &bob]).await);

                // make sure inline update commit + merge does not leak anything
                // that's obvious since no new encryption keypair is created in this case
                let final_count = alice.transaction.count_entities().await;
                assert_eq!(init_count, final_count);
            })
            .await;
        }

        #[apply(all_cred_cipher)]
        async fn should_return_valid_group_info(case: TestContext) {
            let [alice, bob, guest] = case.sessions().await;
            Box::pin(async move {
                let conversation = case.create_conversation([&alice, &bob]).await.update_notify().await;

                let group_info = alice.mls_transport().await.latest_group_info().await;
                let group_info = group_info.get_group_info();

                let conversation = conversation
                    .external_join_via_group_info_notify(&guest, group_info)
                    .await;
                assert!(conversation.is_functional_and_contains([&alice, &bob, &guest]).await);
            })
            .await;
        }
    }

    mod commit_pending_proposals {
        use super::*;

        #[apply(all_cred_cipher)]
        async fn should_create_a_commit_out_of_pending_proposals_by_ref(case: TestContext) {
            let [alice, bob, charlie] = case.sessions().await;
            Box::pin(async move {
                // Bob removes charlie
                let conversation = case
                    .create_conversation([&alice, &bob, &charlie])
                    .await
                    .acting_as(&bob)
                    .await
                    .remove_proposal_notify(&charlie)
                    .await
                    .acting_as(&bob)
                    .await;

                assert!(conversation.has_pending_proposals().await);
                assert_eq!(conversation.member_count().await, 3);

                // Alice commits the proposal
                let conversation = conversation.commit_pending_proposals_notify().await;
                assert_eq!(conversation.member_count().await, 2);

                assert!(conversation.is_functional_and_contains([&alice, &bob]).await);
            })
            .await;
        }
    }

    mod delivery_semantics {
        use super::*;

        #[apply(all_cred_cipher)]
        async fn should_prevent_out_of_order_commits(case: TestContext) {
            let [alice, bob] = case.sessions().await;
            Box::pin(async move {
                let conversation = case.create_conversation([&alice, &bob]).await;
                let id = conversation.id().clone();

                let commit_guard = conversation.update().await;
                let commit1 = commit_guard.message();
                let commit1 = commit1.to_bytes().unwrap();

                let commit_guard = commit_guard.finish().update().await;
                let commit2 = commit_guard.message();
                let commit2 = commit2.to_bytes().unwrap();

                // fails when a commit is skipped
                let out_of_order = bob
                    .transaction
                    .conversation(&id)
                    .await
                    .unwrap()
                    .decrypt_message(&commit2)
                    .await;
                assert!(
                    matches!(
                        out_of_order.unwrap().into_single_deferred(),
                        DeferralReason::FutureEpoch { .. }
                    ),
                    "the message must have been deferred"
                );

                // works in the right order though
                // NB: here 'commit2' has been buffered so it is also applied when we decrypt commit1
                bob.transaction
                    .conversation(&id)
                    .await
                    .unwrap()
                    .decrypt_message(&commit1)
                    .await
                    .unwrap();

                // and then fails again when trying to decrypt a commit with an epoch in the past
                let past_commit = bob
                    .transaction
                    .conversation(&id)
                    .await
                    .unwrap()
                    .decrypt_message(&commit1)
                    .await;
                assert!(matches!(
                    past_commit.unwrap().into_single_rejected(),
                    RejectionReason::StaleCommit
                ));
            })
            .await;
        }
    }

    mod reinit {
        use std::sync::Arc;

        use openmls::prelude::{Ciphersuite, KeyPackageIn};

        use super::*;
        use crate::Credential;

        /// Committing a ReInit suspends the group, but doesn't take anyone out of the conversation: every member
        /// keeps it, and the proposal it committed to, until the successor exists.
        #[macro_rules_attribute::apply(smol_macros::test)]
        async fn members_keep_suspended_conversation_after_reinit_commit() {
            let old_cipher_suite = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;
            let new_cipher_suite = Ciphersuite::MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519;

            let case = TestContext::new(CredentialType::Basic, old_cipher_suite);
            let [alice, bob] = case.sessions().await;
            let conversation = case.create_conversation([&alice, &bob]).await;

            let new_id = conversation_id();
            conversation
                .guard()
                .await
                .reinit(new_id.clone(), new_cipher_suite.into())
                .await
                .unwrap();

            let commit = conversation.transport().await.latest_commit().await;
            let decrypted = conversation
                .guard_of(&bob)
                .await
                .decrypt_message(&commit.to_bytes().unwrap())
                .await
                .unwrap()
                .into_single_decrypted();
            let reinit = decrypted.as_re_init().expect("a reinit commit decrypts to a reinit");
            assert_eq!(reinit.new_conversation_id, new_id);
            assert_eq!(reinit.cipher_suite, new_cipher_suite);

            for member in [&alice, &bob] {
                assert!(
                    member
                        .transaction
                        .conversation_exists(conversation.id(), None)
                        .await
                        .unwrap()
                );
                let proposal = conversation
                    .guard_of(member)
                    .await
                    .reinit_proposal()
                    .await
                    .unwrap()
                    .expect("the committed reinit proposal is kept");
                assert_eq!(proposal.group_id().as_slice(), new_id.as_ref().as_ref());
                assert_eq!(proposal.ciphersuite(), new_cipher_suite);
            }
        }

        /// A suspended conversation is kept when it is loaded from the database again, e.g. after a restart.
        #[macro_rules_attribute::apply(smol_macros::test)]
        async fn suspended_conversation_survives_reload() {
            let old_cipher_suite = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;
            let new_cipher_suite = Ciphersuite::MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519;

            let case = TestContext::new(CredentialType::Basic, old_cipher_suite);
            let [mut alice, bob] = case.sessions().await;
            let old_id = case.create_conversation([&alice, &bob]).await.id().clone();

            alice
                .transaction
                .conversation(&old_id)
                .await
                .unwrap()
                .reinit(conversation_id(), new_cipher_suite.into())
                .await
                .unwrap();
            alice.commit_transaction().await;
            // Aborting a transaction clears the in-memory caches, so the conversation is loaded from the database.
            alice.pretend_crash().await;

            let conversation = alice.transaction.conversation(&old_id).await.unwrap();
            assert!(conversation.reinit_proposal().await.unwrap().is_some());
        }

        /// Completing a reinit creates the successor in the new cipher suite with every member of the old
        /// conversation, and deletes the old conversation.
        #[macro_rules_attribute::apply(smol_macros::test)]
        async fn completing_reinit_replaces_conversation_with_successor() {
            let old_cipher_suite = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;
            let new_cipher_suite = Ciphersuite::MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519;

            let case = TestContext::new(CredentialType::Basic, old_cipher_suite);
            let [mut alice, bob] = case.sessions().await;
            let old_id = case.create_conversation([&alice, &bob]).await.id().clone();

            let new_id = conversation_id();
            alice
                .transaction
                .conversation(&old_id)
                .await
                .unwrap()
                .reinit(new_id.clone(), new_cipher_suite.into())
                .await
                .unwrap();
            alice.commit_transaction().await;

            let alice_credential = Credential::basic(new_cipher_suite.into(), alice.get_client_id().await).unwrap();
            let alice_credential = alice.transaction.add_credential(alice_credential).await.unwrap();
            let bob_credential = Credential::basic(new_cipher_suite.into(), bob.get_client_id().await).unwrap();
            let bob_credential = bob.transaction.add_credential(bob_credential).await.unwrap();
            let bob_key_package = bob.new_keypackage_from_ref(bob_credential, None).await;

            let successor_id = alice
                .transaction
                .conversation(&old_id)
                .await
                .unwrap()
                .complete_reinit(&alice_credential, vec![bob_key_package.into()])
                .await
                .unwrap();
            assert_eq!(successor_id, new_id);

            assert!(!alice.transaction.conversation_exists(&old_id, None).await.unwrap());
            let successor = alice.transaction.conversation(&new_id).await.unwrap();
            assert_eq!(successor.group().await.ciphersuite(), new_cipher_suite);
            let mut members = successor.get_client_ids().await.unwrap();
            members.sort();
            let mut expected = vec![alice.get_client_id().await, bob.get_client_id().await];
            expected.sort();
            assert_eq!(members, expected);
        }

        /// If the delivery service rejects the successor's first commit, the conversation stays suspended, no
        /// successor is left behind, and completing the reinit can be retried.
        #[macro_rules_attribute::apply(smol_macros::test)]
        async fn completing_reinit_can_be_retried_after_rejection() {
            let old_cipher_suite = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;
            let new_cipher_suite = Ciphersuite::MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519;

            let case = TestContext::new(CredentialType::Basic, old_cipher_suite);
            let [mut alice, bob] = case.sessions().await;
            let old_id = case.create_conversation([&alice, &bob]).await.id().clone();

            let new_id = conversation_id();
            alice
                .transaction
                .conversation(&old_id)
                .await
                .unwrap()
                .reinit(new_id.clone(), new_cipher_suite.into())
                .await
                .unwrap();
            alice.commit_transaction().await;

            let alice_credential = Credential::basic(new_cipher_suite.into(), alice.get_client_id().await).unwrap();
            let alice_credential = alice.transaction.add_credential(alice_credential).await.unwrap();
            let bob_credential = Credential::basic(new_cipher_suite.into(), bob.get_client_id().await).unwrap();
            let bob_credential = bob.transaction.add_credential(bob_credential).await.unwrap();
            let bob_key_package = KeyPackageIn::from(bob.new_keypackage_from_ref(bob_credential, None).await);

            let transport = alice.mls_transport().await;
            alice
                .replace_transport(Arc::<CoreCryptoTransportAbortProvider>::default())
                .await;
            let rejected = alice
                .transaction
                .conversation(&old_id)
                .await
                .unwrap()
                .complete_reinit(&alice_credential, vec![bob_key_package.clone()])
                .await;
            assert!(rejected.is_err());

            assert!(!alice.transaction.conversation_exists(&new_id, None).await.unwrap());
            let old_conversation = alice.transaction.conversation(&old_id).await.unwrap();
            assert!(old_conversation.reinit_proposal().await.unwrap().is_some());

            alice.replace_transport(transport).await;
            let successor_id = alice
                .transaction
                .conversation(&old_id)
                .await
                .unwrap()
                .complete_reinit(&alice_credential, vec![bob_key_package])
                .await
                .unwrap();
            assert_eq!(successor_id, new_id);
        }

        #[macro_rules_attribute::apply(smol_macros::test)]
        async fn conversation_is_functional_in_new_cipher_suite_after_reinit() {
            let old_cipher_suite = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;
            let new_cipher_suite = Ciphersuite::MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519;

            let case = TestContext::new(CredentialType::Basic, old_cipher_suite);
            let [alice, bob] = case.sessions().await;
            let conversation = case.create_conversation([&alice, &bob]).await;

            let new_credential = Credential::basic(new_cipher_suite.into(), alice.get_client_id().await).unwrap();
            let new_credential = alice.transaction.add_credential(new_credential).await.unwrap();

            let new_id = conversation_id();
            conversation
                .guard()
                .await
                .reinit(new_id.clone(), new_cipher_suite.into())
                .await
                .unwrap();

            let commit = conversation.transport().await.latest_commit().await;
            conversation
                .guard_of(&bob)
                .await
                .decrypt_message(&commit.to_bytes().unwrap())
                .await
                .unwrap()
                .into_single_decrypted();

            let bob_credential = Credential::basic(new_cipher_suite.into(), bob.get_client_id().await).unwrap();
            let bob_credential = bob.transaction.add_credential(bob_credential).await.unwrap();
            let bob_key_package = bob.new_keypackage_from_ref(bob_credential, None).await;
            conversation
                .guard()
                .await
                .complete_reinit(&new_credential, vec![bob_key_package.into()])
                .await
                .unwrap();

            let welcome = conversation.transport().await.latest_welcome_message().await;
            bob.transaction.process_welcome_message(welcome).await.unwrap();

            let old_id = conversation.id().clone();
            let conversation = TestConversation::new_from_existing(&case, new_id, [&alice, &bob]).await;
            for member in [&alice, &bob] {
                assert_eq!(
                    conversation.guard_of(member).await.group().await.ciphersuite(),
                    new_cipher_suite
                );
                assert!(!member.transaction.conversation_exists(&old_id, None).await.unwrap());
            }
            assert!(conversation.is_functional_and_contains([&alice, &bob]).await);
        }

        /// A welcome to the successor which arrives before the reinit commit is refused with a distinct error, and
        /// can be processed once the reinit commit has been.
        #[macro_rules_attribute::apply(smol_macros::test)]
        async fn successor_welcome_can_be_processed_after_reinit_commit() {
            let old_cipher_suite = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;
            let new_cipher_suite = Ciphersuite::MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519;

            let case = TestContext::new(CredentialType::Basic, old_cipher_suite);
            let [alice, bob] = case.sessions().await;
            let conversation = case.create_conversation([&alice, &bob]).await;

            let new_credential = Credential::basic(new_cipher_suite.into(), alice.get_client_id().await).unwrap();
            let new_credential = alice.transaction.add_credential(new_credential).await.unwrap();

            let new_id = conversation_id();
            conversation
                .guard()
                .await
                .reinit(new_id.clone(), new_cipher_suite.into())
                .await
                .unwrap();
            let commit = conversation.transport().await.latest_commit().await;

            let bob_credential = Credential::basic(new_cipher_suite.into(), bob.get_client_id().await).unwrap();
            let bob_credential = bob.transaction.add_credential(bob_credential).await.unwrap();
            let bob_key_package = bob.new_keypackage_from_ref(bob_credential, None).await;
            conversation
                .guard()
                .await
                .complete_reinit(&new_credential, vec![bob_key_package.into()])
                .await
                .unwrap();
            let welcome = conversation.transport().await.latest_welcome_message().await;

            let early = bob.transaction.process_welcome_message(welcome.clone()).await;
            assert!(
                matches!(
                    &early,
                    Err(crate::transaction_context::Error::PredecessorNotReinitialized(id)) if id == conversation.id()
                ),
                "unexpected result: {early:?}"
            );

            conversation
                .guard_of(&bob)
                .await
                .decrypt_message(&commit.to_bytes().unwrap())
                .await
                .unwrap();
            let joined = bob.transaction.process_welcome_message(welcome).await.unwrap();
            assert_eq!(joined, new_id);
        }
    }
}
