pub use rstest::*;
pub use rstest_reuse::{self, *};

mod common;

const ENTITY_COUNT: usize = 10;

macro_rules! pat_to_bool {
    () => {
        false
    };
    ($value:literal) => {
        $value
    };
}

/// Like [`matches!`], but with an out expression which can reference items captured by the pattern.
///
/// Hopefully only ever use this in conjunction with `interior_matches!`, because for most sane
/// circumstances, `if let` is the better design pattern.
macro_rules! matches_option {
    // Without cfg attribute
    (
        $val:expr,
        $pattern:pat $(if $guard:expr)? => $out:expr
    ) => {
        match ($val) {
            $pattern $(if $guard)? => Some($out),
            _ => None,
        }
    };
    // With cfg attribute
    (
        $val:expr,
        #[cfg($meta:meta)]
        $pattern:pat $(if $guard:expr)? => $out:expr
    ) => {
        {
            #[cfg($meta)]
            let result = match ($val) {
                $pattern $(if $guard)? => Some($out),
                _ => None,
            };
            #[cfg(not($meta))]
            let result = None;
            result
        }
    };
}

/// This is moderately horrific and we hopefully will not require it anywhere else, but
/// it solves a real problem here: how do we match against the innermost types,
/// when we have a heterogenous set of types to match against?
macro_rules! match_heterogenous {
    (
        $err:expr => {
            $(
                $( #[cfg($meta:meta)] )?
                $pattern:pat $(if $guard:expr)? => $var:expr,
            )*
            ||=> $default:expr,
        }
    ) => {{
        if false { unreachable!() }
        $(
            else if let Some(v) = matches_option!(
                $err.downcast_ref(),
                $( #[cfg($meta)] )?
                Some($pattern) $(if $guard)? => $var
            ) {
                v
            }
        )*
        else {
            $default
        }
    }};
}

/// Emit a borrowed-primary-key round trip for this entity, or nothing if it opted out.
///
/// Unlike the `ignore_*` flags, this cannot be a runtime condition: an entity without a borrowed
/// primary key does not satisfy the round trip's trait bounds, so the call must be absent from the
/// generated code entirely rather than merely skipped. Opting out is by presence of the flag, so
/// write `no_borrowed_key:true` and never `no_borrowed_key:false`.
macro_rules! borrowed_key_round_trip {
    ($store:expr, $entity:ident,) => {
        crate::tests_impl::can_round_trip_entity_by_borrowed_key::<$entity>($store).await
    };
    ($store:expr, $entity:ident, $opted_out:literal) => {};
}

macro_rules! test_for_entity {
    (
        $test_name:ident, $entity:ident
        $(ignore_entity_count:$ignore_entity_count:literal)?
        $(ignore_update:$ignore_update:literal)?
        $(no_upsert:$no_upsert:literal)?
        $(ignore_remove:$ignore_remove:literal)?
        $(ignore_find_many:$ignore_find_many:literal)?
        $(no_borrowed_key:$no_borrowed_key:literal)?
    ) => {
        #[apply(all_storage_types)]
        async fn $test_name(context: KeystoreTestContext) {
            let store = context.store();
            let _ = env_logger::try_init();
            let mut entity = crate::tests_impl::can_save_entity::<$entity>(&store).await;

            crate::tests_impl::can_find_entity::<$entity>(&store, &entity).await;

            borrowed_key_round_trip!(&store, $entity, $($no_borrowed_key)?);

            if pat_to_bool!($($no_upsert)?) {
                crate::tests_impl::cannot_update_entity::<$entity>(&store, &entity).await;
            } else if !pat_to_bool!($($ignore_update)?) {
                crate::tests_impl::can_update_entity::<$entity>(&store, &mut entity).await;
            }
            if !pat_to_bool!($($ignore_remove)?) {
                crate::tests_impl::can_remove_entity::<$entity>(&store, entity).await;
            }

            let ignore_count = pat_to_bool!($($ignore_entity_count)?);
            if !ignore_count {
                crate::tests_impl::insert_count_entities::<$entity>(&store).await;
            }
            crate::tests_impl::can_list_entities_with_find_all::<$entity>(&store, ignore_count).await;
        }
    };
}

#[cfg(test)]
mod tests_impl {
    use std::{any::Any, sync::Arc};

    use core_crypto_keystore::{
        CryptoKeystoreError, Transactionlike,
        entities::{
            InboxMessage, PersistedMlsGroup, StoredCredential, StoredCredentialPk, StoredEpochEncryptionKeypair,
            StoredHpkePrivateKey, StoredKeyPackage, StoredReInitProposal, TargetedMessageRxCounter,
            TransientMessageRxCounter,
        },
        traits::{
            Entity, EntityDatabaseMutation, EntityDeleteBorrowed, EntityGetBorrowed, FetchFromDatabase as _,
            PrimaryKey as _,
        },
    };

    use super::common::*;
    use crate::{
        ENTITY_COUNT,
        utils::{EntityRandomExt, EntityRandomUpdateExt},
    };

    /// Assert that no keystore transaction is in flight.
    ///
    /// While a transaction is in flight, reads are served from its in-memory cache and never reach
    /// SQL. A test which reads back through an open transaction therefore proves nothing about the
    /// generated queries: it would pass just as happily against a query which matches zero rows.
    /// This suite once did exactly that, which is how a primary key binding that compared a `BLOB`
    /// against `TEXT` values survived three releases.
    ///
    /// Call this immediately before any read which is meant to exercise the database.
    async fn assert_no_transaction_in_flight(store: &Arc<CryptoKeystore>) {
        // Acquiring an immediate transaction fails if and only if another transaction holds the
        // transaction semaphore. Dropping the guard right away rolls this one back, leaving the
        // database as we found it: subsequent reads find a stale weak reference, fail to upgrade
        // it, and fall through to SQL.
        assert!(
            store.try_new_immediate_transaction().await.is_ok(),
            "a transaction is in flight, so reads are served from its cache instead of the database"
        );
    }

    /// Save a fresh credential and point `group` at it.
    ///
    /// `mls_groups.(credential_id, credential_type, credential_not_before)` is a foreign key onto `mls_credentials`, so
    /// any group saved for this suite's purposes — whether the entity under test or merely a dependency
    /// satisfying some other entity's foreign key onto `mls_groups` — needs a real credential behind it.
    fn attach_valid_credential<'a, Tx>(tx: &'a Tx, group: &mut PersistedMlsGroup)
    where
        &'a Tx: Into<Transactionlike<'a>>,
    {
        let credential = save_valid_credential(tx);
        assert_eq!(
            group.credential_type, 1,
            "groups should always generate with basic credential refs for the purpose of this test"
        );
        group.credential_id = credential.public_key_hash;
        group.credential_not_before = credential.not_before;
    }

    /// Save a fresh credential, returning its primary key.
    fn save_valid_credential<'a, Tx>(tx: &'a Tx) -> StoredCredentialPk
    where
        &'a Tx: Into<Transactionlike<'a>>,
    {
        let credential = StoredCredential::random();
        credential.save(tx).unwrap();
        assert_eq!(
            credential.credential_type, 1,
            "credentials should always generate as basic for the purpose of this test"
        );
        credential.primary_key()
    }

    /// Save whatever a key package or HPKE init key needs behind it.
    ///
    /// `mls_key_packages.(credential_id, credential_type, credential_not_before)` is a foreign key onto
    /// `mls_credentials`, so a key package needs a real credential. An HPKE init private key is stored on the row
    /// of the key package which owns it, so it can only be saved once that key package exists.
    fn satisfy_key_package_dependencies<'a, Tx>(tx: &'a Tx, entity: &mut dyn Any)
    where
        &'a Tx: Into<Transactionlike<'a>>,
    {
        if let Some(key_package) = entity.downcast_mut::<StoredKeyPackage>() {
            key_package.credential = save_valid_credential(tx);
        }

        if let Some(private_key) = entity.downcast_ref::<StoredHpkePrivateKey>() {
            let mut key_package = StoredKeyPackage::random();
            key_package.credential = save_valid_credential(tx);
            key_package.hpke_init_public_key_hash = private_key.public_key_hash;
            key_package.save(tx).unwrap();
        }
    }

    pub(crate) async fn can_save_entity<E>(store: &Arc<CryptoKeystore>) -> E
    where
        E: 'static + Clone + EntityRandomUpdateExt + Entity + EntityDatabaseMutation + Send + Sync,
    {
        let mut entity = E::random();
        let tx = store.new_transaction().await.unwrap();
        let any_e: &mut dyn Any = &mut entity;

        let group_id_as_foreign_key = match_heterogenous!(any_e => {
            // tnt message counters also have a foreign key constraint which must be satisfied
            TargetedMessageRxCounter { conversation_id, .. } => {
                Some(conversation_id.clone())
            },
            TransientMessageRxCounter { conversation_id, .. } => {
                Some(conversation_id.clone())
            },
            StoredReInitProposal { conversation_id, .. } => {
                Some(conversation_id.clone())
            },
            StoredEpochEncryptionKeypair { conversation_id, .. } => {
                Some(conversation_id.clone())
            },
            InboxMessage { conversation_id, .. } => {
                Some(conversation_id.clone())
            },
            ||=> None,
        });

        if let Some(id) = group_id_as_foreign_key {
            let mut group = PersistedMlsGroup::random();
            group.id = id;
            attach_valid_credential(&*tx, &mut group);
            group.save(&*tx).unwrap();
        }

        if let Some(group) = any_e.downcast_mut::<PersistedMlsGroup>() {
            // normally we'd avoid mutating the entity under test, but reversing sha256 is out of scope for this test
            attach_valid_credential(&*tx, group);
        }
        satisfy_key_package_dependencies(&*tx, any_e);

        entity.save(&*tx).unwrap();
        tx.commit().await.unwrap();
        entity
    }

    pub(crate) async fn can_find_entity<E>(store: &Arc<CryptoKeystore>, entity: &E)
    where
        E: 'static
            + Clone
            + std::fmt::Debug
            + Eq
            + EntityRandomUpdateExt
            + Entity
            + EntityDatabaseMutation
            + Send
            + Sync,
    {
        assert_no_transaction_in_flight(store).await;

        let any_e: &dyn Any = entity;
        match_heterogenous!(any_e => {
            credential @ StoredCredential { .. } => {
                let mut credential_from_store = Arc::unwrap_or_clone(
                    store
                        .get::<StoredCredential>(&credential.primary_key())
                        .await
                        .unwrap()
                        .unwrap(),
                );
                credential_from_store.equalize();
                assert_eq!(*credential, credential_from_store);
            },
            ||=> {
                let primary_key = entity.primary_key();
                let mut entity_from_store =
                    Arc::unwrap_or_clone(store.get::<E>(&primary_key).await.unwrap().unwrap());
                entity_from_store.equalize();
                assert_eq!(*entity, entity_from_store);
            },
        });
    }

    /// Save, find, and remove an entity through the borrowed form of its primary key.
    ///
    /// `Entity::get` and `EntityDatabaseMutation::delete` are generated as thin delegations to their
    /// borrowed-key counterparts, so every other test in this suite reaches `get_borrowed` and
    /// `delete_borrowed` only through that delegation. Were it ever to stop delegating, both
    /// borrowed paths would lose all coverage without a single test failing. Drive them directly.
    ///
    /// This uses an entity of its own rather than the one under test, so it neither depends on nor
    /// disturbs the owned-key tests, and leaves the entity count as it found it.
    pub(crate) async fn can_round_trip_entity_by_borrowed_key<E>(store: &Arc<CryptoKeystore>)
    where
        E: 'static
            + Clone
            + std::fmt::Debug
            + Eq
            + EntityRandomUpdateExt
            + EntityGetBorrowed
            + EntityDeleteBorrowed
            + Send
            + Sync,
        E::PrimaryKey: Eq,
    {
        let mut entity = E::random();

        let tx = store.new_transaction().await.unwrap();

        if let Some(group) = (&mut entity as &mut dyn Any).downcast_mut::<PersistedMlsGroup>() {
            attach_valid_credential(&*tx, group);
        }
        satisfy_key_package_dependencies(&*tx, &mut entity);

        let primary_key = entity.primary_key();
        let borrowed_primary_key = entity.borrow_primary_key();

        let any_e = &entity as &dyn Any;

        let group_id_as_foreign_key = match_heterogenous!(any_e => {
                        TargetedMessageRxCounter { conversation_id, .. } => {
                Some(conversation_id.clone())
            },
            TransientMessageRxCounter { conversation_id, .. } => {
                Some(conversation_id.clone())
            },
            StoredReInitProposal { conversation_id, .. } => {
                Some(conversation_id.clone())
            },
            StoredEpochEncryptionKeypair { conversation_id, .. } => {
                Some(conversation_id.clone())
            },
            InboxMessage { conversation_id, .. } => {
                Some(conversation_id.clone())
            },
            ||=> None,
        });

        if let Some(id) = group_id_as_foreign_key {
            let mut group = PersistedMlsGroup::random();
            group.id = id;
            attach_valid_credential(&*tx, &mut group);
            group.save(&*tx).unwrap();
        }

        entity.save(&*tx).unwrap();
        tx.commit().await.unwrap();

        assert_no_transaction_in_flight(store).await;
        let mut found = Arc::unwrap_or_clone(
            store
                .get_borrowed::<E>(borrowed_primary_key)
                .await
                .unwrap()
                .expect("an entity which was just saved is findable by its borrowed primary key"),
        );
        found.equalize();
        assert_eq!(entity, found);

        let tx = store.new_transaction().await.unwrap();
        E::delete_borrowed(&*tx, borrowed_primary_key).unwrap();
        tx.commit().await.unwrap();

        assert_no_transaction_in_flight(store).await;
        assert!(
            store.get_borrowed::<E>(borrowed_primary_key).await.unwrap().is_none(),
            "the entity is still findable by its borrowed primary key after being removed"
        );

        // As in `can_remove_entity`, confirm the deletion against the one read which binds no key.
        let remaining = store.load_all::<E>().await.unwrap();
        assert!(
            !remaining.iter().any(|remaining| {
                let remaining_key = remaining.primary_key();
                remaining_key == primary_key
            }),
            "the entity is still in the database, so the borrowed-key removal deleted no rows"
        );
    }

    pub(crate) async fn can_update_entity<E>(store: &Arc<CryptoKeystore>, entity: &mut E)
    where
        E: 'static
            + Clone
            + std::fmt::Debug
            + Eq
            + EntityRandomUpdateExt
            + Entity
            + EntityDatabaseMutation
            + Send
            + Sync,
    {
        entity.random_update();
        let tx = store.new_transaction().await.unwrap();
        entity.clone().save(&*tx).unwrap();
        tx.commit().await.unwrap();

        assert_no_transaction_in_flight(store).await;
        let entity2 = store.get::<E>(&entity.primary_key()).await.unwrap().unwrap();
        assert_eq!(*entity, *entity2);
    }

    /// The mirror image of [`can_update_entity`], for entities whose primary key determines their
    /// contents: rewriting one under its existing key must fail rather than clobber it.
    ///
    /// The rejection happens at commit rather than at `save`, because `save` only buffers an
    /// operation; nothing reaches SQL until the transaction is applied. The whole transaction is
    /// therefore lost, which is the intended outcome — for these entities a duplicate key with
    /// different contents is a bug, not a caller error to be recovered from.
    pub(crate) async fn cannot_update_entity<E>(store: &Arc<CryptoKeystore>, entity: &E)
    where
        E: 'static
            + Clone
            + std::fmt::Debug
            + Eq
            + EntityRandomUpdateExt
            + Entity
            + EntityDatabaseMutation
            + Send
            + Sync,
    {
        let mut updated = entity.clone();
        updated.random_update();
        assert_ne!(
            *entity, updated,
            "`random_update` left the entity unchanged, so this test would pass vacuously"
        );

        let tx = store.new_transaction().await.unwrap();
        let update_err = updated
            .save(&*tx)
            .expect_err("this entity does not upsert, so rewriting it under its own key must fail");
        assert!(
            matches!(update_err, CryptoKeystoreError::AlreadyExists(table) if table == E::TABLE_NAME),
            "expected a uniqueness violation for {}, got {update_err:?}",
            E::TABLE_NAME
        );
        // a commit here commits nothing because the update was rejected
        tx.commit().await.unwrap();

        assert_no_transaction_in_flight(store).await;
        let mut stored = Arc::unwrap_or_clone(store.get::<E>(&entity.primary_key()).await.unwrap().unwrap());
        stored.equalize();
        assert_eq!(*entity, stored, "the rejected save must have left the row untouched");
    }

    pub(crate) async fn can_remove_entity<E>(store: &Arc<CryptoKeystore>, entity: E)
    where
        E: 'static + Clone + EntityRandomUpdateExt + Entity + EntityDatabaseMutation + Send + Sync,
        E::PrimaryKey: Eq,
    {
        let tx = store.new_transaction().await.unwrap();
        E::delete(&*tx, &entity.primary_key()).unwrap();
        tx.commit().await.unwrap();

        assert_no_transaction_in_flight(store).await;
        let entity2 = store.get::<E>(&entity.primary_key()).await.unwrap();
        assert!(entity2.is_none());

        // The check above binds the primary key into a `WHERE` clause, so it reports "absent" both
        // when the row is really gone and when the lookup binding matches nothing at all. Confirm
        // the removal against `load_all`, which binds no key: it is the only read here that cannot
        // be fooled by the same binding it is being used to validate.
        //
        // Not every primary key is `PartialEq`, but every primary key can produce its byte
        // encoding, which is what the transaction cache already uses for record identity.
        let removed_key = entity.primary_key();
        let remaining = store.load_all::<E>().await.unwrap();
        assert!(
            !remaining.iter().any(|remaining| {
                let remaining_key = remaining.primary_key();
                remaining_key == removed_key
            }),
            "the entity is still in the database, so the removal deleted no rows"
        );
    }

    pub(super) async fn insert_count_entities<E>(store: &Arc<CryptoKeystore>)
    where
        E: 'static + Clone + EntityRandomUpdateExt + Entity + EntityDatabaseMutation + Send + Sync,
    {
        let tx = store.new_transaction().await.unwrap();
        for _ in 0..ENTITY_COUNT {
            // tnt message counters also have a foreign key constraint which must be satisfied
            let mut entity = E::random();
            let any_e: &mut dyn Any = &mut entity;
            let group_id_as_foreign_key = match_heterogenous!(any_e => {
                TargetedMessageRxCounter { conversation_id, .. } => {
                    Some(conversation_id.clone())
                },
                TransientMessageRxCounter { conversation_id, .. } => {
                    Some(conversation_id.clone())
                },
                StoredReInitProposal { conversation_id, .. } => {
                    Some(conversation_id.clone())
                },
                StoredEpochEncryptionKeypair { conversation_id, .. } => {
                    Some(conversation_id.clone())
                },
                InboxMessage { conversation_id, .. } => {
                    Some(conversation_id.clone())
                },
                ||=> None,
            });

            if let Some(id) = group_id_as_foreign_key {
                let mut group = PersistedMlsGroup::random();
                group.id = id;
                attach_valid_credential(&*tx, &mut group);
                group.save(&*tx).unwrap();
            }

            if let Some(group) = any_e.downcast_mut::<PersistedMlsGroup>() {
                attach_valid_credential(&*tx, group);
            }
            satisfy_key_package_dependencies(&*tx, any_e);

            entity.save(&*tx).unwrap();
        }
        tx.commit().await.unwrap();
    }

    pub(crate) async fn can_list_entities_with_find_all<E>(store: &Arc<CryptoKeystore>, ignore_entity_count: bool)
    where
        E: 'static + Clone + EntityRandomUpdateExt + Entity + EntityDatabaseMutation + Send + Sync,
    {
        assert_no_transaction_in_flight(store).await;

        let entities = store.load_all::<E>().await.unwrap();
        if !ignore_entity_count {
            assert_eq!(entities.len(), ENTITY_COUNT);
        }
    }
}

#[cfg(test)]
mod tests {
    use wasm_bindgen_test::*;

    use crate::common::*;

    wasm_bindgen_test_configure!(run_in_dedicated_worker);

    use core_crypto_keystore::entities::*;

    test_for_entity!(test_persisted_mls_group, PersistedMlsGroup);
    test_for_entity!(test_targeted_message_rx_counter, TargetedMessageRxCounter);
    test_for_entity!(test_transient_message_rx_counter, TransientMessageRxCounter);
    test_for_entity!(test_reinit_proposal, StoredReInitProposal);
    test_for_entity!(test_inbox_message, InboxMessage ignore_update:true);
    test_for_entity!(test_mls_credential, StoredCredential ignore_update:true no_borrowed_key:true);
    test_for_entity!(test_mls_keypackage, StoredKeyPackage no_upsert:true);
    test_for_entity!(test_mls_psk_bundle, StoredPskBundle no_upsert:true);
    test_for_entity!(test_mls_encryption_keypair, StoredEncryptionKeyPair no_upsert:true);
    test_for_entity!(test_mls_epoch_encryption_keypair, StoredEpochEncryptionKeypair);
    test_for_entity!(test_mls_hpke_private_key, StoredHpkePrivateKey no_upsert:true no_borrowed_key:true);
    test_for_entity!(test_e2ei_intermediate_cert, X509IntermediateCert);
    test_for_entity!(test_e2ei_crl, X509Crl);
    test_for_entity!(test_e2ei_acme_ca, X509TrustAnchor ignore_entity_count:true no_upsert:true ignore_find_many:true no_borrowed_key:true);
    #[cfg(feature = "proteus-keystore")]
    test_for_entity!(test_proteus_identity, ProteusIdentity ignore_entity_count:true ignore_update:true no_borrowed_key:true);
    #[cfg(feature = "proteus-keystore")]
    test_for_entity!(test_proteus_prekey, ProteusPrekey no_upsert:true no_borrowed_key:true);
    #[cfg(feature = "proteus-keystore")]
    test_for_entity!(test_proteus_session, ProteusSession);

    #[apply(all_storage_types)]
    async fn can_save_and_load_consumer_data(context: KeystoreTestContext) {
        use core_crypto_keystore::traits::{EntityDatabaseMutation as _, FetchFromDatabase as _};

        eprintln!("creating store");
        let store = context.store();

        eprintln!("checking consumer data before it exists");
        assert!(!store.exists::<ConsumerData>().await.unwrap());
        let consumer_data = store.get_unique::<ConsumerData>().await.unwrap();
        assert!(consumer_data.is_none());

        let tx = store.new_transaction().await.unwrap();

        eprintln!("saving some consumer data");
        const DATA: &[u8] = b"here is some arbitrary data";
        ConsumerData {
            content: DATA.to_owned(),
        }
        .save(&*tx)
        .unwrap();

        // from transaction
        eprintln!("checking retrieving consumer data from active transaction");
        assert!(store.exists::<ConsumerData>().await.unwrap());
        let consumer_data = store.get_unique::<ConsumerData>().await.unwrap().unwrap();
        assert_eq!(consumer_data.content, DATA);

        eprintln!("committing transaction");
        tx.commit().await.unwrap();

        // from storage (fallthrough)
        eprintln!("checking retrieving consumer data from storage");
        assert!(store.exists::<ConsumerData>().await.unwrap());
        let consumer_data = store.get_unique::<ConsumerData>().await.unwrap().unwrap();
        assert_eq!(consumer_data.content, DATA);
    }
}

#[cfg(test)]
pub mod utils {
    use core_crypto_keystore::{
        ancillary::ConversationId,
        entities::{
            InboxMessage, PersistedMlsGroup, ProteusSession, StoredCredential, StoredCredentialPk,
            StoredEncryptionKeyPair, StoredEpochEncryptionKeypair, StoredHpkePrivateKey, StoredKeyPackage,
            StoredPskBundle, StoredReInitProposal, TargetedMessageRxCounter, TransientMessageRxCounter, WaitingFor,
            X509TrustAnchor,
        },
    };
    use openmls::prelude::ContentType;
    use rand::{RngExt as _, distr::SampleString};

    const MAX_BLOB_SIZE: std::ops::Range<usize> = 1024..8192;

    fn random_conversation_id() -> ConversationId {
        uuid::Uuid::new_v4().into_bytes().as_slice().into()
    }

    fn random_blob() -> Vec<u8> {
        let mut rng = rand::rng();
        let mut blob = vec![0; rng.random_range(MAX_BLOB_SIZE)];
        rng.fill(&mut blob[..]);
        blob
    }

    pub trait EntityRandomExt {
        fn random() -> Self;
    }
    pub trait EntityRandomUpdateExt: EntityRandomExt {
        fn random_update(&mut self);
        /// Removes auto-generated fields from the entity
        fn equalize(&mut self) {}
    }

    macro_rules! impl_entity_random_ext {
                (
                    $struct_name:ty,
                    $(id_field=$id_field:ident, )?
                    blob_fields=[
                        $($blob_field:ident
                        $( id_like:$id_like:literal)?, )*
                    ]
                    $(, update_fields=[
                        $(($update_field_ident:ident: $update_field_value:expr_2021),)+
                    ])?
                    $(, additional_fields=[
                        $((
                            $additional_field_ident:ident: $additional_field_value:expr_2021
                        ),)+
                    ])?
                ) => {
                    impl EntityRandomExt for $struct_name {
                        fn random() -> Self {
                            $(
                                let uuid = uuid::Uuid::new_v4();
                                let $id_field: [u8; 16] = uuid.into_bytes();
                            )?

                            $(
                                let $blob_field = random_blob();
                            )*

                            Self {
                                $($id_field: $id_field.as_slice().into(),)?
                                $($blob_field,)*
                                $($($update_field_ident: $update_field_value,)+)?
                                $($($additional_field_ident: $additional_field_value,)+)?
                            }
                        }
                    }
                };
            }

    macro_rules! impl_entity_random_update_ext {
                (
                    $struct_name:ty,
                    $(id_field=$id_field:ident, )?
                    blob_fields=[
                        $($blob_field:ident
                        $( id_like:$id_like:literal)?, )*
                    ]
                    $(, update_fields=[
                        $(($update_field_ident:ident: $update_field_value:expr_2021),)+
                    ])?
                    $(, additional_fields=[
                        $((
                            $additional_field_ident:ident: $additional_field_value:expr_2021
                            $(; auto-generated:$equalize:literal)?
                        ),)+
                    ])?
                ) => {

                    impl_entity_random_ext!(
                        $struct_name,
                        $(id_field=$id_field,)?
                        blob_fields=[
                            $($blob_field $(id_like:$id_like)?, )*
                        ]
                        $(, update_fields=[
                            $(($update_field_ident: $update_field_value),)+
                        ])?
                        $(, additional_fields=[
                            $(($additional_field_ident: $additional_field_value),)+
                        ])?
                    );

                    impl EntityRandomUpdateExt for $struct_name {
                        fn random_update(&mut self) {
                            $(
                                // Don't include id-like fields in update
                                let include_in_update = !pat_to_bool!($($id_like)?);
                                if include_in_update {
                                    self.$blob_field = random_blob();
                                }
                            )*
                            $($(
                                self.$update_field_ident = $update_field_value;
                            )+)?
                        }

                        $(
                            fn equalize(&mut self) {
                                $(
                                    let field_should_be_equalized = pat_to_bool!($($equalize)?);
                                    if field_should_be_equalized {
                                        self.$additional_field_ident = $additional_field_value;
                                    }
                                )+
                            }
                        )?
                    }
                };
            }

    impl_entity_random_update_ext!(StoredCredential, blob_fields=[credential,public_key,private_key,], additional_fields=[(session_id: uuid::Uuid::new_v4().hyphenated().to_string().into()),(created_at: 0; auto-generated:true),(ciphersuite: rand::random()),(credential_type: 1),(not_before: StoredCredential::NOT_BEFORE_WITHOUT_CERTIFICATE),]);
    impl_entity_random_update_ext!(StoredEncryptionKeyPair, blob_fields=[pk id_like:true,sk,]);
    impl_entity_random_update_ext!(StoredPskBundle, blob_fields=[psk,psk_id id_like:true,]);
    impl_entity_random_update_ext!(TargetedMessageRxCounter, blob_fields=[], update_fields=[(count: rand::random()),], additional_fields=[(conversation_id: random_conversation_id()),(sender: rand::random()),(epoch: u64::from(rand::random::<u32>())),]);
    impl_entity_random_update_ext!(StoredReInitProposal, blob_fields=[proposal,], additional_fields=[(conversation_id: random_conversation_id()),]);
    impl_entity_random_update_ext!(TransientMessageRxCounter, blob_fields=[], update_fields=[(count: rand::random()),], additional_fields=[(conversation_id: random_conversation_id()),(sender: rand::random()),(epoch: u64::from(rand::random::<u32>())),]);

    // The message is part of the primary key, and a duplicate save is a no-op, so there is nothing to update.
    // The numbers stay within `i64`, which is what SQLite stores, and `waiting_for` is not `Proposal`, which the
    // schema only permits for commits.
    impl_entity_random_update_ext!(InboxMessage, id_field = conversation_id, blob_fields = [message id_like:true,], additional_fields = [(content_type: ContentType::Application),(waiting_for: WaitingFor::Epoch),(epoch: u64::from(rand::random::<u32>())),(arrival_sequence: u64::from(rand::random::<u32>())),]);
    impl_entity_random_update_ext!(X509TrustAnchor, id_field = fingerprint, blob_fields = [content,]);

    impl EntityRandomExt for core_crypto_keystore::entities::X509IntermediateCert {
        fn random() -> Self {
            let mut rng = rand::rng();

            let len = rng.random_range(MAX_BLOB_SIZE);
            let ski_aki_pair = rand::distr::Alphanumeric.sample_string(&mut rng, len);

            let mut content = vec![0; rng.random_range(MAX_BLOB_SIZE)];
            rng.fill(&mut content[..]);

            Self { ski_aki_pair, content }
        }
    }

    impl EntityRandomUpdateExt for core_crypto_keystore::entities::X509IntermediateCert {
        fn random_update(&mut self) {
            let mut rng = rand::rng();
            self.content = vec![0; rng.random_range(MAX_BLOB_SIZE)];
            rng.fill(&mut self.content[..]);
        }
    }

    impl EntityRandomExt for core_crypto_keystore::entities::X509Crl {
        fn random() -> Self {
            let mut rng = rand::rng();

            let len = rng.random_range(10..20);
            let host = rand::distr::Alphanumeric.sample_string(&mut rng, len);
            let distribution_point = format!("https://{host}.com");

            let mut content = vec![0; rng.random_range(MAX_BLOB_SIZE)];
            rng.fill(&mut content[..]);

            Self {
                distribution_point,
                content,
            }
        }
    }

    impl EntityRandomUpdateExt for core_crypto_keystore::entities::X509Crl {
        fn random_update(&mut self) {
            let mut rng = rand::rng();
            self.content = vec![0; rng.random_range(MAX_BLOB_SIZE)];
            rng.fill(&mut self.content[..]);
        }
    }

    #[cfg(feature = "proteus-keystore")]
    const _: () = {
        impl_entity_random_update_ext!(ProteusSession, blob_fields=[session,], additional_fields=[(id: uuid::Uuid::new_v4().hyphenated().to_string()),]);

        impl EntityRandomExt for core_crypto_keystore::entities::ProteusPrekey {
            fn random() -> Self {
                let mut rng = rand::rng();

                // Counted rather than drawn at random. A prekey id is only 16 bits wide and this
                // entity does not upsert, so random ids would collide across the dozen prekeys a
                // single run creates about once in a thousand runs, and each collision would fail
                // the run. Counting makes the ids unique by construction.
                static NEXT_ID: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new(1);
                let id = NEXT_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);

                let mut prekey = vec![0u8; rng.random_range(MAX_BLOB_SIZE)];
                rng.fill(&mut prekey[..]);

                Self::from_raw(id, prekey)
            }
        }

        impl EntityRandomUpdateExt for core_crypto_keystore::entities::ProteusPrekey {
            fn random_update(&mut self) {
                let mut rng = rand::rng();
                self.prekey = vec![0u8; rng.random_range(MAX_BLOB_SIZE)];
                rng.fill(&mut self.prekey[..]);
            }
        }

        impl EntityRandomExt for core_crypto_keystore::entities::ProteusIdentity {
            fn random() -> Self {
                let mut rng = rand::rng();

                let mut sk = vec![0u8; Self::SK_KEY_SIZE];
                rng.fill(&mut sk[..]);
                let mut pk = vec![0u8; Self::PK_KEY_SIZE];
                rng.fill(&mut pk[..]);

                Self { sk, pk }
            }
        }

        impl EntityRandomUpdateExt for core_crypto_keystore::entities::ProteusIdentity {
            fn random_update(&mut self) {
                let mut rng = rand::rng();
                self.sk = vec![0u8; Self::SK_KEY_SIZE];
                rng.fill(&mut self.sk[..]);

                self.pk = vec![0u8; Self::PK_KEY_SIZE];
                rng.fill(&mut self.pk[..]);
            }
        }
    };

    fn random_sha256() -> core_crypto_keystore::Sha256Hash {
        let mut hash = [0; core_crypto_keystore::Sha256Hash::BYTES];
        rand::fill(&mut hash);
        hash.into()
    }

    // The hashes are arbitrary: the keystore stores them without ever deriving them from the key package
    // blob. The credential is a placeholder, which the tests replace with one they have saved, because
    // `mls_key_packages` has a foreign key onto `mls_credentials`.
    impl EntityRandomExt for StoredKeyPackage {
        fn random() -> Self {
            Self {
                key_package_ref: uuid::Uuid::new_v4().hyphenated().to_string().into(),
                key_package: random_blob(),
                credential: StoredCredentialPk {
                    public_key_hash: random_sha256(),
                    credential_type: 1, // type of basic credential
                    not_before: StoredCredential::NOT_BEFORE_WITHOUT_CERTIFICATE,
                },
                hpke_init_public_key_hash: random_sha256(),
            }
        }
    }

    impl EntityRandomUpdateExt for StoredKeyPackage {
        fn random_update(&mut self) {
            self.key_package = random_blob();
        }
    }

    impl EntityRandomExt for StoredHpkePrivateKey {
        fn random() -> Self {
            Self {
                public_key_hash: random_sha256(),
                secret_key: random_blob(),
            }
        }
    }

    impl EntityRandomUpdateExt for StoredHpkePrivateKey {
        fn random_update(&mut self) {
            self.secret_key = random_blob();
        }
    }

    impl EntityRandomExt for StoredEpochEncryptionKeypair {
        fn random() -> Self {
            let mut rng = rand::rng();
            let conversation_id = uuid::Uuid::new_v4().into_bytes();
            let conversation_id = conversation_id.as_slice().into();
            let own_leaf_idx = rng.random();
            // sqlite stores all its integer fields as i64, so if the leftmost bit
            // of an epoch is ever set, the DB will start erroring out.
            // in practice 63 bits is still a big number, so we expect nobody to ever get
            // an epoch that high.
            // here, we just zero out that bit regardless.
            let epoch = rng.random::<u64>() & !(1 << 63);
            let mut keypairs = vec![0; rng.random_range(MAX_BLOB_SIZE)];
            rng.fill(keypairs.as_mut_slice());

            Self {
                conversation_id,
                own_leaf_idx,
                epoch,
                keypairs,
            }
        }
    }

    impl EntityRandomUpdateExt for StoredEpochEncryptionKeypair {
        fn random_update(&mut self) {
            let mut rng = rand::rng();
            let include_in_update = !false;
            if include_in_update {
                self.keypairs = vec![0; rng.random_range(MAX_BLOB_SIZE)];
                rng.fill(self.keypairs.as_mut_slice());
            }
        }
    }

    impl EntityRandomExt for PersistedMlsGroup {
        fn random() -> Self {
            let uuid = uuid::Uuid::new_v4();
            let id: [u8; 16] = uuid.into_bytes();
            Self {
                id: id.as_slice().into(),
                epoch: (u64::from(rand::random::<u32>())),
                ciphersuite: (rand::random()),
                credential_id: {
                    let mut id = [0; core_crypto_keystore::Sha256Hash::BYTES];
                    rand::fill(&mut id);
                    id.into()
                },
                credential_type: 1, // type of basic credential
                credential_not_before: StoredCredential::NOT_BEFORE_WITHOUT_CERTIFICATE,
                own_leaf_index: rand::random(),
                is_pending: false,
                tnt_tx_counter: rand::random(),
            }
        }
    }

    impl EntityRandomUpdateExt for PersistedMlsGroup {
        fn random_update(&mut self) {
            self.epoch = u64::from(rand::random::<u32>());
            self.tnt_tx_counter = rand::random();
        }
    }
}
