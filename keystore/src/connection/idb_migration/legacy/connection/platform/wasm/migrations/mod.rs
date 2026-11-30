mod db_key_type_to_bytes;
mod delete_credential_by_session_id;
mod migration_connection;
mod pre_v04;
mod v00;
mod v02;
mod v03;
mod v04;
mod v05;
mod v06;
mod v07;
mod v08;
mod v09;
mod v10;
mod v11;

pub(crate) use db_key_type_to_bytes::migrate_db_key_type_to_bytes;
pub(super) use delete_credential_by_session_id::delete_credential_by_session_id;
use idb::{Database, Factory};
use openmls::{group::MlsGroup, prelude::Ciphersuite};
use serde::de::DeserializeOwned;

use crate::{
    CryptoKeystoreError, CryptoKeystoreResult, DatabaseKey,
    connection::idb_migration::legacy::{
        connection::{KeystoreDatabaseConnection, storage::WasmEncryptedStorage},
        traits::{Decryptable, Entity},
    },
    deser,
    migrations::LegacyPersistedMlsGroup,
};

/// Rows loaded by [`load_readable_rows`].
///
/// [`Self::rows`] and [`Self::readable_keys`] always have the same size.
struct LoadedRows<T> {
    rows: Vec<T>,
    readable_keys: Vec<Vec<u8>>,
    unreadable_keys: Vec<Vec<u8>>,
}

/// Load all readable rows from the storage.
///
/// The set of storage keys is read once, then each individual row is read separately.
/// Every row in that set is mapped to either the readable or unreadable variant.
///
/// The `map` function is most useful when it's desirable to extract a single field of a stored struct.
///
/// `E` is the entity struct. `T` is the returned variant and is the output of the map.
/// When you just want the entity, you can just pass `Ok` to the map.
///
/// Only errors encountered when getting all storage keys get propagated. Errors which occur
/// loading an individual row are logged and suppressed; their keys are added to the list of unreadable ones.
/// Rows which are deleted between the storage key iteration reading the item have their key added to the list
/// of unreadable ones, but no log line is emitted.
async fn load_readable_rows<E, T>(
    storage: &WasmEncryptedStorage,
    mut map: impl FnMut(E) -> CryptoKeystoreResult<T>,
) -> CryptoKeystoreResult<LoadedRows<T>>
where
    E: Entity<ConnectionType = KeystoreDatabaseConnection> + Decryptable<'static>,
    E::DecryptableFrom: DeserializeOwned,
{
    let mut loaded = LoadedRows {
        rows: Default::default(),
        readable_keys: Default::default(),
        unreadable_keys: Default::default(),
    };
    for key in storage.get_all_storage_keys::<E>().await? {
        match storage
            .get::<E>(&key)
            .await
            .and_then(|maybe_entity| maybe_entity.map(&mut map).transpose())
        {
            Ok(Some(t)) => {
                loaded.rows.push(t);
                loaded.readable_keys.push(key);
            }
            Ok(None) => loaded.unreadable_keys.push(key),
            Err(err) => {
                log::warn!(
                    "dropping an unreadable legacy IndexedDB item ({}) during load due to read failure: {err}",
                    E::TABLE_NAME
                );
                loaded.unreadable_keys.push(key);
            }
        }
    }
    Ok(loaded)
}

/// Read the ciphersuites used by readable MLS groups and return the storage keys of unreadable groups.
async fn load_group_ciphersuites(
    storage: &WasmEncryptedStorage,
) -> CryptoKeystoreResult<(Vec<Ciphersuite>, Vec<Vec<u8>>)> {
    let loaded = load_readable_rows::<LegacyPersistedMlsGroup, _>(storage, |group| {
        Ok(deser::<MlsGroup>(&group.state)?.ciphersuite())
    })
    .await?;
    Ok((loaded.rows, loaded.unreadable_keys))
}

const fn db_version_number(counter: u32) -> u32 {
    // When the DB version was tied to core crypto, the version counter was the sum of 10_000_000
    // for a major version, 1_000 for a patch version. I.e., the number for v1.0.2 was:
    const VERSION_1_0_2: u32 = 10_000_000 + 2_000;
    // From post v1.0.2, we will just increment whenever we need a DB migration.
    VERSION_1_0_2 + counter
}

// Note that we no longer support migration to DB_VERSION_1.
pub(crate) const DB_VERSION_0: u32 = db_version_number(0);
pub(crate) const DB_VERSION_1: u32 = db_version_number(1);
pub(crate) const DB_VERSION_2: u32 = db_version_number(2);
pub(crate) const DB_VERSION_3: u32 = db_version_number(3);
pub(crate) const DB_VERSION_4: u32 = db_version_number(4);
pub(crate) const DB_VERSION_5: u32 = db_version_number(5);
pub(crate) const DB_VERSION_6: u32 = db_version_number(6);
pub(crate) const DB_VERSION_7: u32 = db_version_number(7);
pub(crate) const DB_VERSION_8: u32 = db_version_number(8);
pub(crate) const DB_VERSION_9: u32 = db_version_number(9);
pub(crate) const DB_VERSION_10: u32 = db_version_number(10);
pub(crate) const DB_VERSION_11: u32 = db_version_number(11);

/// This must always be the latest version. Increment when adding a new migration.
pub(crate) const TARGET_VERSION: u32 = DB_VERSION_11;

/// Open an existing idb database with the given name, and migrate it if needed.
pub(crate) async fn open_and_migrate(name: &str, key: &DatabaseKey) -> CryptoKeystoreResult<Database> {
    let factory = Factory::new()?;

    let open_existing = factory.open(name, None)?;
    let existing_db = open_existing.await?;
    let mut version = existing_db.version()?;
    if version == TARGET_VERSION {
        // Migration is not needed, just return existing db
        Ok(existing_db)
    } else {
        // Migration is needed
        existing_db.close();

        while version < TARGET_VERSION {
            version = do_migration_step(version, name, key).await?;
        }

        let open_request = factory.open(name, Some(TARGET_VERSION))?;
        open_request.await.map_err(Into::into)
    }
}

/// Open an existing idb database with the given name, and migrate it if needed to the specified target version.
#[cfg(test)]
pub(crate) async fn open_at(name: &str, key: &DatabaseKey, target_version: u32) -> Database {
    let factory = Factory::new().unwrap();
    let existing_db = factory.open(name, None).unwrap().await.unwrap();

    let mut version = existing_db.version().unwrap();
    if version > target_version {
        panic!("version is ahead of target version");
    } else if version == target_version {
        // Migration is not needed, just return existing db
        existing_db
    } else {
        // Migration is needed
        existing_db.close();

        while version < target_version {
            version = do_migration_step(version, name, key).await.unwrap();
        }

        factory.open(name, Some(target_version)).unwrap().await.unwrap()
    }
}

/// The `from` argument represents the version the migration is performed from the function will
/// return the version number of the DB resulting from the migration.
///
/// To add a new migration, add a new match arm below the latest one.
/// It must match on the version it migrates from, and call a function that performs the migration
/// workload, which returns the version it migrates to, which is the same value as TARGET_VERSION in
/// the function above at the time the migration is added.
///
/// However, do not use the constant but hardcode the value into the function.
/// This way it will keep working once a new migration is added after it.
async fn do_migration_step(from: u32, name: &str, key: &DatabaseKey) -> CryptoKeystoreResult<u32> {
    match from {
        // idb returns version 1 for freshly opened databases so here we just
        // need to initialize object stores.
        1 => v04::migrate(name).await,
        DB_VERSION_4 => v05::migrate(name).await,
        DB_VERSION_5 => v06::migrate(name, key).await,
        DB_VERSION_6 => v07::migrate(name, key).await,
        DB_VERSION_7 => v08::migrate(name, key).await,
        DB_VERSION_8 => v09::migrate(name, key).await,
        DB_VERSION_9 => v10::migrate(name, key).await,
        DB_VERSION_10 => v11::migrate(name, key).await,
        _ => Err(CryptoKeystoreError::MigrationNotSupported(from)),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::LazyLock;

    use idb::{
        Event as _, Request as _,
        builder::{DatabaseBuilder, ObjectStoreBuilder},
    };
    use rand::{
        Rng as _,
        distr::{Alphanumeric, SampleString as _},
    };
    use serde::Serialize as _;
    use wasm_bindgen::JsValue;

    use super::*;
    use crate::{
        connection::idb_migration::legacy::{
            self,
            connection::{ConnectionType, Database, storage::WasmStorageWrapper},
            traits::{Entity, EntityBase as _, EntityDatabaseMutation as _},
        },
        entities::ProteusPrekey,
        migrations::{StoredCredentialV36, StoredSignatureKeypair, V6Credential},
    };

    pub(crate) static TEST_ENCRYPTION_KEY: LazyLock<DatabaseKey> = LazyLock::new(DatabaseKey::generate);

    wasm_bindgen_test::wasm_bindgen_test_configure!(run_in_browser);

    fn store_name() -> String {
        format!("corecrypto.{}.test", Alphanumeric.sample_string(&mut rand::rng(), 12))
    }

    #[core_crypto_macros::jspi_wasm_bindgen_test]
    pub(crate) async fn can_run_migrations() {
        let name = store_name();
        let factory = Factory::new().expect("factory");
        factory.delete(&name).expect("delete request").await.expect("wiping db");

        let test_builder = |version| -> DatabaseBuilder {
            v03::get_builder(&name)
                .add_object_store(ObjectStoreBuilder::new("regression_check").auto_increment(false))
                .version(version)
        };

        let idb = test_builder(DB_VERSION_3).build().await.expect("DB VERSION 3");

        assert!(idb.store_names().contains(&"regression_check".into()));
        idb.close();

        Database::migrate_db_key_type_to_bytes(&name, "test1234", &TEST_ENCRYPTION_KEY)
            .await
            .unwrap();

        let mut conn = Database::migration_connection(test_builder(DB_VERSION_4), &TEST_ENCRYPTION_KEY)
            .await
            .expect("DB_VERSION_4");

        let WasmStorageWrapper::Persistent(db) = conn.storage_mut().wrapper() else {
            panic!("Storage isn't persistent");
        };

        let store_names = db.store_names();

        assert!(store_names.contains(&"regression_check".into()));

        assert!(store_names.contains(&"mls_psk_bundles".into()));
        assert!(store_names.contains(&"mls_hpke_private_keys".into()));
        assert!(store_names.contains(&"mls_encryption_keypairs".into()));
        assert!(store_names.contains(&"mls_keypackages".into()));
        assert!(store_names.contains(&"mls_credentials".into()));
        assert!(store_names.contains(&"mls_groups".into()));
        assert!(store_names.contains(&"mls_pending_groups".into()));
        assert!(store_names.contains(&"proteus_prekeys".into()));
        assert!(store_names.contains(&"proteus_identities".into()));
        assert!(store_names.contains(&"proteus_sessions".into()));
        conn.close().await.expect("closing connection");

        let migrated_db = Database::open(ConnectionType::Persistent(&name), &TEST_ENCRYPTION_KEY)
            .await
            .expect("completing migrations");

        migrated_db.close().await.expect("closing connection");
        let factory = Factory::new().expect("factory");
        factory.delete(&name).expect("delete request").await.expect("wiping db");
    }

    #[core_crypto_macros::jspi_wasm_bindgen_test]
    async fn v6_upgrade_can_resume_after_credential_conversion_commits() {
        let name = store_name();
        let factory = Factory::new().expect("factory");
        let credential = V6Credential {
            session_id: b"session id".to_vec(),
            credential: b"serialized credential".to_vec(),
            created_at: 2025,
            signature_scheme: openmls::prelude::SignatureScheme::ECDSA_SECP256R1_SHA256 as u16,
            public_key: b"public key".to_vec(),
            private_key: b"private key".to_vec(),
        };

        // Reproduce the state committed by the old converter before it opened the version-change transaction.
        let conn = Database::migration_connection(v05::get_builder(&name), &TEST_ENCRYPTION_KEY)
            .await
            .expect("opening v5");
        Database::migration_transaction(conn, async |tx| credential.save(tx).await)
            .await
            .expect("committing the converted credential under v5");

        let mut interrupted_upgrade = factory.open(&name, Some(DB_VERSION_6)).expect("opening v6");
        interrupted_upgrade.on_upgrade_needed(|event| {
            let request = event.target().expect("upgrade request");
            request
                .database()
                .expect("database")
                .delete_object_store(StoredSignatureKeypair::TABLE_NAME)
                .expect("removing the obsolete store");
            request
                .transaction()
                .expect("version-change transaction")
                .abort()
                .expect("aborting the version change");
        });
        let Err(idb::Error::DomException(error)) = interrupted_upgrade.await else {
            panic!("the interrupted upgrade should fail with a DOM exception");
        };
        assert_eq!(error.name(), "AbortError");

        let db = factory.open(&name, None).unwrap().await.unwrap();
        let version = db.version().unwrap();
        assert_eq!(version, DB_VERSION_5);
        assert!(
            db.store_names()
                .iter()
                .any(|name| name == StoredSignatureKeypair::TABLE_NAME)
        );
        db.close();

        assert_eq!(
            do_migration_step(version, &name, &TEST_ENCRYPTION_KEY)
                .await
                .expect("retrying the v5 to v6 migration"),
            DB_VERSION_6
        );

        let db = factory.open(&name, None).unwrap().await.unwrap();
        assert_eq!(db.version().unwrap(), DB_VERSION_6);
        assert!(
            !db.store_names()
                .iter()
                .any(|name| name == StoredSignatureKeypair::TABLE_NAME)
        );
        db.close();

        let mut conn = Database::migration_connection(v06::get_builder(&name), &TEST_ENCRYPTION_KEY)
            .await
            .expect("reopening v6");
        let actual = V6Credential::load_all(&mut conn).await.expect("loading credentials");
        assert_eq!(actual, [credential]);
        conn.close().await.expect("closing connection");
        factory.delete(&name).unwrap().await.unwrap();
    }

    #[core_crypto_macros::jspi_wasm_bindgen_test]
    pub(crate) async fn v9_schema_allows_multiple_creds_per_session() {
        let name = store_name();
        const LEN_RANGE: std::ops::Range<usize> = 1024..8192;
        let mut rng = rand::rng();

        let builder = v09::get_builder(&name);
        let conn = Database::migration_connection(builder, &TEST_ENCRYPTION_KEY)
            .await
            .expect("DB_VERSION_9");

        Database::migration_transaction(conn, async |tx| {
            use openmls::prelude::Ciphersuite;
            use rand::RngExt as _;

            let mut random_vec = || {
                let len = rng.random_range(LEN_RANGE);
                let v: Vec<u8> = (0..len).map(|_| rng.random()).collect();
                v
            };

            let public_key = random_vec();
            let cred_a = StoredCredentialV36 {
                session_id: random_vec(),
                credential: random_vec(),
                created_at: 2025,
                ciphersuite: Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519 as u16,
                public_key,
                private_key: random_vec(),
            };

            // Insert a second credential
            let mut cred_b = cred_a.clone();
            cred_b.public_key = random_vec();

            let credentials = [cred_a, cred_b];
            for credential in credentials {
                credential.save(tx).await?;
            }

            Ok(())
        })
        .await
        .expect("inserting test data");

        let builder = v09::get_builder(&name);
        let mut conn = Database::migration_connection(builder, &TEST_ENCRYPTION_KEY)
            .await
            .expect("DB_VERSION_9");

        let count = <StoredCredentialV36 as Entity>::count(&mut conn)
            .await
            .expect("credential count");

        assert_eq!(count, 2);

        let migrated_db = Database::open(ConnectionType::Persistent(&name), &TEST_ENCRYPTION_KEY)
            .await
            .expect("completing migrations");

        migrated_db.close().await.expect("closing connection");
        let factory = Factory::new().expect("factory");
        factory.delete(&name).expect("delete request").await.expect("wiping db");
    }

    /// v9 swaps a staging store over `mls_credentials`, and the deletion of the old store is part
    /// of that swap. A deletion recorded on a `DatabaseBuilder` is replayed on every later upgrade
    /// which inherits that builder, so v10 -- built on v9's -- used to delete `mls_credentials`
    /// again, this time the renamed store holding every credential, and then recreate it empty.
    ///
    /// Nothing caught it: the loss was silent, and the store still existed afterwards with the
    /// right shape. It only surfaced downstream, as conversations whose credential could no longer
    /// be resolved. v9's swap is the chain's only remove-then-rename-onto-the-same-name pair, so
    /// credentials are the only store this could have hit.
    #[core_crypto_macros::jspi_wasm_bindgen_test]
    pub(crate) async fn credentials_survive_the_upgrades_after_v9() {
        let name = store_name();
        let public_key = seed_credential_at_v9(&name).await;

        // run the rest of the chain exactly as production does
        open_and_migrate(&name, &TEST_ENCRYPTION_KEY)
            .await
            .expect("migrating to the target version")
            .close();

        assert_surviving_credential(&name, &public_key, "the upgrade past v9").await;
    }

    /// A crash between two steps leaves the database at an intermediate version, so v10's builder
    /// also has to be correct when it runs against a database whose credentials store is *already*
    /// in its post-rename form, rather than only as the step straight after v9's swap.
    #[core_crypto_macros::jspi_wasm_bindgen_test]
    pub(crate) async fn credentials_survive_a_resumed_migration() {
        let name = store_name();
        let public_key = seed_credential_at_v9(&name).await;

        // stop partway, as an interrupted upgrade would
        open_at(&name, &TEST_ENCRYPTION_KEY, DB_VERSION_10).await.close();
        // then resume
        open_and_migrate(&name, &TEST_ENCRYPTION_KEY)
            .await
            .expect("resuming the migration")
            .close();

        assert_surviving_credential(&name, &public_key, "a migration resumed at v10").await;
    }

    /// Put one credential into a fresh database migrated up to v9, and hand back its public key.
    ///
    /// Asserts the credential is really there, so that a caller checking it survived some later
    /// step cannot pass vacuously.
    async fn seed_credential_at_v9(name: &str) -> Vec<u8> {
        use openmls::prelude::Ciphersuite;

        let factory = Factory::new().expect("factory");
        factory.delete(name).expect("delete request").await.expect("wiping db");

        let public_key = b"this is a credential public key".to_vec();

        let conn = Database::migration_connection(v09::get_builder(name), &TEST_ENCRYPTION_KEY)
            .await
            .expect("DB_VERSION_9");
        let credential = StoredCredentialV36 {
            session_id: b"session id".to_vec(),
            credential: b"serialized credential".to_vec(),
            created_at: 2025,
            ciphersuite: Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519 as u16,
            public_key: public_key.clone(),
            private_key: b"private key".to_vec(),
        };
        Database::migration_transaction(conn, async |tx| credential.save(tx).await)
            .await
            .expect("saving a credential at v9");

        let mut conn = Database::migration_connection(v09::get_builder(name), &TEST_ENCRYPTION_KEY)
            .await
            .expect("DB_VERSION_9");
        assert_eq!(
            <StoredCredentialV36 as Entity>::count(&mut conn)
                .await
                .expect("counting"),
            1,
            "the credential must be present at v9 for its survival past v9 to mean anything"
        );
        conn.close().await.expect("closing connection");

        public_key
    }

    /// Assert that the database at the target version still holds exactly the seeded credential,
    /// then wipe it.
    async fn assert_surviving_credential(name: &str, public_key: &[u8], survived: &str) {
        let mut conn = Database::migration_connection(v11::get_builder(name), &TEST_ENCRYPTION_KEY)
            .await
            .expect("TARGET_VERSION");
        let surviving = <StoredCredentialV36 as Entity>::load_all(&mut conn)
            .await
            .expect("loading credentials");
        conn.close().await.expect("closing connection");

        assert_eq!(surviving.len(), 1, "exactly one credential must survive {survived}");
        assert_eq!(surviving[0].public_key, public_key);

        let factory = Factory::new().expect("factory");
        factory.delete(name).expect("delete request").await.expect("wiping db");
    }

    #[core_crypto_macros::jspi_wasm_bindgen_test]
    async fn enumerated_storage_keys_can_read_and_delete_records() {
        let name = store_name();
        let prekey = ProteusPrekey::from_raw(12345, vec![0, 255]);
        let conn = Database::migration_connection(v11::get_builder(&name), &TEST_ENCRYPTION_KEY)
            .await
            .unwrap();
        Database::migration_transaction(conn, async |tx| prekey.save(tx).await)
            .await
            .unwrap();

        let conn = Database::migration_connection(v11::get_builder(&name), &TEST_ENCRYPTION_KEY)
            .await
            .unwrap();
        let keys = conn.storage().get_all_storage_keys::<ProteusPrekey>().await.unwrap();
        assert_eq!(keys, [prekey.id.to_le_bytes().to_vec()]);
        let key = &keys[0];
        let stored = conn.storage().get::<ProteusPrekey>(key).await.unwrap();
        assert_eq!(stored.as_ref(), Some(&prekey));
        Database::migration_transaction(conn, async |tx| {
            tx.delete::<ProteusPrekey>(key).await?;
            Ok(())
        })
        .await
        .unwrap();

        let conn = Database::migration_connection(v11::get_builder(&name), &TEST_ENCRYPTION_KEY)
            .await
            .unwrap();
        assert!(
            conn.storage()
                .get_all_storage_keys::<ProteusPrekey>()
                .await
                .unwrap()
                .is_empty()
        );
        conn.close().await.unwrap();
        Factory::new().unwrap().delete(&name).unwrap().await.unwrap();
    }

    #[core_crypto_macros::jspi_wasm_bindgen_test]
    pub(crate) async fn data_is_preserved_through_migrations() {
        let db_name = store_name();
        // this entity type is simple, stable from v0 through v10, and we do not expect
        // it to change in the future
        const TABLE_NAME: &str = ProteusPrekey::TABLE_NAME;

        // clear the factory before beginning
        let factory = Factory::new().unwrap();
        factory.delete(&db_name).unwrap().await.unwrap();

        const ENTITY_KEY: u16 = 12345;
        const ENTITY_VALUE: &[u8] = b"here is a test entity, do not mess with it";

        // put some data into a version 4 database
        {
            // version 4 is the earliest version that we natively generate anymore
            let database = open_at(&db_name, &TEST_ENCRYPTION_KEY, DB_VERSION_4).await;
            let transaction = database
                .transaction(&[TABLE_NAME], idb::TransactionMode::ReadWrite)
                .unwrap();
            let object_store = transaction.object_store(TABLE_NAME).unwrap();

            let serializer = serde_wasm_bindgen::Serializer::json_compatible();

            // this is structurally similar to a proper proteus prekey, but notice we're skipping
            // all the encryption/decryption steps as those are irrelevant to the storage feature
            // under test here
            let js_key = ENTITY_KEY.into();
            let js_entity = serde_json::json!({
                "id": ENTITY_KEY,
                "prekey": ENTITY_VALUE,
            })
            .serialize(&serializer)
            .unwrap();
            object_store.put(&js_entity, Some(&js_key)).unwrap();

            transaction.commit().unwrap();
            database.close();
        }

        // get the same data from a current-version database
        {
            let database = open_at(&db_name, &TEST_ENCRYPTION_KEY, TARGET_VERSION).await;
            let transaction = database
                .transaction(&[TABLE_NAME], idb::TransactionMode::ReadOnly)
                .unwrap();
            let object_store = transaction.object_store(TABLE_NAME).unwrap();

            let value = object_store
                .get(JsValue::from(ENTITY_KEY))
                .unwrap()
                .await
                .unwrap()
                .expect("object store contains value at entity key");
            let value = serde_wasm_bindgen::from_value::<serde_json::Value>(value).unwrap();

            let id = value
                .get("id")
                .and_then(serde_json::Value::as_number)
                .and_then(serde_json::Number::as_u64)
                .expect("id is present in value") as u16;
            assert_eq!(id, ENTITY_KEY);

            let prekey = value
                .get("prekey")
                .and_then(serde_json::Value::as_array)
                .expect("prekey is present in value")
                .iter()
                .map(|value| {
                    value
                        .as_number()
                        .expect("value is a number")
                        .as_u64()
                        .expect("value is an integer") as u8
                })
                .collect::<Vec<_>>();
            assert_eq!(prekey, ENTITY_VALUE);
            database.close();
        }

        let conn = Database::migration_connection(v11::get_builder(&db_name), &TEST_ENCRYPTION_KEY)
            .await
            .unwrap();
        assert!(conn.storage().get_all_storage_keys::<ProteusPrekey>().await.is_err());
        conn.close().await.unwrap();

        factory.delete(&db_name).unwrap().await.unwrap();
    }
}
