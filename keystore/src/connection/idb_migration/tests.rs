//! The legacy IndexedDB import, exercised end to end.
//!
//! Nothing else runs [`maybe_migrate`]: the legacy module's own tests stop at the final IndexedDB version, and
//! every other test of the new connection starts from an empty database. This is the only place the two halves
//! meet, and so the only place which can notice that an importer writes a shape the target schema does not have.

use std::sync::Arc;

use idb::{Factory, KeyPath, TransactionMode, builder::ObjectStoreBuilder};
use js_sys::{Array, Object, Reflect, Uint8Array};
use openmls::prelude::{ContentType, Credential as MlsCredential, TlsSerializeTrait as _};
use rand::distr::{Alphanumeric, SampleString as _};
use rusqlite::Connection;
use wasm_bindgen::JsValue;
use x509_cert::der::{Decode as _, DecodePem as _, Encode as _};

use super::*;
#[cfg(feature = "proteus-keystore")]
use crate::entities::ProteusIdentity;
use crate::{
    Sha256Hash,
    ancillary::ConversationIdRef,
    connection::{
        Database,
        idb_migration::legacy::connection::{
            Database as LegacyDatabase, KeystoreDatabaseConnection,
            platform::wasm::migrations::{
                DB_VERSION_6, DB_VERSION_7, DB_VERSION_8, DB_VERSION_9, DB_VERSION_10, DB_VERSION_11, TARGET_VERSION,
                open_at,
            },
            storage::{WasmEncryptedStorage, WasmStorageWrapper},
        },
        os_unknown,
    },
    entities::{
        ConsumerData, InboxMessage, PersistedMlsGroup, StoredCredential, StoredCredentialPk,
        StoredEpochEncryptionKeypair, StoredEpochEncryptionKeypairPkRef, StoredKeyPackage, WaitingFor, X509Crl,
        X509IntermediateCert, X509TrustAnchor,
    },
    migrations::historical::V6Credential,
    traits::FetchFromDatabase as _,
};

wasm_bindgen_test::wasm_bindgen_test_configure!(run_in_dedicated_worker);

/// The row seeded into each legacy object store.
///
/// The values are deliberately distinct per entity so that a row which lands in the wrong table, or under the
/// wrong key, cannot pass for the right one. Where a later migration parses a value, the value is real: the
/// credential deserializes as an MLS credential, the trust anchor as a DER certificate, and the epoch keypair
/// id as the `(conversation_id, own_leaf_index, epoch)` tuple V34 splits it into. Group state is opaque bytes,
/// since the keystore has no crypto provider with which to build an actual group; see [`seed::GROUP_STATE`].
mod seed {
    pub(super) const CONSUMER_DATA: &[u8] = b"consumer data kept across the import";

    /// A self-signed Ed25519 root, so that V28 can parse it and fingerprint its public key.
    pub(super) const TRUST_ANCHOR_PEM: &str = "-----BEGIN CERTIFICATE-----
MIIBgzCCATWgAwIBAgIUeN2a19U9hEAnnXPaKGG8/IBnN3EwBQYDK2VwMDcxFTAT
BgNVBAMMDFRlc3QgUm9vdCBDQTERMA8GA1UECgwIVGVzdCBPcmcxCzAJBgNVBAYT
AlVTMB4XDTI2MDgwNjEyNDI0MFoXDTM2MDgwMzEyNDI0MFowNzEVMBMGA1UEAwwM
VGVzdCBSb290IENBMREwDwYDVQQKDAhUZXN0IE9yZzELMAkGA1UEBhMCVVMwKjAF
BgMrZXADIQCcdQkyHFLytpptb0OsLfDq2GhNmIf2EYRih5jeT1SKvaNTMFEwHQYD
VR0OBBYEFIHxxlwJp4caZR40MyYvQHFuKKdWMB8GA1UdIwQYMBaAFIHxxlwJp4ca
ZR40MyYvQHFuKKdWMA8GA1UdEwEB/wQFMAMBAf8wBQYDK2VwA0EA5Ssdm0IaTfSc
lQjd5t/n3C5DLK70tXC7x6Qpdhn57cNqtjxVQnL7R7yr8ZHCps1+XuZgpaEbVx//
r9IJmL6kDQ==
-----END CERTIFICATE-----
";
    pub(super) const CRL_DISTRIBUTION_POINT: &str = "https://example.com/crl";
    pub(super) const CRL: &[u8] = b"a DER certificate list";
    pub(super) const INTERMEDIATE_SKI_AKI: &str = "ski+aki";
    pub(super) const INTERMEDIATE_CERT: &[u8] = b"a DER intermediate certificate";

    pub(super) const GROUP_ID: &[u8] = b"an established conversation";
    /// Opaque, not a real `MlsGroup`. The import copies it verbatim, which is all this test asserts of it.
    ///
    /// V39 deserializes group state and drops rows it cannot read, so the group family is checked at the V22
    /// checkpoint only, never through the fully migrated database.
    pub(super) const GROUP_STATE: &[u8] = b"serialized state of the established conversation";
    pub(super) const GROUP_PARENT_ID: &[u8] = b"parent of the established conversation";
    pub(super) const BUFFERED_COMMIT: &[u8] = b"a commit buffered for the established conversation";

    pub(super) const PENDING_GROUP_ID: &[u8] = b"a conversation joined by external commit";
    pub(super) const PENDING_GROUP_STATE: &[u8] = b"serialized state of the pending conversation";
    pub(super) const PENDING_GROUP_CFG: &[u8] = b"custom configuration of the pending conversation";
    pub(super) const PENDING_MESSAGE: &[u8] = b"a message which arrived before the pending join was merged";

    pub(super) const CREDENTIAL_SESSION_ID: &[u8] = b"session id of the credential";
    pub(super) const CREDENTIAL_PUBLIC_KEY: &[u8] = b"public key of the credential";
    pub(super) const CREDENTIAL_PRIVATE_KEY: &[u8] = b"private key of the credential";
    pub(super) const CREDENTIAL_CREATED_AT: u64 = 1_700_000_000;
    pub(super) const CREDENTIAL_CIPHERSUITE: u16 = 1;

    pub(super) const ENCRYPTION_PK: &[u8] = b"public half of an encryption keypair";
    pub(super) const ENCRYPTION_SK: &[u8] = b"secret half of an encryption keypair";
    pub(super) const HPKE_PK: &[u8] = b"public half of an hpke keypair";
    pub(super) const HPKE_SK: &[u8] = b"secret half of an hpke keypair";
    pub(super) const PSK_ID: &[u8] = b"id of a pre-shared key";
    pub(super) const PSK: &[u8] = b"a pre-shared key";
    pub(super) const KEY_PACKAGE_REF: &[u8] = b"hash reference of a key package";
    /// Opaque, not a real `KeyPackage`. The import copies it verbatim, which is all this test asserts of it.
    ///
    /// V45 deserializes key packages and drops rows it cannot read, and V46 then drops the HPKE init key which
    /// belonged to it, so both are checked at the V22 checkpoint only, never through the fully migrated database.
    pub(super) const KEY_PACKAGE: &[u8] = b"a serialized key package";

    pub(super) const EPOCH_KEYPAIR_OWN_LEAF_INDEX: u32 = 3;
    pub(super) const EPOCH_KEYPAIR_EPOCH: u64 = 7;
    pub(super) const EPOCH_KEYPAIRS: &[u8] = b"serialized epoch encryption keypairs";

    pub(super) const PROTEUS_IDENTITY_SK: [u8; 64] = [0x51; 64];
    pub(super) const PROTEUS_IDENTITY_PK: [u8; 32] = [0x5b; 32];
    pub(super) const PROTEUS_PREKEY_ID: u16 = 42;
    pub(super) const PROTEUS_PREKEY: &[u8] = b"a proteus prekey";
    pub(super) const PROTEUS_SESSION_ID: &str = "proteus session id";
    pub(super) const PROTEUS_SESSION: &[u8] = b"a serialized proteus session";
}

fn trust_anchor_der() -> Vec<u8> {
    x509_cert::Certificate::from_pem(seed::TRUST_ANCHOR_PEM)
        .expect("the seed certificate is valid PEM")
        .to_der()
        .expect("a parsed certificate re-encodes")
}

fn basic_credential() -> Vec<u8> {
    MlsCredential::new_basic(seed::CREDENTIAL_SESSION_ID.to_vec())
        .tls_serialize_detached()
        .expect("a basic credential serializes")
}

fn basic_credential_type() -> u16 {
    MlsCredential::new_basic(Vec::new()).credential_type().into()
}

/// The pre-V34 primary key of an epoch keypair: conversation id, then own leaf index, then epoch, both big-endian.
fn epoch_keypair_id() -> Vec<u8> {
    let mut id = seed::GROUP_ID.to_vec();
    id.extend_from_slice(&seed::EPOCH_KEYPAIR_OWN_LEAF_INDEX.to_be_bytes());
    id.extend_from_slice(&seed::EPOCH_KEYPAIR_EPOCH.to_be_bytes());
    id
}

/// A legacy entity, populated with its row from [`seed`].
///
/// Every entity in `for_each_imported_legacy_entity!` must implement this, or [`seed_every_imported_entity`]
/// does not compile. That is the point: an entity the import copies but this test does not seed is an entity
/// whose import is untested.
trait Seed {
    fn seed() -> Self;
}

impl Seed for LegacyConsumerData {
    fn seed() -> Self {
        Self {
            content: seed::CONSUMER_DATA.to_vec(),
        }
    }
}

impl Seed for E2eiAcmeCA {
    fn seed() -> Self {
        Self {
            content: trust_anchor_der(),
        }
    }
}

impl Seed for E2eiCrl {
    fn seed() -> Self {
        Self {
            distribution_point: seed::CRL_DISTRIBUTION_POINT.to_owned(),
            content: seed::CRL.to_vec(),
        }
    }
}

impl Seed for E2eiIntermediateCert {
    fn seed() -> Self {
        Self {
            ski_aki_pair: seed::INTERMEDIATE_SKI_AKI.to_owned(),
            content: seed::INTERMEDIATE_CERT.to_vec(),
        }
    }
}

impl Seed for LegacyMlsPendingMessage {
    fn seed() -> Self {
        Self {
            conversation_id: seed::PENDING_GROUP_ID.to_vec(),
            message: seed::PENDING_MESSAGE.to_vec(),
        }
    }
}

impl Seed for LegacyPersistedMlsGroup {
    fn seed() -> Self {
        Self {
            id: seed::GROUP_ID.to_vec(),
            state: seed::GROUP_STATE.to_vec(),
            parent_id: Some(seed::GROUP_PARENT_ID.to_vec()),
        }
    }
}

impl Seed for LegacyStoredBufferedCommit {
    fn seed() -> Self {
        Self::new(seed::GROUP_ID.to_vec(), seed::BUFFERED_COMMIT.to_vec())
    }
}

impl Seed for StoredCredentialV36 {
    fn seed() -> Self {
        Self {
            public_key: seed::CREDENTIAL_PUBLIC_KEY.to_vec(),
            session_id: seed::CREDENTIAL_SESSION_ID.to_vec(),
            credential: basic_credential(),
            created_at: seed::CREDENTIAL_CREATED_AT,
            ciphersuite: seed::CREDENTIAL_CIPHERSUITE,
            private_key: seed::CREDENTIAL_PRIVATE_KEY.to_vec(),
        }
    }
}

impl Seed for StoredEncryptionKeyPair {
    fn seed() -> Self {
        Self {
            pk: seed::ENCRYPTION_PK.to_vec(),
            sk: seed::ENCRYPTION_SK.to_vec(),
        }
    }
}

impl Seed for V33StoredEpochEncryptionKeypair {
    fn seed() -> Self {
        Self {
            id: epoch_keypair_id(),
            keypairs: seed::EPOCH_KEYPAIRS.to_vec(),
        }
    }
}

impl Seed for StoredHpkePrivateKeyV45 {
    fn seed() -> Self {
        Self {
            pk: seed::HPKE_PK.to_vec(),
            sk: seed::HPKE_SK.to_vec(),
        }
    }
}

impl Seed for StoredKeypackage {
    fn seed() -> Self {
        Self {
            keypackage_ref: seed::KEY_PACKAGE_REF.to_vec(),
            keypackage: seed::KEY_PACKAGE.to_vec(),
        }
    }
}

impl Seed for StoredPskBundle {
    fn seed() -> Self {
        Self {
            psk_id: seed::PSK_ID.to_vec(),
            psk: seed::PSK.to_vec(),
        }
    }
}

#[cfg(feature = "proteus-keystore")]
impl Seed for LegacyProteusIdentity {
    fn seed() -> Self {
        Self {
            sk: seed::PROTEUS_IDENTITY_SK.to_vec(),
            pk: seed::PROTEUS_IDENTITY_PK.to_vec(),
        }
    }
}

#[cfg(feature = "proteus-keystore")]
impl Seed for ProteusPrekey {
    fn seed() -> Self {
        Self::from_raw(seed::PROTEUS_PREKEY_ID, seed::PROTEUS_PREKEY.to_vec())
    }
}

#[cfg(feature = "proteus-keystore")]
impl Seed for ProteusSession {
    fn seed() -> Self {
        Self {
            id: seed::PROTEUS_SESSION_ID.to_owned(),
            session: seed::PROTEUS_SESSION.to_vec(),
        }
    }
}

impl Seed for IdbPersistedMlsPendingGroup {
    fn seed() -> Self {
        Self {
            id: seed::PENDING_GROUP_ID.into(),
            state: seed::PENDING_GROUP_STATE.to_vec(),
            parent_id: None,
            custom_configuration: seed::PENDING_GROUP_CFG.to_vec(),
        }
    }
}

/// Create a legacy IndexedDB database at its final version, holding one row in every object store.
///
/// Rows are written through the legacy entities' own write path, exactly as the last IndexedDB-backed release
/// wrote them, so this covers the import's SQL against the schema it targets. It does not cover drift in the
/// legacy entities' serialized shape: those entities both write and read here, so they agree with themselves
/// by construction. Pinning the shape old clients actually wrote needs a captured fixture.
async fn seed_legacy_database(name: &str, key: &DatabaseKey) {
    let idb = open_at(name, key, TARGET_VERSION).await;
    let conn =
        KeystoreDatabaseConnection::from_inner(WasmEncryptedStorage::new(key, WasmStorageWrapper::Persistent(idb)));

    LegacyDatabase::migration_transaction(conn, async |tx| {
        // The pending group is copied by hand by the import, so it is listed by hand here.
        tx.save(&IdbPersistedMlsPendingGroup::seed()).await?;

        macro_rules! seed_every_imported_entity {
            ($( $(#[$attribute:meta])* $entity:ty ),* $(,)?) => {
                $(
                    $(#[$attribute])*
                    {
                        tx.save(&<$entity as Seed>::seed()).await?;
                    }
                )*
            };
        }
        for_each_imported_legacy_entity!(seed_every_imported_entity);

        Ok(())
    })
    .await
    .expect("seeding the legacy database");
}

/// Assert that every seeded row arrived in the schema the import targets, before any later migration touches it.
///
/// This checkpoint is what the import itself is responsible for, and the only point at which the group family
/// can be checked at all; see [`seed::GROUP_STATE`].
fn assert_imported_at_v22(conn: &Connection) {
    let user_version: i64 = conn.query_one("PRAGMA user_version", [], |row| row.get(0)).unwrap();
    assert_eq!(
        user_version, 22,
        "the import must land at the schema version matching the final IDB version"
    );

    // Every query below expects exactly one row: `query_one` fails on zero rows and on more than one.

    let content: Vec<u8> = conn
        .query_one("SELECT content FROM consumer_data", [], |row| row.get(0))
        .expect("consumer_data holds the imported row");
    assert_eq!(content, seed::CONSUMER_DATA);

    let content: Vec<u8> = conn
        .query_one("SELECT content FROM e2ei_acme_ca", [], |row| row.get(0))
        .expect("e2ei_acme_ca holds the imported row");
    assert_eq!(content, trust_anchor_der());

    let (dp, content): (String, Vec<u8>) = conn
        .query_one("SELECT distribution_point, content FROM e2ei_crls", [], |row| {
            Ok((row.get(0)?, row.get(1)?))
        })
        .expect("e2ei_crls holds the imported row");
    assert_eq!(dp, seed::CRL_DISTRIBUTION_POINT);
    assert_eq!(content, seed::CRL);

    let (ski_aki, content): (String, Vec<u8>) = conn
        .query_one("SELECT ski_aki_pair, content FROM e2ei_intermediate_certs", [], |row| {
            Ok((row.get(0)?, row.get(1)?))
        })
        .expect("e2ei_intermediate_certs holds the imported row");
    assert_eq!(ski_aki, seed::INTERMEDIATE_SKI_AKI);
    assert_eq!(content, seed::INTERMEDIATE_CERT);

    // V22 predates V31, so the conversation id is still in the column named `id`
    let (id, message): (Vec<u8>, Vec<u8>) = conn
        .query_one("SELECT id, message FROM mls_pending_messages", [], |row| {
            Ok((row.get(0)?, row.get(1)?))
        })
        .expect("mls_pending_messages holds the imported row");
    assert_eq!(id, seed::PENDING_GROUP_ID);
    assert_eq!(message, seed::PENDING_MESSAGE);

    let (id, state, parent_id): (Vec<u8>, Vec<u8>, Option<Vec<u8>>) = conn
        .query_one("SELECT id, state, parent_id FROM mls_groups", [], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?))
        })
        .expect("mls_groups holds the imported row");
    assert_eq!(id, seed::GROUP_ID);
    assert_eq!(state, seed::GROUP_STATE);
    assert_eq!(parent_id.as_deref(), Some(seed::GROUP_PARENT_ID));

    let (id, state): (Vec<u8>, Vec<u8>) = conn
        .query_one("SELECT id, state FROM mls_pending_groups", [], |row| {
            Ok((row.get(0)?, row.get(1)?))
        })
        .expect("mls_pending_groups holds the imported row");
    assert_eq!(id, seed::PENDING_GROUP_ID);
    assert_eq!(state, seed::PENDING_GROUP_STATE);

    let (id, commit): (Vec<u8>, Vec<u8>) = conn
        .query_one(
            "SELECT conversation_id, commit_data FROM mls_buffered_commits",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .expect("mls_buffered_commits holds the imported row");
    assert_eq!(id, seed::GROUP_ID);
    assert_eq!(commit, seed::BUFFERED_COMMIT);

    let (hash, public_key, session_id, credential, created_at, ciphersuite, private_key): (
        Sha256Hash,
        Vec<u8>,
        Vec<u8>,
        Vec<u8>,
        u64,
        u16,
        Vec<u8>,
    ) = conn
        .query_one(
            "SELECT public_key_sha256, public_key, session_id, credential, unixepoch(created_at), ciphersuite, \
             private_key FROM mls_credentials",
            [],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                    row.get(6)?,
                ))
            },
        )
        .expect("mls_credentials holds the imported row");
    assert_eq!(hash, Sha256Hash::hash_from(seed::CREDENTIAL_PUBLIC_KEY));
    assert_eq!(public_key, seed::CREDENTIAL_PUBLIC_KEY);
    assert_eq!(session_id, seed::CREDENTIAL_SESSION_ID);
    assert_eq!(credential, basic_credential());
    assert_eq!(created_at, seed::CREDENTIAL_CREATED_AT);
    assert_eq!(ciphersuite, seed::CREDENTIAL_CIPHERSUITE);
    assert_eq!(private_key, seed::CREDENTIAL_PRIVATE_KEY);

    for (table, pk, sk) in [
        ("mls_encryption_keypairs", seed::ENCRYPTION_PK, seed::ENCRYPTION_SK),
        ("mls_hpke_private_keys", seed::HPKE_PK, seed::HPKE_SK),
    ] {
        let (hash, stored_pk, stored_sk): (Sha256Hash, Vec<u8>, Vec<u8>) = conn
            .query_one(&format!("SELECT pk_sha256, pk, sk FROM {table}"), [], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?))
            })
            .unwrap_or_else(|err| panic!("{table} holds the imported row: {err}"));
        assert_eq!(hash, Sha256Hash::hash_from(pk), "{table}");
        assert_eq!(stored_pk, pk, "{table}");
        assert_eq!(stored_sk, sk, "{table}");
    }

    let (hash, psk_id, psk): (Sha256Hash, Vec<u8>, Vec<u8>) = conn
        .query_one("SELECT id_sha256, psk_id, psk FROM mls_psk_bundles", [], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?))
        })
        .expect("mls_psk_bundles holds the imported row");
    assert_eq!(hash, Sha256Hash::hash_from(seed::PSK_ID));
    assert_eq!(psk_id, seed::PSK_ID);
    assert_eq!(psk, seed::PSK);

    // V22 predates the V26 spelling change
    let (key_package_ref, key_package): (Vec<u8>, Vec<u8>) = conn
        .query_one("SELECT keypackage_ref, keypackage FROM mls_keypackages", [], |row| {
            Ok((row.get(0)?, row.get(1)?))
        })
        .expect("mls_keypackages holds the imported row");
    assert_eq!(key_package_ref, seed::KEY_PACKAGE_REF);
    assert_eq!(key_package, seed::KEY_PACKAGE);

    // V22 predates V34, so the composite key is still packed into `id`
    let (id, keypairs): (Vec<u8>, Vec<u8>) = conn
        .query_one("SELECT id, keypairs FROM mls_epoch_encryption_keypairs", [], |row| {
            Ok((row.get(0)?, row.get(1)?))
        })
        .expect("mls_epoch_encryption_keypairs holds the imported row");
    assert_eq!(id, epoch_keypair_id());
    assert_eq!(keypairs, seed::EPOCH_KEYPAIRS);

    #[cfg(feature = "proteus-keystore")]
    {
        let (sk, pk): (Vec<u8>, Vec<u8>) = conn
            .query_one("SELECT sk, pk FROM proteus_identities", [], |row| {
                Ok((row.get(0)?, row.get(1)?))
            })
            .expect("proteus_identities holds the imported row");
        assert_eq!(sk, seed::PROTEUS_IDENTITY_SK);
        assert_eq!(pk, seed::PROTEUS_IDENTITY_PK);

        let (id, prekey): (u16, Vec<u8>) = conn
            .query_one("SELECT id, key FROM proteus_prekeys", [], |row| {
                Ok((row.get(0)?, row.get(1)?))
            })
            .expect("proteus_prekeys holds the imported row");
        assert_eq!(id, seed::PROTEUS_PREKEY_ID);
        assert_eq!(prekey, seed::PROTEUS_PREKEY);

        let (id, session): (String, Vec<u8>) = conn
            .query_one("SELECT id, session FROM proteus_sessions", [], |row| {
                Ok((row.get(0)?, row.get(1)?))
            })
            .expect("proteus_sessions holds the imported row");
        assert_eq!(id, seed::PROTEUS_SESSION_ID);
        assert_eq!(session, seed::PROTEUS_SESSION);
    }
}

/// Assert that the imported rows are reachable through the fully migrated database's own API.
///
/// The V22 checkpoint proves the import wrote what it should; this proves what it wrote is what the rest of
/// the crate expects to find, after every migration between V22 and the present has had its say.
async fn assert_imported_and_migrated(db: &Database, credential_created_at: u64) {
    let consumer_data = db
        .get_unique::<ConsumerData>()
        .await
        .unwrap()
        .expect("consumer data survives the import");
    assert_eq!(consumer_data.content, seed::CONSUMER_DATA);

    let trust_anchors = db.load_all::<X509TrustAnchor>().await.unwrap();
    assert_eq!(trust_anchors.len(), 1, "the acme ca becomes the one trust anchor");
    assert_eq!(trust_anchors[0].content, trust_anchor_der());

    let crl = db
        .get_borrowed::<X509Crl>(seed::CRL_DISTRIBUTION_POINT)
        .await
        .unwrap()
        .expect("the crl survives the import");
    assert_eq!(crl.content, seed::CRL);

    let intermediate = db
        .get_borrowed::<X509IntermediateCert>(seed::INTERMEDIATE_SKI_AKI)
        .await
        .unwrap()
        .expect("the intermediate certificate survives the import");
    assert_eq!(intermediate.content, seed::INTERMEDIATE_CERT);

    // Like the epoch keypair below, the pending message belongs to the group family, so it only survives as far
    // as the V22 checkpoint. V39 drops its pending conversation because the state is opaque bytes, and V44 then
    // discards the message along with it, so V51 has nothing to move into the inbox.
    // `imports_a_database_captured_from_v9_3_4` covers the surviving case, against a captured pending join whose
    // state really does deserialize.
    let inbox_messages = db
        .search::<InboxMessage, _>(ConversationIdRef::new(seed::PENDING_GROUP_ID))
        .await
        .unwrap();
    assert!(
        inbox_messages.is_empty(),
        "V39 drops this pending conversation, so its pending message must not reach the inbox"
    );

    let credential = db
        .get::<StoredCredential>(&StoredCredentialPk::new(
            Sha256Hash::hash_from(seed::CREDENTIAL_PUBLIC_KEY),
            basic_credential_type(),
            StoredCredential::NOT_BEFORE_WITHOUT_CERTIFICATE,
        ))
        .await
        .unwrap()
        .expect("the credential survives the import and is reachable by its post-V37 key");
    assert_eq!(credential.session_id, seed::CREDENTIAL_SESSION_ID);
    assert_eq!(credential.credential, basic_credential());
    assert_eq!(credential.created_at, credential_created_at);
    assert_eq!(credential.ciphersuite, seed::CREDENTIAL_CIPHERSUITE);
    assert_eq!(credential.public_key, seed::CREDENTIAL_PUBLIC_KEY);
    assert_eq!(credential.private_key, seed::CREDENTIAL_PRIVATE_KEY);

    let encryption_keypair = db
        .get_borrowed::<StoredEncryptionKeyPair>(seed::ENCRYPTION_PK)
        .await
        .unwrap()
        .expect("the encryption keypair survives the import");
    assert_eq!(encryption_keypair.sk, seed::ENCRYPTION_SK);

    let psk_bundle = db
        .get_borrowed::<StoredPskBundle>(seed::PSK_ID)
        .await
        .unwrap()
        .expect("the psk bundle survives the import");
    assert_eq!(psk_bundle.psk, seed::PSK);

    // [`seed::KEY_PACKAGE`] explains why the key package and its HPKE init key only reach the V22 checkpoint.
    // `assert_imported_at_v22` pins that the import copied both across, and
    // `imports_a_database_captured_from_v9_3_4` covers the surviving case, against captured key packages
    // which really do deserialize.
    assert!(
        db.get_borrowed::<StoredKeyPackage>(seed::KEY_PACKAGE_REF)
            .await
            .unwrap()
            .is_none(),
        "V45 drops a key package it cannot deserialize"
    );
    assert!(
        db.get::<crate::entities::StoredHpkePrivateKey>(&Sha256Hash::hash_from(seed::HPKE_PK))
            .await
            .unwrap()
            .is_none(),
        "V46 keeps only the HPKE init keys of key packages which survived V45"
    );

    // The epoch keypair belongs to the group family, and [`seed::GROUP_STATE`] explains why that family
    // only reaches the V22 checkpoint: V39 drops the conversation because its state is opaque bytes. The
    // keypair used to outlive its conversation anyway, having no foreign key to stop it; V41 gives it one,
    // so it is now discarded alongside the conversation it was generated for.
    //
    // `assert_imported_at_v22` pins that the import copied this row across in the first place, and
    // `imports_a_database_captured_from_v9_3_4` covers the surviving case — V34's split of the composite
    // key included — against captured conversations whose state really does deserialize.
    let epoch_keypair = db
        .get_borrowed::<StoredEpochEncryptionKeypair>(StoredEpochEncryptionKeypairPkRef::new(
            seed::GROUP_ID,
            seed::EPOCH_KEYPAIR_OWN_LEAF_INDEX,
            seed::EPOCH_KEYPAIR_EPOCH,
        ))
        .await
        .unwrap();
    assert!(
        epoch_keypair.is_none(),
        "V39 drops this conversation, so V41 must not leave its epoch keypair behind"
    );

    #[cfg(feature = "proteus-keystore")]
    {
        let identity = db
            .get::<ProteusIdentity>(&())
            .await
            .unwrap()
            .expect("the proteus identity survives the import");
        assert_eq!(identity.sk, seed::PROTEUS_IDENTITY_SK);
        assert_eq!(identity.pk, seed::PROTEUS_IDENTITY_PK);

        let prekey = db
            .get::<ProteusPrekey>(&seed::PROTEUS_PREKEY_ID)
            .await
            .unwrap()
            .expect("the proteus prekey survives the import");
        assert_eq!(prekey.prekey, seed::PROTEUS_PREKEY);

        let session = db
            .get_borrowed::<ProteusSession>(seed::PROTEUS_SESSION_ID)
            .await
            .unwrap()
            .expect("the proteus session survives the import");
        assert_eq!(session.session, seed::PROTEUS_SESSION);
    }
}

/// A legacy IndexedDB database holding one row in every object store is imported in full.
///
/// This follows the production path piece by piece so that the import's own output can be inspected: the
/// connection is opened exactly as `Database::open` opens it, which runs the import, then the V22 schema is
/// checked directly, then the same connection is initialised as `Database::open` would have initialised it,
/// and the result is checked through the public API.
#[wasm_bindgen_test::wasm_bindgen_test]
async fn imports_every_legacy_entity() {
    let name = format!("corecrypto.{}.test", Alphanumeric.sample_string(&mut rand::rng(), 12));
    let key = DatabaseKey::generate();
    let factory = Factory::new().expect("factory");
    factory.delete(&name).expect("delete request").await.expect("wiping db");

    seed_legacy_database(&name, &key).await;
    assert!(
        legacy_idb_exists(&name).await,
        "the seeded legacy database must exist for this test to mean anything"
    );

    // this is what `Database::open` does first, and it is where the import runs
    let (conn, fs) = os_unknown::open(&name, &key)
        .await
        .expect("opening the new database over an existing legacy database imports it");
    assert_imported_at_v22(&conn);

    // and this is the rest of `Database::open`
    let db = Database::init(conn, Box::new(fs), MigrationTarget::Latest)
        .await
        .expect("migrating the imported data");
    assert_imported_and_migrated(&db, seed::CREDENTIAL_CREATED_AT).await;

    assert!(
        !legacy_idb_exists(&name).await,
        "the legacy database must be deleted once its data has been imported"
    );

    db.wipe().await.expect("wiping the new database");
}

/// Opening a second time neither re-imports nor disturbs what the first import produced.
#[wasm_bindgen_test::wasm_bindgen_test]
async fn a_second_open_after_import_is_a_no_op() {
    let name = format!("corecrypto.{}.test", Alphanumeric.sample_string(&mut rand::rng(), 12));
    let key = DatabaseKey::generate();
    let factory = Factory::new().expect("factory");
    factory.delete(&name).expect("delete request").await.expect("wiping db");

    seed_legacy_database(&name, &key).await;

    let db = Database::open(&name, &key)
        .await
        .expect("the first open imports the legacy database");
    Arc::into_inner(db)
        .expect("no other reference to the database")
        .close()
        .await
        .expect("closing after the import");

    let db = Database::open(&name, &key)
        .await
        .expect("the second open finds an already-migrated database");
    assert_imported_and_migrated(&db, seed::CREDENTIAL_CREATED_AT).await;

    Arc::into_inner(db)
        .expect("no other reference to the database")
        .wipe()
        .await
        .expect("wiping the new database");
}

/// The IndexedDB contents of a keystore written by v9.3.4.
///
/// The v9 series wrote IndexedDB schema version 5, so restoring this exercises the legacy chain's v6 to v11 steps
/// on real rows before the import runs. The keystore was populated through that release's public API, so every row
/// is one a real client could have written; see `fixtures/README.md` and the constants in
/// `fixtures/generate-legacy-idb-v9.3.4.rs`, which [`captured`] mirrors. Bytes are tagged as `{"$u8": "<hex>"}`,
/// since JSON cannot otherwise tell a `Uint8Array` from an array of numbers, and IndexedDB keys of the two kinds do
/// not compare equal.
///
/// This is the only thing which pins what old clients actually wrote: the legacy entities in this crate both
/// write and read, so they always agree with themselves, and [`imports_every_legacy_entity`] cannot notice
/// when their serialized shape drifts away from the data in the field.
const LEGACY_FIXTURE_V9_3_4: &str = include_str!("fixtures/legacy-idb-v9.3.4.json");

/// The IndexedDB contents of a keystore written by v10.1.0, the last release whose wasm keystore wrote IndexedDB.
///
/// Captured by saving the same rows as [`seed`] through that release's public API; see `fixtures/README.md`. It is
/// kept alongside the v9.3.4 capture because the two generations keyed some rows differently, and each capture
/// catches what the other cannot.
const LEGACY_FIXTURE_V10_1_0: &str = include_str!("fixtures/legacy-idb-v10.1.0.json");

/// An encrypted SQLite page captured after v10.5.3 initialized a keystore through the relaxed-IDB VFS.
///
/// See `fixtures/README.md` and `fixtures/generate-relaxed-idb-vfs-v10.5.3.rs` for its provenance.
const RELAXED_IDB_VFS_FIXTURE_V10_5_3: &str = include_str!("fixtures/relaxed-idb-vfs-v10.5.3.json");

/// What the generator put into the captured keystore; these must match `fixtures/generate-legacy-idb-v9.3.4.rs`.
mod captured {
    pub(super) const CLIENT_ID: &[u8] = b"alice-legacy-fixture@wire.com:0a1b2c3d";
    pub(super) const ESTABLISHED_CONVERSATION_ID: &[u8] = b"legacy-fixture-established-conversation";
    pub(super) const PENDING_CONVERSATION_ID: &[u8] = b"legacy-fixture-pending-conversation";
    pub(super) const CIPHERSUITE: u16 = 1;
    pub(super) const PROTEUS_PREKEY_ID: u16 = 7;
    pub(super) const PROTEUS_SESSION_ID: &str = "legacy-fixture-proteus-session-with-bob";
    pub(super) const CONSUMER_DATA: &[u8] = b"consumer data kept across the import";
    pub(super) const CRL_DISTRIBUTION_POINT: &str = "https://example.com/legacy-fixture.crl";
    pub(super) const ROOT_CA_COMMON_NAME: &str = "Legacy Fixture Root CA";
    pub(super) const INTERMEDIATE_CA_COMMON_NAME: &str = "Legacy Fixture Intermediate CA";
}

fn fixture(json: &str) -> serde_json::Value {
    serde_json::from_str(json).expect("the fixture is valid JSON")
}

/// How many rows the capture holds in `store`, for stores whose rows the import must carry across one for one.
fn captured_row_count(json: &str, store: &str) -> usize {
    fixture(json)["stores"][store]
        .as_array()
        .unwrap_or_else(|| panic!("the fixture has a store named {store}"))
        .len()
}

/// Rebuild a JavaScript value from its tagged JSON encoding.
fn fixture_value_to_js(value: &serde_json::Value) -> JsValue {
    match value {
        serde_json::Value::Null => JsValue::NULL,
        serde_json::Value::Bool(b) => JsValue::from_bool(*b),
        serde_json::Value::Number(n) => JsValue::from_f64(n.as_f64().expect("fixture numbers are finite")),
        serde_json::Value::String(s) => JsValue::from_str(s),
        serde_json::Value::Array(items) => items.iter().map(fixture_value_to_js).collect::<Array>().into(),
        serde_json::Value::Object(fields) => {
            if let Some(serde_json::Value::String(hex)) = fields.get("$u8")
                && fields.len() == 1
            {
                let bytes = hex::decode(hex).expect("fixture bytes are hex");
                return Uint8Array::from(bytes.as_slice()).into();
            }
            let object = Object::new();
            for (name, field) in fields {
                Reflect::set(&object, &JsValue::from_str(name), &fixture_value_to_js(field))
                    .expect("setting a property on a fresh object");
            }
            object.into()
        }
    }
}

/// Restore the genuine relaxed-IDB VFS record captured from v10.5.3.
async fn restore_relaxed_idb_vfs_fixture(json: &str) -> DatabaseKey {
    let fixture = fixture(json);
    let name = fixture["database_name"]
        .as_str()
        .expect("fixture records the database name");
    let store_name = fixture["store"]
        .as_str()
        .expect("fixture records the object store name");
    let row = &fixture["row"];
    let factory = Factory::new().expect("factory");
    factory
        .delete(CORE_CRYPTO_10_VFS_DATABASE)
        .expect("delete request")
        .await
        .expect("wiping the shared v10 VFS database");

    let idb = idb::Database::builder(CORE_CRYPTO_10_VFS_DATABASE)
        .add_object_store(ObjectStoreBuilder::new(store_name).key_path(Some(KeyPath::new_array(["path", "offset"]))))
        .build()
        .await
        .expect("restoring the v10 VFS database");
    let transaction = idb
        .transaction(&[store_name], TransactionMode::ReadWrite)
        .expect("opening a write transaction");
    transaction
        .object_store(store_name)
        .expect("opening the blocks store")
        .put(&fixture_value_to_js(&row["value"]), None)
        .expect("creating the page write request")
        .await
        .expect("restoring the captured v10 page");
    transaction.commit().expect("committing the page").await.unwrap();
    idb.close();

    assert_eq!(row["key"][0].as_str(), Some(name));
    DatabaseKey::try_from(
        hex::decode(fixture["database_key"].as_str().expect("fixture records its key")).expect("key is hex"),
    )
    .expect("key has the right length")
}

/// Recreate the captured legacy database under `name`, at the schema version it was captured at, and return its
/// encryption key.
async fn restore_legacy_fixture(name: &str, json: &str) -> DatabaseKey {
    let fixture = fixture(json);
    let key = DatabaseKey::try_from(
        hex::decode(fixture["database_key"].as_str().expect("fixture records its key")).expect("key is hex"),
    )
    .expect("key has the right length");
    let version = fixture["version"].as_u64().expect("fixture records its version") as u32;
    let stores = fixture["stores"].as_object().expect("fixture records its stores");

    // the current legacy builders create the object stores; only the rows come from the capture
    let idb = open_at(name, &key, version).await;
    for (store_name, rows) in stores {
        let rows = rows.as_array().expect("a store is a list of rows");
        if rows.is_empty() {
            continue;
        }
        let transaction = idb
            .transaction(&[store_name.as_str()], TransactionMode::ReadWrite)
            .unwrap_or_else(|err| panic!("the current legacy schema has no object store {store_name}: {err}"));
        let store = transaction.object_store(store_name).unwrap();
        for row in rows {
            let key = fixture_value_to_js(&row["key"]);
            let value = fixture_value_to_js(&row["value"]);
            store
                .put(&value, Some(&key))
                .unwrap()
                .await
                .unwrap_or_else(|err| panic!("restoring a row into {store_name}: {err}"));
        }
        transaction.commit().unwrap().await.unwrap();
    }
    idb.close();

    key
}

/// The common name of a DER certificate, so that a certificate can be recognised without embedding its bytes.
fn certificate_common_name(der: &[u8]) -> String {
    let certificate = x509_cert::Certificate::from_der(der).expect("the stored certificate is DER");
    certificate.tbs_certificate().subject().to_string()
}

#[wasm_bindgen_test::wasm_bindgen_test]
async fn v6_migrates_readable_credentials_alongside_unreadable_records() {
    let name = format!("corecrypto.{}.test", Alphanumeric.sample_string(&mut rand::rng(), 12));
    let key = restore_legacy_fixture(&name, LEGACY_FIXTURE_V9_3_4).await;
    let captured = fixture(LEGACY_FIXTURE_V9_3_4);
    let idb = Factory::new().unwrap().open(&name, None).unwrap().await.unwrap();
    let transaction = idb
        .transaction(
            &["mls_credentials", "mls_signature_keypairs"],
            TransactionMode::ReadWrite,
        )
        .unwrap();
    for (store, encrypted_field) in [("mls_credentials", "credential"), ("mls_signature_keypairs", "keypair")] {
        let row = fixture_value_to_js(&captured["stores"][store][0]["value"]);
        Reflect::set(
            &row,
            &JsValue::from_str(encrypted_field),
            &Uint8Array::from([0xff; 48].as_slice()).into(),
        )
        .unwrap();
        transaction
            .object_store(store)
            .unwrap()
            .put(&row, Some(&Uint8Array::from(b"unreadable v5 record".as_slice()).into()))
            .unwrap()
            .await
            .unwrap();
    }
    transaction
        .object_store("mls_credentials")
        .unwrap()
        .put(
            &JsValue::NULL,
            Some(&Uint8Array::from(b"null v5 credential".as_slice()).into()),
        )
        .unwrap()
        .await
        .unwrap();
    transaction.commit().unwrap().await.unwrap();
    idb.close();

    let db = Database::open(&name, &key).await.unwrap();
    let credentials = db.load_all::<StoredCredential>().await.unwrap();
    assert_eq!(credentials.len(), 1);
    assert_eq!(credentials[0].session_id, captured::CLIENT_ID);
    Arc::into_inner(db).unwrap().wipe().await.unwrap();
}

#[wasm_bindgen_test::wasm_bindgen_test]
async fn v7_imports_readable_groups_and_credentials_alongside_corrupt_rows() {
    let name = format!("corecrypto.{}.test", Alphanumeric.sample_string(&mut rand::rng(), 12));
    let key = restore_legacy_fixture(&name, LEGACY_FIXTURE_V9_3_4).await;
    let idb = open_at(&name, &key, DB_VERSION_6).await;

    let transaction = idb
        .transaction(&["mls_groups", "mls_credentials"], TransactionMode::ReadWrite)
        .unwrap();
    for store in ["mls_groups", "mls_credentials"] {
        transaction
            .object_store(store)
            .unwrap()
            .put(
                &JsValue::NULL,
                Some(&Uint8Array::from(b"unreadable v6 row".as_slice()).into()),
            )
            .unwrap()
            .await
            .unwrap();
    }
    transaction.commit().unwrap().await.unwrap();

    let conn =
        KeystoreDatabaseConnection::from_inner(WasmEncryptedStorage::new(&key, WasmStorageWrapper::Persistent(idb)));
    LegacyDatabase::migration_transaction(conn, async |tx| {
        let group = LegacyPersistedMlsGroup {
            id: b"invalid MLS state".to_vec(),
            state: Vec::new(),
            parent_id: None,
        };
        tx.save(&group).await?;
        let credential = V6Credential {
            session_id: b"unknown signature scheme".to_vec(),
            credential: vec![1],
            created_at: 1,
            signature_scheme: u16::MAX,
            public_key: vec![2],
            private_key: vec![3],
        };
        tx.save(&credential).await
    })
    .await
    .unwrap();

    let db = Database::open(&name, &key).await.unwrap();
    let credentials = db.load_all::<StoredCredential>().await.unwrap();
    assert_eq!(credentials.len(), 1);
    assert_eq!(credentials[0].session_id, captured::CLIENT_ID);
    assert_eq!(credentials[0].ciphersuite, captured::CIPHERSUITE);
    assert!(
        db.get_borrowed::<PersistedMlsGroup>(ConversationIdRef::new(captured::ESTABLISHED_CONVERSATION_ID))
            .await
            .unwrap()
            .is_some()
    );
    Arc::into_inner(db).unwrap().wipe().await.unwrap();
}

#[wasm_bindgen_test::wasm_bindgen_test]
async fn v8_deletes_unreadable_rows_before_later_migrations() {
    let name = format!("corecrypto.{}.test", Alphanumeric.sample_string(&mut rand::rng(), 12));
    let key = restore_legacy_fixture(&name, LEGACY_FIXTURE_V9_3_4).await;
    let idb = open_at(&name, &key, DB_VERSION_7).await;
    let corrupt_key = b"unreadable v7 row".as_slice();

    let transaction = idb
        .transaction(&["mls_credentials"], TransactionMode::ReadWrite)
        .unwrap();
    transaction
        .object_store("mls_credentials")
        .unwrap()
        .put(
            &JsValue::from_str("invalid credential"),
            Some(&Uint8Array::from(corrupt_key).into()),
        )
        .unwrap()
        .await
        .unwrap();
    transaction.commit().unwrap().await.unwrap();

    let conn =
        KeystoreDatabaseConnection::from_inner(WasmEncryptedStorage::new(&key, WasmStorageWrapper::Persistent(idb)));
    LegacyDatabase::migration_transaction(conn, async |tx| {
        let group = LegacyPersistedMlsGroup {
            id: corrupt_key.to_vec(),
            state: Vec::new(),
            parent_id: None,
        };
        tx.save(&group).await
    })
    .await
    .unwrap();

    let idb = open_at(&name, &key, DB_VERSION_8).await;
    for table in ["mls_groups", "mls_credentials"] {
        let transaction = idb.transaction(&[table], TransactionMode::ReadOnly).unwrap();
        let row = transaction
            .object_store(table)
            .unwrap()
            .get(JsValue::from(Uint8Array::from(corrupt_key)))
            .unwrap()
            .await
            .unwrap();
        assert!(row.is_none(), "v8 must remove the unreadable row from {table}");
    }
    idb.close();

    let db = Database::open(&name, &key).await.unwrap();
    let credentials = db.load_all::<StoredCredential>().await.unwrap();
    assert_eq!(credentials.len(), 1);
    assert_eq!(credentials[0].session_id, captured::CLIENT_ID);
    assert!(
        db.get_borrowed::<PersistedMlsGroup>(ConversationIdRef::new(captured::ESTABLISHED_CONVERSATION_ID))
            .await
            .unwrap()
            .is_some()
    );
    Arc::into_inner(db).unwrap().wipe().await.unwrap();
}

#[wasm_bindgen_test::wasm_bindgen_test]
async fn v9_copies_readable_credentials_and_discards_stale_staging_rows() {
    use serde::Serialize as _;

    use super::legacy::traits::Encrypting as _;

    let name = format!("corecrypto.{}.test", Alphanumeric.sample_string(&mut rand::rng(), 12));
    let key = restore_legacy_fixture(&name, LEGACY_FIXTURE_V9_3_4).await;
    let idb = open_at(&name, &key, DB_VERSION_8).await;
    let storage = WasmEncryptedStorage::new(&key, WasmStorageWrapper::Persistent(idb));
    let WasmStorageWrapper::Persistent(idb) = storage.wrapper() else {
        unreachable!();
    };
    let stale = StoredCredentialV36 {
        session_id: b"stale session".to_vec(),
        credential: b"stale credential".to_vec(),
        created_at: 1,
        ciphersuite: captured::CIPHERSUITE,
        public_key: b"stale public key".to_vec(),
        private_key: b"stale private key".to_vec(),
    };
    let stale_value = stale
        .encrypt(&storage.cipher)
        .unwrap()
        .serialize(&serde_wasm_bindgen::Serializer::json_compatible())
        .unwrap();
    let source_key = Uint8Array::from(Sha256Hash::hash_from(&stale.public_key).as_ref());
    let staged_key = Uint8Array::from(stale.public_key.as_slice()).into();
    let transaction = idb
        .transaction(&["mls_credentials", "mls_credentials_new"], TransactionMode::ReadWrite)
        .unwrap();
    transaction
        .object_store("mls_credentials")
        .unwrap()
        .put(&JsValue::from_str("unreadable credential"), Some(&source_key.into()))
        .unwrap()
        .await
        .unwrap();
    transaction
        .object_store("mls_credentials_new")
        .unwrap()
        .put(&stale_value, Some(&staged_key))
        .unwrap()
        .await
        .unwrap();
    transaction.commit().unwrap().await.unwrap();
    drop(storage);

    let idb = open_at(&name, &key, DB_VERSION_9).await;
    let transaction = idb
        .transaction(&["mls_credentials"], TransactionMode::ReadOnly)
        .unwrap();
    let store = transaction.object_store("mls_credentials").unwrap();
    assert!(store.get(staged_key).unwrap().await.unwrap().is_none());
    assert_eq!(store.count(None).unwrap().await.unwrap(), 1);
    idb.close();

    let db = Database::open(&name, &key).await.unwrap();
    let credentials = db.load_all::<StoredCredential>().await.unwrap();
    assert_eq!(credentials.len(), 1);
    assert_eq!(credentials[0].session_id, captured::CLIENT_ID);
    Arc::into_inner(db).unwrap().wipe().await.unwrap();
}

#[wasm_bindgen_test::wasm_bindgen_test]
async fn v11_rewrites_readable_groups_and_deletes_unreadable_groups() {
    use super::legacy::traits::EncryptData as _;

    let name = format!("corecrypto.{}.test", Alphanumeric.sample_string(&mut rand::rng(), 12));
    let key = restore_legacy_fixture(&name, LEGACY_FIXTURE_V9_3_4).await;
    let idb = open_at(&name, &key, DB_VERSION_10).await;
    let storage = WasmEncryptedStorage::new(&key, WasmStorageWrapper::Persistent(idb));
    let WasmStorageWrapper::Persistent(idb) = storage.wrapper() else {
        unreachable!();
    };
    let group = LegacyPersistedMlsGroup {
        id: captured::ESTABLISHED_CONVERSATION_ID.to_vec(),
        state: Vec::new(),
        parent_id: None,
    };
    let parent_id = b"parent group";
    let encrypted_parent = group.encrypt_data(&storage.cipher, parent_id).unwrap();
    let group_key = JsValue::from(Uint8Array::from(group.id.as_slice()));
    let corrupt_key = JsValue::from(Uint8Array::from(b"unreadable v10 group".as_slice()));

    let transaction = idb.transaction(&["mls_groups"], TransactionMode::ReadWrite).unwrap();
    let store = transaction.object_store("mls_groups").unwrap();
    let row = store.get(group_key.clone()).unwrap().await.unwrap().unwrap();
    let parent_field = JsValue::from_str("parent_id");
    Reflect::set(&row, &parent_field, &Uint8Array::from(encrypted_parent.as_slice())).unwrap();
    store.put(&row, Some(&group_key)).unwrap().await.unwrap();
    Reflect::set(
        &row,
        &JsValue::from_str("id"),
        &Uint8Array::from(b"corrupt v10 group id".as_slice()),
    )
    .unwrap();
    Reflect::set(&row, &parent_field, &Uint8Array::from([0xff; 48].as_slice())).unwrap();
    store.put(&row, Some(&corrupt_key)).unwrap().await.unwrap();
    transaction.commit().unwrap().await.unwrap();
    drop(storage);

    let idb = open_at(&name, &key, DB_VERSION_11).await;
    let transaction = idb.transaction(&["mls_groups"], TransactionMode::ReadOnly).unwrap();
    let store = transaction.object_store("mls_groups").unwrap();
    let row = store.get(group_key).unwrap().await.unwrap().unwrap();
    let parent: Vec<u8> = serde_wasm_bindgen::from_value(Reflect::get(&row, &parent_field).unwrap()).unwrap();
    assert_eq!(parent, parent_id);
    assert!(store.get(corrupt_key).unwrap().await.unwrap().is_none());
    idb.close();
    Factory::new().unwrap().delete(&name).unwrap().await.unwrap();
}

/// A database captured from a v9.3.4 client is upgraded through the legacy chain and imported in full.
///
/// [`imports_every_legacy_entity`] proves the import handles what the legacy entities write today. This proves
/// the whole path handles what an old client actually wrote, from IndexedDB schema version 5 through the legacy
/// upgrade steps, the import, and every SQL migration after it. Because the rows are real, the group family can
/// be checked through the fully migrated database here, which the seeded tests cannot do.
#[wasm_bindgen_test::wasm_bindgen_test]
async fn imports_a_database_captured_from_v9_3_4() {
    let name = format!("corecrypto.{}.test", Alphanumeric.sample_string(&mut rand::rng(), 12));
    let factory = Factory::new().expect("factory");
    factory.delete(&name).expect("delete request").await.expect("wiping db");

    let key = restore_legacy_fixture(&name, LEGACY_FIXTURE_V9_3_4).await;
    assert!(
        legacy_idb_exists(&name).await,
        "the restored legacy database must exist for this test to mean anything"
    );

    let db = Database::open(&name, &key)
        .await
        .expect("opening the new database over the captured legacy database upgrades and imports it");

    // the credential and its keypair, merged by the v6 step and given a ciphersuite by the v7 step
    let credentials = db.load_all::<StoredCredential>().await.unwrap();
    assert_eq!(
        credentials.len(),
        1,
        "the one credential survives the v6 and v7 credential steps"
    );
    let credential = &credentials[0];
    assert_eq!(credential.session_id, captured::CLIENT_ID);
    assert_eq!(credential.ciphersuite, captured::CIPHERSUITE);
    assert_eq!(credential.credential_type, basic_credential_type());
    assert!(
        !credential.private_key.is_empty(),
        "the private key comes from the merged signature keypair"
    );

    // the established conversation, with its columns backfilled from real state by V39
    let established = db
        .get_borrowed::<PersistedMlsGroup>(ConversationIdRef::new(captured::ESTABLISHED_CONVERSATION_ID))
        .await
        .unwrap()
        .expect("the established conversation survives every migration");
    assert!(!established.is_pending);
    assert!(established.epoch >= 1, "adding a member advanced the epoch");
    assert_eq!(established.ciphersuite, captured::CIPHERSUITE);
    assert_eq!(established.credential_id, Sha256Hash::hash_from(&credential.public_key));
    assert_eq!(established.credential_type, credential.credential_type);

    // the conversation being joined by external commit, which V39 keeps so that the join can be recovered
    let pending = db
        .get_borrowed::<PersistedMlsGroup>(ConversationIdRef::new(captured::PENDING_CONVERSATION_ID))
        .await
        .unwrap()
        .expect("the pending external join survives every migration");
    assert!(pending.is_pending);
    assert_eq!(pending.credential_id, Sha256Hash::hash_from(&credential.public_key));

    // V51 moves the buffered message into the inbox, working out why it waits from the message and its group.
    let inbox_messages = db
        .search::<InboxMessage, _>(ConversationIdRef::new(captured::PENDING_CONVERSATION_ID))
        .await
        .unwrap();
    let [inbox_message] = inbox_messages.as_slice() else {
        panic!(
            "the message buffered for the pending join must survive as exactly one inbox message, found {}",
            inbox_messages.len()
        );
    };
    assert_eq!(
        inbox_message.waiting_for,
        WaitingFor::PendingJoin,
        "a message buffered for a pending conversation waits for the join, whatever its epoch"
    );
    assert_eq!(
        inbox_message.content_type,
        ContentType::Application,
        "the captured message is an application message from bob"
    );
    // bob created the conversation at epoch 0 and updated his key material to reach epoch 1, then encrypted without
    // ever seeing alice's join
    assert_eq!(
        inbox_message.epoch, 1,
        "the inbox message must carry the epoch bob encrypted it in"
    );

    // keying material, copied one for one
    let epoch_keypairs = db.load_all::<StoredEpochEncryptionKeypair>().await.unwrap();
    assert_eq!(
        epoch_keypairs.len(),
        captured_row_count(LEGACY_FIXTURE_V9_3_4, "mls_epoch_encryption_keypairs")
    );
    // the client generated epoch keypairs both for the conversation it created and for the one it is joining
    assert!(
        epoch_keypairs.iter().all(|keypair| {
            [captured::ESTABLISHED_CONVERSATION_ID, captured::PENDING_CONVERSATION_ID]
                .contains(&keypair.conversation_id.bytes())
        }),
        "V34 splits each epoch keypair's key into the conversation it belongs to"
    );
    assert!(
        epoch_keypairs
            .iter()
            .any(|keypair| keypair.conversation_id.bytes() == captured::ESTABLISHED_CONVERSATION_ID),
        "the established conversation has an epoch keypair"
    );
    assert_eq!(
        db.count::<StoredEncryptionKeyPair>().await.unwrap() as usize,
        captured_row_count(LEGACY_FIXTURE_V9_3_4, "mls_encryption_keypairs")
    );
    assert_eq!(
        db.count::<crate::entities::StoredHpkePrivateKey>().await.unwrap() as usize,
        captured_row_count(LEGACY_FIXTURE_V9_3_4, "mls_hpke_private_keys")
    );
    assert_eq!(
        db.count::<StoredKeyPackage>().await.unwrap() as usize,
        captured_row_count(LEGACY_FIXTURE_V9_3_4, "mls_keypackages")
    );

    // the PKI environment
    let trust_anchors = db.load_all::<X509TrustAnchor>().await.unwrap();
    assert_eq!(trust_anchors.len(), 1);
    assert!(certificate_common_name(&trust_anchors[0].content).contains(captured::ROOT_CA_COMMON_NAME));
    let intermediates = db.load_all::<X509IntermediateCert>().await.unwrap();
    assert_eq!(intermediates.len(), 1);
    assert!(certificate_common_name(&intermediates[0].content).contains(captured::INTERMEDIATE_CA_COMMON_NAME));
    let crl = db
        .get_borrowed::<X509Crl>(captured::CRL_DISTRIBUTION_POINT)
        .await
        .unwrap()
        .expect("the crl survives the import");
    x509_cert::crl::CertificateList::<x509_cert::certificate::Rfc5280>::from_der(&crl.content)
        .expect("the stored crl is DER");

    let consumer_data = db
        .get_unique::<ConsumerData>()
        .await
        .unwrap()
        .expect("consumer data survives the import");
    assert_eq!(consumer_data.content, captured::CONSUMER_DATA);

    #[cfg(feature = "proteus-keystore")]
    {
        db.get::<ProteusIdentity>(&())
            .await
            .unwrap()
            .expect("the proteus identity survives the import");
        assert_eq!(
            db.count::<ProteusPrekey>().await.unwrap() as usize,
            captured_row_count(LEGACY_FIXTURE_V9_3_4, "proteus_prekeys")
        );
        db.get::<ProteusPrekey>(&captured::PROTEUS_PREKEY_ID)
            .await
            .unwrap()
            .expect("the proteus prekey survives the import");
        db.get_borrowed::<ProteusSession>(captured::PROTEUS_SESSION_ID)
            .await
            .unwrap()
            .expect("the proteus session survives the import");
    }

    assert!(
        !legacy_idb_exists(&name).await,
        "the legacy database must be deleted once its data has been imported"
    );

    Arc::into_inner(db)
        .expect("no other reference to the database")
        .wipe()
        .await
        .expect("wiping the new database");
}

/// A database captured from v10.1.0, the last IndexedDB-writing release, is imported in full.
///
/// Its rows are the ones [`seed`] describes, so the shared assertions apply; the credential's `created_at` is
/// read from the capture because that release stamped it at save time.
#[wasm_bindgen_test::wasm_bindgen_test]
async fn imports_a_database_captured_from_v10_1_0() {
    let name = format!("corecrypto.{}.test", Alphanumeric.sample_string(&mut rand::rng(), 12));
    let factory = Factory::new().expect("factory");
    factory.delete(&name).expect("delete request").await.expect("wiping db");

    let key = restore_legacy_fixture(&name, LEGACY_FIXTURE_V10_1_0).await;
    let credential_created_at = fixture(LEGACY_FIXTURE_V10_1_0)["stores"]["mls_credentials"][0]["value"]["created_at"]
        .as_u64()
        .expect("the captured credential carries its creation time in the clear");

    let db = Database::open(&name, &key)
        .await
        .expect("opening the new database over the captured legacy database imports it");
    assert_imported_and_migrated(&db, credential_created_at).await;

    assert!(
        !legacy_idb_exists(&name).await,
        "the legacy database must be deleted once its data has been imported"
    );

    Arc::into_inner(db)
        .expect("no other reference to the database")
        .wipe()
        .await
        .expect("wiping the new database");
}

/// A keystore genuinely initialized through the v10.5.3 relaxed-IDB VFS is rejected.
#[wasm_bindgen_test::wasm_bindgen_test]
async fn rejects_a_database_captured_from_v10_5_3() {
    let fixture = fixture(RELAXED_IDB_VFS_FIXTURE_V10_5_3);
    let name = fixture["database_name"]
        .as_str()
        .expect("fixture records the database name");
    let key = restore_relaxed_idb_vfs_fixture(RELAXED_IDB_VFS_FIXTURE_V10_5_3).await;

    let error = Database::open(name, &key)
        .await
        .expect_err("a database initialized by CoreCrypto 10.x must be rejected");
    assert!(matches!(
        &error,
        crate::CryptoKeystoreError::CoreCrypto10DatabaseUnsupported
    ));

    Factory::new()
        .expect("factory")
        .delete(CORE_CRYPTO_10_VFS_DATABASE)
        .expect("delete request")
        .await
        .expect("wiping the shared v10 VFS database");
}

#[wasm_bindgen_test::wasm_bindgen_test]
async fn missing_id_error_names_the_object_store() {
    let name = format!("corecrypto.{}.test", Alphanumeric.sample_string(&mut rand::rng(), 12));
    let key = DatabaseKey::generate();
    let idb = open_at(&name, &key, TARGET_VERSION).await;
    let transaction = idb
        .transaction(&["mls_pending_groups"], TransactionMode::ReadWrite)
        .unwrap();
    let row = js_sys::JSON::parse(r#"{"state":[],"custom_configuration":[]}"#).unwrap();
    transaction
        .object_store("mls_pending_groups")
        .unwrap()
        .put(&row, Some(&Uint8Array::from(seed::PENDING_GROUP_ID).into()))
        .unwrap()
        .await
        .unwrap();
    transaction.commit().unwrap().await.unwrap();
    idb.close();

    let mut conn = Connection::open_in_memory().unwrap();
    let error = maybe_migrate(&name, &key, &mut conn)
        .await
        .expect_err("a pending group without an ID cannot be imported")
        .to_string();
    assert!(error.contains("mls_pending_groups"), "{error}");
    assert!(error.contains("missing field `id`"), "{error}");

    delete_legacy_idb(&name).await.unwrap();
}

/// The key under which [`plant_corrupt_pending_message`] stores its row.
const CORRUPT_ROW_KEY: &[u8] = b"a row the import cannot read";

/// Put a pending message whose ciphertext does not authenticate into an existing legacy database.
///
/// This is the failure a real database can present: the row is well formed, so it is only when the import
/// tries to decrypt it that anything goes wrong. It is written with the raw IndexedDB API rather than through
/// a legacy entity, since the legacy write path cannot produce a row it would not itself accept.
async fn plant_corrupt_pending_message(name: &str) {
    let idb = Factory::new()
        .unwrap()
        .open(name, None)
        .unwrap()
        .await
        .expect("the legacy database exists");
    let transaction = idb
        .transaction(&["mls_pending_messages"], TransactionMode::ReadWrite)
        .unwrap();
    let store = transaction.object_store("mls_pending_messages").unwrap();

    let row = Object::new();
    Reflect::set(
        &row,
        &JsValue::from_str("foreign_id"),
        &Uint8Array::from(seed::PENDING_GROUP_ID).into(),
    )
    .unwrap();
    // long enough to carry a nonce, so that this fails on authentication rather than on length
    Reflect::set(
        &row,
        &JsValue::from_str("message"),
        &Uint8Array::from([0xff; 48].as_slice()).into(),
    )
    .unwrap();

    store
        .put(&row.into(), Some(&Uint8Array::from(CORRUPT_ROW_KEY).into()))
        .unwrap()
        .await
        .expect("planting the corrupt row");
    transaction.commit().unwrap().await.unwrap();
    idb.close();
}

/// Remove the row planted by [`plant_corrupt_pending_message`], as a user or a support tool might.
async fn remove_corrupt_pending_message(name: &str) {
    let idb = Factory::new()
        .unwrap()
        .open(name, None)
        .unwrap()
        .await
        .expect("the legacy database exists");
    let transaction = idb
        .transaction(&["mls_pending_messages"], TransactionMode::ReadWrite)
        .unwrap();
    transaction
        .object_store("mls_pending_messages")
        .unwrap()
        .delete(JsValue::from(Uint8Array::from(CORRUPT_ROW_KEY)))
        .unwrap()
        .await
        .expect("removing the corrupt row");
    transaction.commit().unwrap().await.unwrap();
    idb.close();
}

/// A failed import leaves the legacy database in place and is attempted again on the next open.
///
/// Opening over a legacy database creates the new database and then imports into it. If the import fails
/// partway, what must not happen is for the next open to find the new database, conclude that the import
/// already ran, and hand back an empty keystore while the legacy data sits unread. The import has to be
/// retried until it succeeds, and once the cause of the failure is gone it has to succeed.
#[wasm_bindgen_test::wasm_bindgen_test]
async fn a_failed_import_is_retried_on_the_next_open() {
    let name = format!("corecrypto.{}.test", Alphanumeric.sample_string(&mut rand::rng(), 12));
    let key = DatabaseKey::generate();
    let factory = Factory::new().expect("factory");
    factory.delete(&name).expect("delete request").await.expect("wiping db");

    seed_legacy_database(&name, &key).await;
    plant_corrupt_pending_message(&name).await;

    let first = Database::open(&name, &key).await;
    assert!(
        first.is_err(),
        "an import which cannot read a row must fail rather than skip it"
    );
    drop(first);
    assert!(
        legacy_idb_exists(&name).await,
        "the legacy database must survive a failed import"
    );

    // nothing has changed, so the import must fail again rather than be skipped
    let second = Database::open(&name, &key).await;
    assert!(
        second.is_err(),
        "a retry must attempt the import again, not open the half-created database as if the import had run"
    );
    drop(second);
    assert!(
        legacy_idb_exists(&name).await,
        "the legacy database must survive a second failed import"
    );

    // with the cause gone, the retry imports everything
    remove_corrupt_pending_message(&name).await;
    let db = Database::open(&name, &key)
        .await
        .expect("once the import can read every row, opening succeeds");
    assert_imported_and_migrated(&db, seed::CREDENTIAL_CREATED_AT).await;
    assert!(
        !legacy_idb_exists(&name).await,
        "the legacy database must be deleted once its data has been imported"
    );

    Arc::into_inner(db)
        .expect("no other reference to the database")
        .wipe()
        .await
        .expect("wiping the new database");
}

// Fails the `k`th flush of an OPFS sync access handle, as if the browser had failed to write it out.
// SQLite sees an `xSync` error, so it can't count on that flush having made anything durable.
const FAIL_OPFS_FLUSH_JS: &str = r#"(function (k) {
  let count = 0;
  const prototype = FileSystemSyncAccessHandle.prototype;
  const original = prototype.flush;
  prototype.flush = function () {
    if (++count === k) throw new DOMException("injected flush failure", "InvalidStateError");
    return original.call(this);
  };
  return {
    disarm() { prototype.flush = original; },
    flushes() { return count; },
  };
})"#;

struct OpfsFlushFault {
    disarm: js_sys::Function,
    flushes: js_sys::Function,
}

impl OpfsFlushFault {
    /// Fail the `k`th flush from now on. With `k == 0`, no flush fails, but they are still counted.
    fn arm(k: u32) -> Self {
        let arm: js_sys::Function = js_sys::eval(FAIL_OPFS_FLUSH_JS).unwrap().into();
        let handle = arm.call1(&JsValue::NULL, &JsValue::from_f64(k.into())).unwrap();
        Self {
            disarm: Reflect::get(&handle, &JsValue::from_str("disarm")).unwrap().into(),
            flushes: Reflect::get(&handle, &JsValue::from_str("flushes")).unwrap().into(),
        }
    }

    /// Restore normal flushes, returning how many were requested while armed.
    fn disarm(self) -> u32 {
        let flushes = self.flushes.call0(&JsValue::NULL).unwrap().as_f64().unwrap() as u32;
        self.disarm.call0(&JsValue::NULL).unwrap();
        flushes
    }
}

/// Opens over a fresh legacy database while the `k`th flush fails, then checks what that left behind.
///
/// With the legacy database gone, nothing can import its data again, so it must already be durable.
/// With the legacy database still there, the next open must complete the import.
/// Returns whether the legacy database survived the failed open, and how many flushes were requested.
async fn open_with_failed_flush(k: u32) -> (bool, u32) {
    let name = format!("corecrypto.{}.test", Alphanumeric.sample_string(&mut rand::rng(), 12));
    let key = DatabaseKey::generate();
    let factory = Factory::new().expect("factory");
    factory.delete(&name).expect("delete request").await.expect("wiping db");
    seed_legacy_database(&name, &key).await;

    let fault = OpfsFlushFault::arm(k);
    let outcome = Database::open(&name, &key).await;
    let flushes = fault.disarm();
    drop(outcome);

    let legacy_survived = legacy_idb_exists(&name).await;
    let db = Database::open(&name, &key)
        .await
        .unwrap_or_else(|error| panic!("opening after flush {k} failed: {error:?}"));
    if !legacy_survived {
        assert!(
            db.get_unique::<ConsumerData>().await.unwrap().is_some(),
            "flush {k} failed after the legacy database was deleted, but before the import was durable"
        );
    }
    assert_imported_and_migrated(&db, seed::CREDENTIAL_CREATED_AT).await;
    assert!(
        !legacy_idb_exists(&name).await,
        "the legacy database is deleted once its data has been imported"
    );

    Arc::into_inner(db)
        .expect("no other reference to the database")
        .wipe()
        .await
        .expect("wiping the new database");
    (legacy_survived, flushes)
}

/// The legacy database survives until the imported data is durable.
///
/// Failed flush before deletion: legacy database stays. Bisect for first failed flush where it's gone. If the
/// import is not yet durable there, it's lost and `open_with_failed_flush` panics. Bisection, not trying every
/// flush, so the test doesn't depend on flush count.
#[wasm_bindgen_test::wasm_bindgen_test]
async fn the_legacy_database_outlives_the_import_until_the_import_is_durable() {
    // Nothing fails here; the legacy database is gone after the last flush, at the latest.
    let (legacy_survived, flushes) = open_with_failed_flush(0).await;
    assert!(!legacy_survived, "an open without failures deletes the legacy database");
    let (legacy_survived, _) = open_with_failed_flush(1).await;
    assert!(
        legacy_survived,
        "the legacy database must not be deleted before the first flush"
    );

    // Invariant: failing flush `survived` leaves the legacy database; failing flush `deleted` doesn't.
    let (mut survived, mut deleted) = (1, flushes + 1);
    while deleted - survived > 1 {
        let k = survived + (deleted - survived) / 2;
        if open_with_failed_flush(k).await.0 {
            survived = k;
        } else {
            deleted = k;
        }
    }
    assert!(
        deleted <= flushes,
        "the legacy database must be deleted before the open's last flush, or this test checks nothing"
    );
}
