//! These entities and helpers are preserved as of a specific historical revision, for the benefit of meta-migrations
//! and the indexeddb import.

use openmls_basic_credential_legacy::SignatureKeyPair;
use openmls_legacy::{
    group::MlsGroup,
    prelude::{Ciphersuite, Credential as MlsCredential, MlsCredentialType, SignatureScheme, TlsDeserializeTrait as _},
};
use openmls_x509_credential_legacy::X509Ext as _;
use x509_cert::der::Decode as _;
use zeroize::Zeroize;

#[cfg(target_os = "unknown")]
use crate::Transactionlike;
use crate::{CryptoKeystoreError, CryptoKeystoreResult, Sha256Hash, deser, entities::StoredCredential};

/// Entity representing a persisted `Credential` per the schema prior to integrating the signature keypair
#[derive(core_crypto_macros::Debug, Clone, PartialEq, Eq, Zeroize, serde::Serialize, serde::Deserialize)]
#[zeroize(drop)]
pub(crate) struct V5Credential {
    #[sensitive]
    pub id: Vec<u8>,
    #[sensitive]
    pub credential: Vec<u8>,
    pub created_at: u64,
}

/// Entity representing a persisted `Credential` prior to replacing signature scheme with ciphersuite
#[derive(core_crypto_macros::Debug, Clone, PartialEq, Eq, Zeroize, serde::Serialize, serde::Deserialize)]
#[zeroize(drop)]
// This is only public because it has to be: there's a trait implementation where this is an associated type,
// and because that's a public trait, this item has to be public. Even so, it's really not meant to be part
// of the public interface for this crate.
#[expect(unreachable_pub)]
pub struct V6Credential {
    /// Note: this is not a unique identifier, but the session id this credential belongs to.
    #[sensitive]
    pub session_id: Vec<u8>,
    #[sensitive]
    pub credential: Vec<u8>,
    pub created_at: u64,
    pub signature_scheme: u16,
    #[sensitive]
    pub public_key: Vec<u8>,
    #[sensitive]
    pub private_key: Vec<u8>,
}

/// Entity representing a persisted `SignatureKeyPair`
#[derive(core_crypto_macros::Debug, Clone, PartialEq, Eq, Zeroize, serde::Serialize, serde::Deserialize)]
#[zeroize(drop)]
pub(crate) struct StoredSignatureKeypair {
    pub signature_scheme: u16,
    #[sensitive]
    pub pk: Vec<u8>,
    #[sensitive]
    pub keypair: Vec<u8>,
    #[sensitive]
    pub credential_id: Vec<u8>,
}

/// The MLS group shape shared by the final legacy IDB schema and SQL schema v22.
#[derive(Zeroize)]
#[zeroize(drop)]
pub(crate) struct LegacyPersistedMlsGroup {
    pub(crate) id: Vec<u8>,
    pub(crate) state: Vec<u8>,
    pub(crate) parent_id: Option<Vec<u8>>,
}

/// Try to extract the relevant data from the v5 credential and signature keypair to determine whether they correspond
/// to each other. If succeeding, and they do match, return Ok(Some) with the new credential, return Ok(None) if they
/// don't, and return an Error if the data extraction fails.
pub(crate) fn migrate_to_new_credential(
    v5_credential: &V5Credential,
    stored_keypair: &StoredSignatureKeypair,
) -> CryptoKeystoreResult<Option<V6Credential>> {
    let mls_keypair = SignatureKeyPair::tls_deserialize_exact(&stored_keypair.keypair)
        .map_err(|e| CryptoKeystoreError::MigrationFailed(format!("Deserializing keypair: {e}")))?;

    if !v5_credential_matches_signature_key(v5_credential, stored_keypair, &mls_keypair)? {
        return Ok(None);
    }

    let new_credential = V6Credential {
        session_id: v5_credential.id.clone(),
        credential: v5_credential.credential.clone(),
        created_at: v5_credential.created_at,
        signature_scheme: stored_keypair.signature_scheme,
        private_key: mls_keypair.private().to_owned(),
        public_key: stored_keypair.pk.clone(),
    };

    Ok(Some(new_credential))
}

pub(crate) fn credential_type_from_serialized(credential: &[u8]) -> CryptoKeystoreResult<u16> {
    MlsCredential::tls_deserialize_exact(credential)
        .map(|credential| credential.credential_type().into())
        .map_err(|e| CryptoKeystoreError::MigrationFailed(format!("deserializing stored credential: {e}")))
}

/// Read the leaf certificate's `not_before` from a serialized X509 credential, as a unix timestamp in seconds.
///
/// This is the last column of an X509 credential's primary key. Fails for anything but an X509 credential with a leaf
/// certificate that decodes.
pub(crate) fn not_before_from_serialized(credential: &[u8]) -> CryptoKeystoreResult<u64> {
    // A credential's encoding is the one RFC 9420 defines, which the old fork and openmls share.
    let credential = openmls::prelude::Credential::tls_deserialize_exact(credential)
        .map_err(|e| CryptoKeystoreError::MigrationFailed(format!("deserializing stored credential: {e}")))?;

    if credential.credential_type() != openmls::prelude::CredentialType::X509 {
        return Err(CryptoKeystoreError::MigrationFailed(
            "expected an X509 credential".into(),
        ));
    }
    crate::entities::credential_not_before(&credential)
}

/// [`StoredCredential`] as it appeared prior to v37.
#[derive(Clone)]
pub(crate) struct StoredCredentialV36 {
    pub(crate) public_key: Vec<u8>,
    pub(crate) session_id: Vec<u8>,
    pub(crate) credential: Vec<u8>,
    pub(crate) created_at: u64,
    pub(crate) ciphersuite: u16,
    pub(crate) private_key: Vec<u8>,
}

impl StoredCredentialV36 {
    pub(crate) fn credential_type(&self) -> CryptoKeystoreResult<u16> {
        credential_type_from_serialized(&self.credential)
    }
}

impl crate::traits::PrimaryKey for StoredCredentialV36 {
    type PrimaryKey = Sha256Hash;

    fn primary_key(&self) -> Self::PrimaryKey {
        Sha256Hash::hash_from(&self.public_key)
    }
}

impl crate::traits::Entity for StoredCredentialV36 {
    const TABLE_NAME: &'static str = <StoredCredential as crate::traits::Entity>::TABLE_NAME;

    fn get(conn: &rusqlite::Connection, key: &Self::PrimaryKey) -> CryptoKeystoreResult<Option<Self>> {
        use rusqlite::OptionalExtension as _;

        conn.prepare_cached(
            "SELECT public_key, session_id, credential, unixepoch(created_at) AS created_at, ciphersuite, private_key \
             FROM mls_credentials WHERE public_key_sha256 = ?",
        )?
        .query_row([key], |row| {
            Ok(Self {
                public_key: row.get("public_key")?,
                session_id: row.get("session_id")?,
                credential: row.get("credential")?,
                created_at: row.get("created_at")?,
                ciphersuite: row.get("ciphersuite")?,
                private_key: row.get("private_key")?,
            })
        })
        .optional()
        .map_err(Into::into)
    }

    fn count(conn: &rusqlite::Connection) -> CryptoKeystoreResult<u32> {
        crate::ancillary::helpers::count_helper::<Self>(conn)
    }

    fn load_all(conn: &rusqlite::Connection) -> CryptoKeystoreResult<Vec<Self>> {
        let mut statement = conn.prepare_cached(
            "SELECT public_key, session_id, credential, unixepoch(created_at) AS created_at, ciphersuite, private_key \
             FROM mls_credentials",
        )?;
        statement
            .query_map([], |row| {
                Ok(Self {
                    public_key: row.get("public_key")?,
                    session_id: row.get("session_id")?,
                    credential: row.get("credential")?,
                    created_at: row.get("created_at")?,
                    ciphersuite: row.get("ciphersuite")?,
                    private_key: row.get("private_key")?,
                })
            })?
            .collect::<Result<_, _>>()
            .map_err(Into::into)
    }
}

#[cfg(target_os = "unknown")]
impl crate::traits::EntityDatabaseMutation for StoredCredentialV36 {
    fn save<'a, Tx>(&self, tx: &'a Tx) -> CryptoKeystoreResult<()>
    where
        &'a Tx: Into<Transactionlike<'a>>,
    {
        let conn = tx.into().conn()?;
        conn.prepare_cached(
            "INSERT INTO mls_credentials \
             (public_key_sha256, public_key, session_id, credential, created_at, ciphersuite, private_key) \
             VALUES (?, ?, ?, ?, datetime(?, 'unixepoch'), ?, ?)",
        )?
        .execute(rusqlite::params![
            Sha256Hash::hash_from(&self.public_key),
            self.public_key,
            self.session_id,
            self.credential,
            self.created_at,
            self.ciphersuite,
            self.private_key,
        ])
        .map_err(CryptoKeystoreError::map_already_exists(
            <Self as crate::traits::Entity>::TABLE_NAME,
        ))?;
        Ok(())
    }

    fn delete<'a, Tx>(tx: &'a Tx, id: &Self::PrimaryKey) -> CryptoKeystoreResult<bool>
    where
        &'a Tx: Into<Transactionlike<'a>>,
    {
        crate::ancillary::helpers::delete_helper::<Self, _>(tx, "public_key_sha256", id)
    }
}

pub(crate) fn v5_credential_matches_signature_key(
    v5_credential: &V5Credential,
    stored_keypair: &StoredSignatureKeypair,
    signature_key: &SignatureKeyPair,
) -> CryptoKeystoreResult<bool> {
    let mls_credential = MlsCredential::tls_deserialize_exact(&v5_credential.credential)
        .map_err(|e| CryptoKeystoreError::MigrationFailed(format!("deserializing stored credential: {e}")))?;

    match mls_credential.mls_credential() {
        MlsCredentialType::Basic(_) => {
            let keypair_identity = &stored_keypair.credential_id;
            if keypair_identity != mls_credential.identity() {
                return Ok(false);
            }
        }

        MlsCredentialType::X509(cert) => {
            let certificate_bytes = cert
                .certificates
                .first()
                .ok_or(CryptoKeystoreError::MigrationFailed("No leaf certificate".into()))?;
            let certificate_inner = x509_cert::Certificate::from_der(certificate_bytes.as_slice())
                .map_err(|e| CryptoKeystoreError::MigrationFailed(format!("decoding x509 certificate: {e}")))?;
            let credential_public_key = certificate_inner
                .public_key()
                .map_err(|e| CryptoKeystoreError::MigrationFailed(format!("extracting public key from cert: {e}")))?;

            if signature_key.public() != credential_public_key {
                return Ok(false);
            }
        }
    }

    Ok(true)
}

#[derive(Default)]
struct CiphersuiteOccurences {
    /// MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519
    ed25519_aes: u32,
    /// MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519
    ed25519_chacha: u32,
    /// MLS_256_DHKEMX448_AES256GCM_SHA512_Ed448
    ed448_aes: u32,
    /// MLS_256_DHKEMX448_CHACHA20POLY1305_SHA512_Ed448
    ed448_chacha: u32,
}

#[cfg(target_os = "unknown")]
impl CiphersuiteOccurences {
    fn of(&self, ciphersuite: u16) -> Option<u32> {
        match ciphersuite.try_into().ok()? {
            Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519 => self.ed25519_aes.into(),
            Ciphersuite::MLS_128_DHKEMP256_AES128GCM_SHA256_P256 => None,
            Ciphersuite::MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519 => self.ed25519_chacha.into(),
            Ciphersuite::MLS_256_DHKEMX448_AES256GCM_SHA512_Ed448 => self.ed448_aes.into(),
            Ciphersuite::MLS_256_DHKEMP521_AES256GCM_SHA512_P521 => None,
            Ciphersuite::MLS_256_DHKEMX448_CHACHA20POLY1305_SHA512_Ed448 => self.ed448_chacha.into(),
            Ciphersuite::MLS_256_DHKEMP384_AES256GCM_SHA384_P384 => None,
            // the PQ suites postdate these migrations, so they have no legacy
            // keystore representation to disambiguate
            Ciphersuite::MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519
            | Ciphersuite::MLS_128_MLKEM768X25519_AES256GCM_SHA384_Ed25519
            | Ciphersuite::MLS_128_MLKEM768P256_AES128GCM_SHA256_P256
            | Ciphersuite::MLS_128_MLKEM768P256_AES256GCM_SHA384_P256
            | Ciphersuite::MLS_192_MLKEM1024P384_AES256GCM_SHA384_P384
            | Ciphersuite::MLS_128_MLKEM768_AES256GCM_SHA384_P256
            | Ciphersuite::MLS_192_MLKEM1024_AES256GCM_SHA384_P384
            | Ciphersuite::MLS_192_MLKEM768_AES256GCM_SHA384_MLDSA65
            | Ciphersuite::MLS_256_MLKEM1024_AES256GCM_SHA384_MLDSA87
            | Ciphersuite::MLS_128_MLKEM768_AES256GCM_SHA384_Ed25519
            | Ciphersuite::MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44 => None,
        }
    }
}

/// Count occurences of ciphersuites ambiguous with regard to the signature scheme.
fn count_ciphersuite_occurences(
    ciphersuites: impl IntoIterator<Item = CryptoKeystoreResult<Ciphersuite>>,
) -> CryptoKeystoreResult<CiphersuiteOccurences> {
    let mut occurences = CiphersuiteOccurences::default();

    for ciphersuite in ciphersuites {
        match ciphersuite? {
            Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519 => occurences.ed25519_aes += 1,
            Ciphersuite::MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519 => occurences.ed25519_chacha += 1,
            Ciphersuite::MLS_256_DHKEMX448_AES256GCM_SHA512_Ed448 => occurences.ed448_aes += 1,
            Ciphersuite::MLS_256_DHKEMX448_CHACHA20POLY1305_SHA512_Ed448 => occurences.ed448_chacha += 1,
            _ => {}
        }
    }

    Ok(occurences)
}

fn group_ciphersuites(
    groups: impl IntoIterator<Item = LegacyPersistedMlsGroup>,
) -> impl Iterator<Item = CryptoKeystoreResult<Ciphersuite>> {
    groups
        .into_iter()
        .map(|group| deser::<MlsGroup>(&group.state).map(|group| group.ciphersuite()))
}

/// Make a function which inverts [`Credential::signature_algorithm`](https://github.com/wireapp/openmls/blob/c9cde17076508968c9cbead5728454f0a1f60c4f/traits/src/types.rs#L472-L474)
///
/// We need to map a signature scheme to a ciphersuite in our migrations. Most of these mappings are unambiguous.
/// However, we still need to consider the possibility that users are using unexpected signature schemes.
///
/// The strategy here is to perform an analysis of the existing conversations, counting the ciphersuites actually in
/// use. For each ambiguous signature scheme, there are these possibilities to consider:
///
/// | Ciphersuite A | Ciphersuite B | Outcome |
/// |---------------|---------------|---------|
/// |             0 |             0 | Ciphersuite unused, drop this credential |
/// |      non-zero |             0 | As all conversations use ciphersuite A, it is safe to uniquely map the credential to this ciphersuite |
/// |             0 |      non-zero | As all conversations use ciphersuite B, it is safe to uniquely map the credential to this ciphersuite |
/// |    non-zero n |    non-zero n | We arbitrarily choose the ciphersuite with smaller canonical number, breaking half the user conversations |
/// |    non-zero a |    non-zero b | We choose the ciphersuite with the greater population, breaking those conversations with the lesser |
///
/// However, we expect the cases where both A and B have non-zero counts to be very rare.
pub(crate) fn make_ciphersuite_for_signature_scheme(
    persisted_mls_groups: impl IntoIterator<Item = LegacyPersistedMlsGroup>,
) -> CryptoKeystoreResult<impl Fn(u16) -> Option<u16>> {
    make_ciphersuite_for_signature_scheme_from_ciphersuites(group_ciphersuites(persisted_mls_groups))
}

/// Infer ciphersuites from the groups the caller was able to read.
pub(crate) fn make_ciphersuite_for_signature_scheme_from_ciphersuites(
    ciphersuites: impl IntoIterator<Item = CryptoKeystoreResult<Ciphersuite>>,
) -> CryptoKeystoreResult<impl Fn(u16) -> Option<u16>> {
    let occurences = count_ciphersuite_occurences(ciphersuites)?;

    let ed25519 = match (occurences.ed25519_aes, occurences.ed25519_chacha) {
        (0, 0) => None,
        // other 0 cases are degenerate and handled below
        (a, b) if a >= b => Some(Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519.into()),
        _ => Some(Ciphersuite::MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519.into()),
    };

    let ed448 = match (occurences.ed448_aes, occurences.ed448_chacha) {
        (0, 0) => None,
        // other 0 cases are degenerate and handled below
        (a, b) if a >= b => Some(Ciphersuite::MLS_256_DHKEMX448_AES256GCM_SHA512_Ed448.into()),
        _ => Some(Ciphersuite::MLS_256_DHKEMX448_CHACHA20POLY1305_SHA512_Ed448.into()),
    };

    let ciphersuite_for_signature_scheme = move |signature_scheme: u16| -> Option<u16> {
        let signature_scheme = SignatureScheme::try_from(signature_scheme).ok()?;
        match signature_scheme {
            SignatureScheme::ECDSA_SECP256R1_SHA256 => {
                Some(Ciphersuite::MLS_128_DHKEMP256_AES128GCM_SHA256_P256.into())
            }
            SignatureScheme::ECDSA_SECP384R1_SHA384 => {
                Some(Ciphersuite::MLS_256_DHKEMP384_AES256GCM_SHA384_P384.into())
            }
            SignatureScheme::ECDSA_SECP521R1_SHA512 => {
                Some(Ciphersuite::MLS_256_DHKEMP521_AES256GCM_SHA512_P521.into())
            }
            SignatureScheme::ED25519 => ed25519,
            SignatureScheme::ED448 => ed448,
            SignatureScheme::MLDSA44 | SignatureScheme::MLDSA65 | SignatureScheme::MLDSA87 => None,
        }
    };
    Ok(ciphersuite_for_signature_scheme)
}

/// Make a function that determines the least used ciphersuite from the ciphersuites observed in MLS groups.
///
/// Behavioral notes of the resulting function:
/// * Ciphersuites that are not considered will cause `None` to be returned.
/// * Only ciphersuites ambiguous w.r.t. their signature scheme will be considered (see [CiphersuiteOccurences]).
/// * If both ciphersuites have an occurence of 0, `None` is returned.
/// * If both ciphersuites have equal occurence, the numerically higher ciphersuite is returned.
#[cfg(target_os = "unknown")]
pub(crate) fn make_least_used_ciphersuite(
    ciphersuites: impl IntoIterator<Item = CryptoKeystoreResult<Ciphersuite>>,
) -> CryptoKeystoreResult<impl Fn(u16, u16) -> Option<u16>> {
    let occurences = count_ciphersuite_occurences(ciphersuites)?;

    let least_used_ciphersuite = move |ciphersuite_a: u16, ciphersuite_b: u16| -> Option<u16> {
        let occurence_a = occurences.of(ciphersuite_a);
        let occurence_b = occurences.of(ciphersuite_b);

        match (occurence_a, occurence_b) {
            // If one of the occurences is None, it means that the ciphersuites aren't both instances of an ambiguous
            // pair of ciphersuites. If both have an occurence of 0, we cannot determine a least used ciphersuite,
            // either.
            (None, _) | (_, None) | (Some(0), Some(0)) => return None,
            (Some(a), Some(b)) if a < b => {
                return Some(ciphersuite_a);
            }
            // If both credentials have equal occurence, let the below if-clause handle this.
            (Some(a), Some(b)) if a == b => {}
            _ => {
                return Some(ciphersuite_b);
            }
        }

        // This is reached when both credentials have equal occurence. Take the one with the numerically
        // higher ciphersuite in this case.
        if ciphersuite_a > ciphersuite_b {
            Some(ciphersuite_a)
        } else {
            Some(ciphersuite_b)
        }
    };

    Ok(least_used_ciphersuite)
}

#[cfg(target_os = "unknown")]
pub(crate) fn detect_duplicate_credentials(
    creds: &[StoredCredentialV36],
) -> Vec<(&StoredCredentialV36, &StoredCredentialV36)> {
    let mut duplicates = Vec::new();

    for (i, a) in creds.iter().enumerate() {
        for b in creds.iter().skip(i + 1) {
            if a.public_key == b.public_key {
                duplicates.push((a, b));
            }
        }
    }
    duplicates
}

/// [`StoredEpochEncryptionKeypair`][crate::entities::StoredEpochEncryptionKeypair] as it appeared prior to v34
#[derive(core_crypto_macros::Entity)]
#[entity(table_name = "mls_epoch_encryption_keypairs")]
pub(crate) struct V33StoredEpochEncryptionKeypair {
    pub(crate) id: Vec<u8>,
    pub(crate) keypairs: Vec<u8>,
}

/// [`StoredHpkePrivateKey`][crate::entities::StoredHpkePrivateKey] as it appeared prior to v46, when HPKE init
/// keys had a table of their own
///
/// The legacy IndexedDB import writes into the schema as of V22, so it needs this shape rather than the current one.
#[cfg(target_os = "unknown")]
#[derive(core_crypto_macros::Debug, Clone, PartialEq, Eq, Zeroize, serde::Serialize, serde::Deserialize)]
#[zeroize(drop)]
#[sensitive]
pub(crate) struct StoredHpkePrivateKeyV45 {
    pub(crate) sk: Vec<u8>,
    pub(crate) pk: Vec<u8>,
}

#[cfg(target_os = "unknown")]
impl crate::traits::PrimaryKey for StoredHpkePrivateKeyV45 {
    type PrimaryKey = Vec<u8>;

    fn primary_key(&self) -> Vec<u8> {
        self.pk.clone()
    }
}

#[cfg(target_os = "unknown")]
impl crate::traits::BorrowPrimaryKey for StoredHpkePrivateKeyV45 {
    type BorrowedPrimaryKey<'a> = &'a [u8];

    fn borrow_primary_key(&self) -> Self::BorrowedPrimaryKey<'_> {
        &self.pk
    }
}

#[cfg(target_os = "unknown")]
impl crate::traits::Entity for StoredHpkePrivateKeyV45 {
    const TABLE_NAME: &'static str = "mls_hpke_private_keys";

    fn get(conn: &rusqlite::Connection, key: &Vec<u8>) -> CryptoKeystoreResult<Option<Self>> {
        crate::ancillary::helpers::get_helper(conn, "pk_sha256", Sha256Hash::hash_from(key), |row| {
            Ok(Self {
                pk: row.get("pk")?,
                sk: row.get("sk")?,
            })
        })
    }

    fn count(conn: &rusqlite::Connection) -> CryptoKeystoreResult<u32> {
        crate::ancillary::helpers::count_helper::<Self>(conn)
    }

    fn load_all(conn: &rusqlite::Connection) -> CryptoKeystoreResult<Vec<Self>> {
        crate::ancillary::helpers::load_all_helper(conn, |row| {
            Ok(Self {
                pk: row.get("pk")?,
                sk: row.get("sk")?,
            })
        })
    }
}

#[cfg(target_os = "unknown")]
impl crate::traits::EntityDatabaseMutation for StoredHpkePrivateKeyV45 {
    fn save<'a, Tx>(&self, tx: &'a Tx) -> CryptoKeystoreResult<()>
    where
        &'a Tx: Into<Transactionlike<'a>>,
    {
        let conn = tx.into().conn()?;
        conn.prepare_cached("INSERT INTO mls_hpke_private_keys (pk_sha256, pk, sk) VALUES (?, ?, ?)")?
            .execute(rusqlite::params![Sha256Hash::hash_from(&self.pk), self.pk, self.sk])
            .map_err(CryptoKeystoreError::map_already_exists(
                <Self as crate::traits::Entity>::TABLE_NAME,
            ))?;
        Ok(())
    }

    fn delete<'a, Tx>(tx: &'a Tx, id: &Vec<u8>) -> CryptoKeystoreResult<bool>
    where
        &'a Tx: Into<Transactionlike<'a>>,
    {
        crate::ancillary::helpers::delete_helper::<Self, _>(tx, "pk_sha256", Sha256Hash::hash_from(id))
    }
}
