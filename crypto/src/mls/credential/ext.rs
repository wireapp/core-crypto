use openmls::prelude::{Credential, CredentialWithKey};
use openmls_traits::types::SignatureScheme;
use wire_e2e_identity::{IdentityStatus, SignatureSchemeExt as _, compute_raw_key_thumbprint, pki_env::PkiEnvironment};
use x509_cert::{Certificate, der::Decode};

use super::{Error, Result};
use crate::{
    ClientId, CredentialType, GovernmentIdDeviceError, GovernmentIdDeviceStatus, GovernmentIdPolicy, WireIdentity,
};

#[expect(dead_code)]
pub(crate) trait CredentialExt {
    fn parse_leaf_cert(&self) -> Result<Option<Certificate>>;
    fn get_type(&self) -> Result<CredentialType>;
    async fn extract_identity(
        &self,
        signature_scheme: SignatureScheme,
        env: Option<&PkiEnvironment>,
    ) -> Result<WireIdentity>;
    fn extract_public_key(&self) -> Result<Option<Vec<u8>>>;
    fn is_basic(&self) -> bool;
}

#[allow(dead_code, reason = "consumed by the conversation badge query")]
pub(crate) trait GovernmentIdCredentialExt {
    async fn government_id_status(
        &self,
        signature_scheme: SignatureScheme,
        env: Option<&PkiEnvironment>,
        policies: &[GovernmentIdPolicy],
        now: u64,
    ) -> GovernmentIdDeviceStatus;
}

impl GovernmentIdCredentialExt for CredentialWithKey {
    async fn government_id_status(
        &self,
        signature_scheme: SignatureScheme,
        env: Option<&PkiEnvironment>,
        policies: &[GovernmentIdPolicy],
        now: u64,
    ) -> GovernmentIdDeviceStatus {
        use GovernmentIdDeviceError as Failure;
        use GovernmentIdDeviceStatus::{Absent, Unverified, Verified};

        let openmls::prelude::MlsCredentialType::X509(cert) = self.credential.mls_credential() else {
            return Absent;
        };
        let Some(env) = env else {
            return Unverified(Failure::TrustUnavailable);
        };
        let Ok(chain) = cert
            .certificates
            .iter()
            .map(|cert| Certificate::from_der(cert.as_slice()))
            .collect::<std::result::Result<Vec<_>, _>>()
        else {
            return Unverified(Failure::Identity);
        };
        let Some(leaf) = chain.first() else {
            return Unverified(Failure::Identity);
        };
        let Ok(wire) = self.extract_identity(signature_scheme, Some(env)).await else {
            return Unverified(Failure::Identity);
        };
        let Some((client, identity)) = wire.client_id.zip(wire.x509_identity) else {
            return Unverified(Failure::Identity);
        };
        let Ok(id) = client.deserialize() else {
            return Unverified(Failure::Identity);
        };
        if client.as_slice() != self.credential.identity() || id.domain != identity.domain {
            return Unverified(Failure::Identity);
        }
        let mut applicable = policies
            .iter()
            .filter(|policy| policy.domain == identity.domain)
            .peekable();
        if applicable.peek().is_none() {
            return Unverified(Failure::TrustUnavailable);
        }
        let mut result = Absent;
        for policy in applicable {
            match env.check_government_id(&chain, &identity.domain, policy, now).await {
                Ok(Some(recheck_at)) => {
                    if !wire_e2e_identity::utils::matches_mls_signing_key(
                        leaf,
                        signature_scheme,
                        self.signature_key.as_slice(),
                    ) {
                        return Unverified(Failure::SigningKey);
                    }
                    return Verified { identity, recheck_at };
                }
                Ok(None) => {}
                Err(error) => result = Unverified(Failure::Certificate(error)),
            }
        }
        result
    }
}

impl CredentialExt for CredentialWithKey {
    fn parse_leaf_cert(&self) -> Result<Option<Certificate>> {
        self.credential.parse_leaf_cert()
    }

    fn get_type(&self) -> Result<CredentialType> {
        self.credential.get_type()
    }

    async fn extract_identity(
        &self,
        signature_scheme: SignatureScheme,
        env: Option<&PkiEnvironment>,
    ) -> Result<WireIdentity> {
        match self.credential.mls_credential() {
            openmls::prelude::MlsCredentialType::X509(cert) => cert.extract_identity(signature_scheme, env).await,
            openmls::prelude::MlsCredentialType::Basic(_) => {
                // in case the ClientId is not a Wire identifier, just returning an empty String is
                // fine since this is simply informative and for Wire only
                let client_id_string = std::str::from_utf8(self.credential.identity())
                    .unwrap_or_default()
                    .to_string();
                let client_id_bytes = client_id_string.as_bytes();
                let client_id = ClientId::try_from(client_id_bytes)
                    .inspect_err(|e| {
                        log::info!("could not parse client id, will set it to `None` on `WireIdentity`: {e}")
                    })
                    .ok();

                let thumbprint = compute_thumbprint(signature_scheme, self.signature_key.as_slice())?;

                Ok(WireIdentity {
                    client_id,
                    credential_type: CredentialType::Basic,
                    thumbprint,
                    status: IdentityStatus::Valid,
                    x509_identity: None,
                })
            }
        }
    }

    fn extract_public_key(&self) -> Result<Option<Vec<u8>>> {
        self.credential.extract_public_key()
    }

    fn is_basic(&self) -> bool {
        self.credential.is_basic()
    }
}

impl CredentialExt for Credential {
    fn parse_leaf_cert(&self) -> Result<Option<Certificate>> {
        match self.mls_credential() {
            openmls::prelude::MlsCredentialType::X509(cert) => cert.parse_leaf_cert(),
            _ => Ok(None),
        }
    }

    fn get_type(&self) -> Result<CredentialType> {
        self.credential_type().try_into()
    }

    async fn extract_identity(
        &self,
        _signature_scheme: SignatureScheme,
        _env: Option<&PkiEnvironment>,
    ) -> Result<WireIdentity> {
        // This should not be called directly because one does not have the signature public key and hence
        // cannot compute the MLS thumbprint for a Basic credential.
        // [CredentialWithKey::extract_identity] should be preferred
        Err(Error::UnsupportedOperation("CredentialWithKey::extract_identity"))
    }

    fn extract_public_key(&self) -> Result<Option<Vec<u8>>> {
        match self.mls_credential() {
            openmls::prelude::MlsCredentialType::X509(cert) => cert.extract_public_key(),
            _ => Ok(None),
        }
    }

    fn is_basic(&self) -> bool {
        self.credential_type() == openmls::prelude::CredentialType::Basic
    }
}

impl CredentialExt for openmls::prelude::Certificate {
    fn parse_leaf_cert(&self) -> Result<Option<Certificate>> {
        let leaf = self.certificates.first().ok_or(Error::InvalidIdentity)?;
        let leaf = Certificate::from_der(leaf.as_slice()).map_err(Error::DecodeX509)?;
        Ok(Some(leaf))
    }

    fn get_type(&self) -> Result<CredentialType> {
        Ok(CredentialType::X509)
    }

    async fn extract_identity(
        &self,
        _signature_scheme: SignatureScheme,
        env: Option<&PkiEnvironment>,
    ) -> Result<WireIdentity> {
        let env = env.ok_or(Error::MissingPKIEnvironment)?;
        let leaf = self.certificates.first().ok_or(Error::InvalidIdentity)?;
        let leaf = leaf.as_slice();
        use wire_e2e_identity::WireIdentityReader as _;
        let identity = leaf.extract_identity(env).await.map_err(|_| Error::InvalidIdentity)?;
        let identity = WireIdentity::try_from((identity, leaf)).map_err(|_| Error::InvalidIdentity)?;
        Ok(identity)
    }

    fn extract_public_key(&self) -> Result<Option<Vec<u8>>> {
        let leaf = self.certificates.first().ok_or(Error::InvalidIdentity)?;
        use wire_e2e_identity::WireIdentityReader as _;
        let pk = leaf
            .as_slice()
            .extract_public_key()
            .map_err(|_| Error::InvalidIdentity)?;
        Ok(Some(pk))
    }

    fn is_basic(&self) -> bool {
        false
    }
}

fn compute_thumbprint_mldsa(scheme: SignatureScheme, key: &[u8]) -> String {
    let mut hasher = blake3::Hasher::new();
    match scheme {
        SignatureScheme::MLDSA44 => hasher.update(b"MLDSA44"),
        SignatureScheme::MLDSA65 => hasher.update(b"MLDSA65"),
        SignatureScheme::MLDSA87 => hasher.update(b"MLDSA87"),
        _ => unreachable!(),
    };
    hasher.update(key);
    hasher.finalize().to_string()
}

fn compute_thumbprint(signature_scheme: SignatureScheme, raw_key: &[u8]) -> Result<String> {
    if matches!(
        signature_scheme,
        SignatureScheme::MLDSA44 | SignatureScheme::MLDSA65 | SignatureScheme::MLDSA87
    ) {
        // There is no JOSE key type for ML-DSA yet, so we can't compute a JWK thumbprint.
        // Until there is, just provide something sensible.
        return Ok(compute_thumbprint_mldsa(signature_scheme, raw_key));
    }
    let sign_alg = signature_scheme.jws_algorithm().ok_or(Error::UnsupportedAlgorithm)?;

    // return an empty string when it fails. Not worth failing for this, it's just informative
    Ok(compute_raw_key_thumbprint(sign_alg, raw_key).unwrap_or_default())
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod government_id_tests {
    use x509_cert::{
        crl::CertificateList,
        der::{DecodePem as _, Encode as _},
    };

    use super::*;
    use crate::Database;

    const ROOT: &str = include_str!("../../../../e2e-identity/tests/fixtures/government-id/root.pem");
    const ISSUER: &str = include_str!("../../../../e2e-identity/tests/fixtures/government-id/issuer.pem");
    const ALICE: &str = include_str!("../../../../e2e-identity/tests/fixtures/government-id/alice.pem");
    const ORDINARY: &str = include_str!("../../../../e2e-identity/tests/fixtures/government-id/alice-ordinary.pem");
    const ROOT_CRL: &str = include_str!("../../../../e2e-identity/tests/fixtures/government-id/root.crl.pem");
    const ISSUER_CRL: &str = include_str!("../../../../e2e-identity/tests/fixtures/government-id/issuer.crl.pem");

    use wire_e2e_identity::pki_env::hooks::{
        HttpHeader, HttpMethod, HttpResponse, PkiEnvironmentHooks, PkiEnvironmentHooksError,
    };

    #[derive(Debug)]
    struct CrlHooks;

    #[async_trait::async_trait]
    impl PkiEnvironmentHooks for CrlHooks {
        async fn http_request(
            &self,
            _: HttpMethod,
            url: String,
            _: Vec<HttpHeader>,
            _: Vec<u8>,
        ) -> std::result::Result<HttpResponse, PkiEnvironmentHooksError> {
            let pem = match url.as_str() {
                "https://root.example/crl" => ROOT_CRL,
                "https://issuer.example/crl" => ISSUER_CRL,
                _ => panic!("unexpected URL {url}"),
            };
            let crl: CertificateList = CertificateList::from_pem(pem).unwrap();
            Ok(HttpResponse {
                status: 200,
                headers: vec![],
                body: crl.to_der().unwrap(),
            })
        }

        async fn authenticate(
            &self,
            _: String,
            _: String,
            _: String,
            _: Vec<u8>,
        ) -> std::result::Result<String, PkiEnvironmentHooksError> {
            unreachable!("the viewer never enrolls")
        }

        async fn get_backend_nonce(&self) -> std::result::Result<String, PkiEnvironmentHooksError> {
            unreachable!("the viewer never enrolls")
        }

        async fn fetch_backend_access_token(&self, _: String) -> std::result::Result<String, PkiEnvironmentHooksError> {
            unreachable!("the viewer never enrolls")
        }
    }

    #[macro_rules_attribute::apply(smol_macros::test)]
    async fn government_id_evidence_belongs_to_the_observed_leaf_key() {
        let root = Certificate::from_pem(ROOT).unwrap();
        let issuer = Certificate::from_pem(ISSUER).unwrap();
        let alice = Certificate::from_pem(ALICE).unwrap();
        let ordinary = Certificate::from_pem(ORDINARY).unwrap();
        let db = Database::open_in_memory().unwrap();
        let tx = db.new_transaction().await.unwrap();
        let env = PkiEnvironment::new(std::sync::Arc::new(CrlHooks), db).await.unwrap();
        env.add_trust_anchor(&tx, root).await.unwrap();
        env.add_intermediate_cert(&tx, issuer.clone()).await.unwrap();
        let crl: CertificateList = CertificateList::from_pem(ISSUER_CRL).unwrap();
        env.save_crl(&tx, "https://issuer.example/crl", &crl.to_der().unwrap())
            .await
            .unwrap();
        let policies = [GovernmentIdPolicy {
            marker_oid: "1.2.3.4".parse().unwrap(),
            domain: "wire.example".into(),
            issuer_spki_sha256: issuer
                .tbs_certificate()
                .subject_public_key_info()
                .fingerprint_bytes()
                .unwrap(),
            max_check_age_seconds: 100_000_000,
            max_crl_age_seconds: 604_800,
        }];
        let key = alice
            .tbs_certificate()
            .subject_public_key_info()
            .subject_public_key
            .raw_bytes();
        let now = ordinary
            .tbs_certificate()
            .validity()
            .not_before
            .to_unix_duration()
            .as_secs()
            + 1;
        let with_leaf = |leaf: &Certificate, key: &[u8]| CredentialWithKey {
            credential: Credential::new_x509(vec![leaf.to_der().unwrap(), issuer.to_der().unwrap()]).unwrap(),
            signature_key: key.into(),
        };
        let scheme = SignatureScheme::ED25519;
        assert!(matches!(
            with_leaf(&alice, key)
                .government_id_status(scheme, Some(&env), &policies, now)
                .await,
            GovernmentIdDeviceStatus::Verified { .. }
        ));
        assert!(matches!(
            with_leaf(&alice, &[0; 32])
                .government_id_status(scheme, Some(&env), &policies, now)
                .await,
            GovernmentIdDeviceStatus::Unverified(GovernmentIdDeviceError::SigningKey)
        ));
        assert!(matches!(
            with_leaf(&ordinary, key)
                .government_id_status(scheme, Some(&env), &policies, now)
                .await,
            GovernmentIdDeviceStatus::Absent
        ));
    }
}
