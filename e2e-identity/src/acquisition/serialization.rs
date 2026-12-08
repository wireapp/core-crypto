use std::sync::Arc;

use rusty_jwt_tools::{
    jsonwebtoken::jwk::Jwk,
    prelude::{ClientId, Pem},
};
use uuid::Uuid;

use super::{
    CiphersuiteExt as _, Result, X509CredentialAcquisition, X509CredentialConfiguration, error::Error, states,
};
use crate::pki_env::PkiEnvironment;

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(remote = "ClientId")]
pub struct ClientIdDef {
    /// base64url encoded UUIDv4 unique user identifier
    pub user_id: Uuid,
    /// the device id assigned by the backend in hex
    pub device_id: u64,
    /// the backend domain of the client
    pub domain: String,
}

#[derive(serde::Deserialize, serde::Serialize)]
struct X509CredentialAcquisitionSerialisationHelper<T: std::fmt::Debug> {
    config: X509CredentialConfiguration,
    sign_kp: Pem,
    acme_kp: Pem,
    acme_jwk: Jwk,
    #[serde(default)]
    government_id: bool,
    data: T,
}

impl X509CredentialAcquisition<states::DpopChallengeCompleted> {
    pub fn deserialize(pki_env: Arc<PkiEnvironment>, bytes: &[u8]) -> Result<Self> {
        let helper: X509CredentialAcquisitionSerialisationHelper<states::DpopChallengeCompleted> =
            serde_json::from_slice(bytes)?;
        let sign_alg = helper
            .config
            .cipher_suite
            .jws_algorithm()
            .ok_or(Error::UnsupportedCipherSuite(helper.config.cipher_suite))?;

        Ok(Self {
            pki_env,
            config: helper.config,
            sign_alg,
            sign_kp: helper.sign_kp,
            acme_kp: helper.acme_kp,
            acme_jwk: helper.acme_jwk,
            government_id: helper.government_id,
            data: helper.data,
        })
    }
}

#[cfg(test)]
mod tests {
    use core_crypto_keystore::Database;
    use openmls_traits::types::Ciphersuite;

    use super::*;
    use crate::{
        acme::{AcmeAccount, AcmeChallenge, AcmeOrder},
        pki_env::hooks::{HttpHeader, HttpMethod, HttpResponse, PkiEnvironmentHooks, PkiEnvironmentHooksError},
    };

    #[derive(Debug)]
    struct UnusedPkiEnvironmentHooks;

    #[async_trait::async_trait]
    impl PkiEnvironmentHooks for UnusedPkiEnvironmentHooks {
        async fn http_request(
            &self,
            _method: HttpMethod,
            _url: String,
            _headers: Vec<HttpHeader>,
            _body: Vec<u8>,
        ) -> std::result::Result<HttpResponse, PkiEnvironmentHooksError> {
            unreachable!("serialization round-trip should not perform HTTP requests")
        }

        async fn authenticate(
            &self,
            _idp: String,
            _key_auth: String,
            _acme_aud: String,
            _acquisition_snapshot: Vec<u8>,
        ) -> std::result::Result<String, PkiEnvironmentHooksError> {
            unreachable!("serialization round-trip should not authenticate")
        }

        async fn get_backend_nonce(&self) -> std::result::Result<String, PkiEnvironmentHooksError> {
            unreachable!("serialization round-trip should not request backend nonces")
        }

        async fn fetch_backend_access_token(
            &self,
            _dpop: String,
        ) -> std::result::Result<String, PkiEnvironmentHooksError> {
            unreachable!("serialization round-trip should not fetch backend access tokens")
        }
    }

    #[tokio::test]
    async fn can_serialize_and_deserialize_dpop_challenge_completed_acquisition() {
        let pki_env = Arc::new(
            PkiEnvironment::new(Arc::new(UnusedPkiEnvironmentHooks), Database::open_in_memory().unwrap())
                .await
                .unwrap(),
        );
        let client_id = ClientId::try_new(Uuid::new_v4().to_string(), 1, "wire.example").unwrap();
        let config = X509CredentialConfiguration {
            acme_directory_url: "acme.example".into(),
            cipher_suite: Ciphersuite::MLS_128_MLKEM768P256_AES128GCM_SHA256_P256,
            display_name: "Alice".into(),
            client_id,
            handle: "alice".into(),
            domain: "wire.example".into(),
            team: Some("team".into()),
            validity_period: std::time::Duration::from_secs(3600),
        };
        let initialized = X509CredentialAcquisition::try_new(pki_env.clone(), config).unwrap();
        let acquisition = X509CredentialAcquisition::<states::DpopChallengeCompleted> {
            pki_env: initialized.pki_env,
            config: initialized.config,
            sign_alg: initialized.sign_alg,
            sign_kp: initialized.sign_kp,
            acme_kp: initialized.acme_kp,
            acme_jwk: initialized.acme_jwk,
            government_id: initialized.government_id,
            data: states::DpopChallengeCompleted {
                nonce: "acme-nonce".into(),
                acme_account: AcmeAccount::default(),
                order: AcmeOrder::default(),
                oidc_challenge: AcmeChallenge::new_user(),
                government_id_order_url: None,
            },
        };

        let ordinary = serde_json::to_value(&acquisition).unwrap();
        assert!(ordinary.get("government_id").is_none());
        assert!(ordinary["data"].get("government_id_order_url").is_none());
        let ordinary = X509CredentialAcquisition::<states::DpopChallengeCompleted>::deserialize(
            pki_env.clone(),
            &serde_json::to_vec(&ordinary).unwrap(),
        )
        .unwrap();
        assert!(!ordinary.government_id);

        use der::DecodePem as _;

        use crate::validation::government_id::GovernmentIdPolicy;
        let marked =
            x509_cert::Certificate::from_pem(include_str!("../../tests/fixtures/government-id/leaf.pem")).unwrap();
        let unmarked =
            x509_cert::Certificate::from_pem(include_str!("../../tests/fixtures/government-id/issuer.pem")).unwrap();
        let policy = GovernmentIdPolicy {
            marker_oid: "1.2.3.4".parse().unwrap(),
            domain: "wire.example".into(),
            issuer_spki_sha256: [0; 32],
            max_check_age_seconds: 600,
            max_crl_age_seconds: 600,
        };
        use crate::acquisition::error::CertificateError;
        assert!(matches!(
            ordinary.verify_government_id_intent(&[marked], Some(&policy)).await,
            Err(CertificateError::UnexpectedGovernmentIdMarker)
        ));

        let mut acquisition = acquisition;
        acquisition.government_id = true;
        acquisition.data.government_id_order_url = Some("https://acme.example/order/1".parse().unwrap());
        assert!(matches!(
            acquisition
                .verify_government_id_intent(&[unmarked], Some(&policy))
                .await,
            Err(CertificateError::MissingGovernmentIdMarker)
        ));
        let serialized = serde_json::to_vec(&acquisition).unwrap();
        let deserialized =
            X509CredentialAcquisition::<states::DpopChallengeCompleted>::deserialize(pki_env, &serialized).unwrap();

        assert_eq!(
            serde_json::to_value(&acquisition).unwrap(),
            serde_json::to_value(&deserialized).unwrap()
        );
    }
}
