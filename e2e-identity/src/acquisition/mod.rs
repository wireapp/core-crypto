use std::sync::Arc;

use openmls_traits::types::{Ciphersuite, SignatureScheme};
use rusty_jwt_tools::{
    jsonwebtoken::jwk::Jwk,
    prelude::{ClientId, JwsAlgorithm, Pem},
};
use url::Url;

use crate::{
    acme::AcmeJws,
    pki_env::{
        PkiEnvironment,
        hooks::{HttpHeader, HttpMethod, HttpResponse},
    },
};

mod checks;
mod dpop_challenge;
mod error;
#[cfg(all(test, not(target_arch = "wasm32")))]
mod government_id_tests;
mod initial;
pub(crate) mod oidc_challenge;
mod serialization;

pub mod identity;
pub mod thumbprint;

pub use error::{CertificateError, Error as AcquisitionError};
pub use serialization::ClientIdDef;

#[derive(Debug, serde::Serialize, serde::Deserialize)]
pub struct X509CredentialConfiguration {
    pub acme_directory_url: String,
    /// The MLS ciphersuite the acquired credential is going to be used with.
    pub cipher_suite: Ciphersuite,
    pub display_name: String,
    #[serde(with = "ClientIdDef")]
    pub client_id: ClientId,
    pub handle: String,
    pub domain: String,
    pub team: Option<String>,
    pub validity_period: std::time::Duration,
}

/// Certificate acquisition specific extensions to [Ciphersuite].
pub trait CiphersuiteExt {
    /// The signing algorithm, or `None` if certificate acquisition is not supported for it.
    fn jws_algorithm(&self) -> Option<JwsAlgorithm>;
}

impl CiphersuiteExt for Ciphersuite {
    fn jws_algorithm(&self) -> Option<JwsAlgorithm> {
        self.signature_algorithm().jws_algorithm()
    }
}

/// JWS specific extensions to [SignatureScheme].
pub trait SignatureSchemeExt {
    /// The JWS algorithm of this signature scheme, or `None` if there is none we support.
    fn jws_algorithm(&self) -> Option<JwsAlgorithm>;
}

impl SignatureSchemeExt for SignatureScheme {
    fn jws_algorithm(&self) -> Option<JwsAlgorithm> {
        match self {
            SignatureScheme::ED25519 => Some(JwsAlgorithm::EdDSA),
            SignatureScheme::ECDSA_SECP256R1_SHA256 => Some(JwsAlgorithm::ES256),
            SignatureScheme::ECDSA_SECP384R1_SHA384 => Some(JwsAlgorithm::ES384),
            SignatureScheme::ECDSA_SECP521R1_SHA512 => Some(JwsAlgorithm::ES512),
            // There is no JWS algorithm for Ed448.
            SignatureScheme::ED448
            // We don't support JWS algorithms for ML-DSA yet.
            | SignatureScheme::MLDSA44
            | SignatureScheme::MLDSA65
            | SignatureScheme::MLDSA87 => None,
        }
    }
}

/// Public values identifying an opt-in government ID enrollment.
#[derive(Debug)]
pub struct GovernmentIdEnrollment {
    pub provider: String,
    pub order_url: url::Url,
    pub challenge_url: url::Url,
    pub key_authorization: String,
    pub client_id: rusty_jwt_tools::prelude::ClientId,
    pub mls_spki_sha256: String,
}

pub mod states {
    use crate::acme::{AcmeAccount, AcmeChallenge, AcmeOrder};

    #[derive(Debug, serde::Serialize, serde::Deserialize)]
    pub struct Initialized;

    #[derive(Debug, serde::Serialize, serde::Deserialize)]
    pub struct DpopChallengeCompleted {
        pub nonce: String,
        pub acme_account: AcmeAccount,
        pub order: AcmeOrder,
        pub oidc_challenge: AcmeChallenge,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub government_id_order_url: Option<url::Url>,
    }
}

#[derive(core_crypto_macros::Debug)]
/// The type representing the X509 acquisition process.
///
/// Performs the two ACME challenges necessary to obtain a certificate,
/// wire-dpop-01 and wire-oidc-01, in that order.
///
/// State transitions:
///      (*)
///       |
///       | ::try_new()
///       |
///       v
///  Initialized
///       |
///       | .complete_dpop_challenge()
///       |
///       v
///  DpopChallengeCompleted
///       |
///       | .complete_oidc_challenge()
///       |
///       v
///  (no final state, acquisition is consumed)
///
/// After the second (OIDC) challenge, the signing keypair and the certificate
/// chain is returned to the caller. Regardless of success, the acquisition
/// instance is consumed and cannot be used anymore.
///
/// Sample usage:
///
/// ```rust,ignore
/// let acq = X509CredentialAcquisition::try_new(pki_env, config)?;
/// let (sign_kp, certs) = acq
///     .complete_dpop_challenge().await?
///     .complete_oidc_challenge().await?;
/// ```
#[derive(serde::Serialize)]
pub struct X509CredentialAcquisition<T: std::fmt::Debug = states::Initialized> {
    /// A reference to the PKI environment that stores trust anchors.
    #[serde(skip)]
    pki_env: Arc<PkiEnvironment>,
    /// The configuration used for acquisition.
    config: X509CredentialConfiguration,
    /// The signing algorithm, derived from `config.cipher_suite` when creating the acquisition.
    #[serde(skip)]
    sign_alg: JwsAlgorithm,
    /// The signing keypair, public part of which will be certified
    /// by the ACME server via inclusion in the certificate.
    /// This keypair is essentially the credential.
    #[sensitive]
    sign_kp: Pem,
    /// The keypair used to sign requests (JWS messages) sent to
    /// the ACME server. Bound to the ACME client account.
    #[sensitive]
    acme_kp: Pem,
    /// Public part of the `acme_kp` keypair, in JSON Web Key form.
    acme_jwk: Jwk,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    government_id: bool,
    /// State-specific data.
    data: T,
}

pub type Result<T> = std::result::Result<T, error::Error>;

fn get_header(resp: &HttpResponse, header: &'static str) -> Result<String> {
    resp.first_header(header)
        .ok_or_else(|| error::Error::MissingHeader(header))
}

impl<T: std::fmt::Debug> X509CredentialAcquisition<T> {
    /// The signing algorithm used for certificate acquisition.
    pub fn sign_alg(&self) -> JwsAlgorithm {
        self.sign_alg
    }

    /// The MLS ciphersuite the acquired credential is going to be used with.
    pub fn cipher_suite(&self) -> Ciphersuite {
        self.config.cipher_suite
    }

    /// Send an HTTP request to the ACME server and return the result in the form of a
    /// pair (nonce, deserialized JSON response). The nonce is returned so it can be
    /// used by the caller to construct the body of the next ACME request.
    async fn acme_request(&self, url: &Url, body: &AcmeJws) -> Result<(String, serde_json::Value)> {
        let response = self.post_acme(url, body).await?;
        let nonce = get_header(&response, "replay-nonce")?;
        Ok((nonce, response.json()?))
    }

    async fn post_acme(&self, url: &Url, body: &AcmeJws) -> Result<HttpResponse> {
        let headers = vec![HttpHeader {
            name: "content-type".into(),
            value: "application/jose+json".into(),
        }];
        let body = serde_json::to_string(&body)?.into();
        let response = self
            .pki_env
            .hooks()
            .http_request(HttpMethod::Post, url.to_string(), headers, body)
            .await?;

        Ok(response)
    }
}
