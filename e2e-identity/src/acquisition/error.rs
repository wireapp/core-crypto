use openmls_traits::types::Ciphersuite;
use rusty_jwt_tools::prelude::RustyJwtError;

use crate::pki_env::hooks::PkiEnvironmentHooksError;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("certificate acquisition is not supported for {0:?}")]
    UnsupportedCipherSuite(Ciphersuite),
    #[error("a PKI environment hook failed")]
    HookFailed(#[from] PkiEnvironmentHooksError),
    #[error("JSON parsing failed")]
    Json(#[from] serde_json::Error),
    #[error("HTTP response is missing header '{0}'")]
    MissingHeader(&'static str),
    #[error("invalid ACME order URL")]
    OrderUrl(#[from] url::ParseError),
    #[error("failed to encode the MLS public key")]
    MlsPublicKey(#[from] spki::Error),
    #[error(transparent)]
    Acme(#[from] crate::acme::Error),
    #[error(transparent)]
    RustyJwtError(#[from] RustyJwtError),
    #[error(transparent)]
    JsonWebToken(#[from] rusty_jwt_tools::jsonwebtoken::errors::Error),
    /// Invalid/incomplete certificate
    #[error(transparent)]
    InvalidCertificate(#[from] CertificateError),
}

/// Given x509 certificate is invalid and does not follow Wire's format
#[derive(Debug, thiserror::Error)]
pub enum CertificateError {
    #[error("government ID enrollment requires a trusted policy")]
    GovernmentIdPolicyRequired,
    #[error("the CA did not return the requested government ID marker")]
    MissingGovernmentIdMarker,
    #[error("the CA returned a government ID marker without opt-in")]
    UnexpectedGovernmentIdMarker,
    #[error(transparent)]
    GovernmentId(#[from] crate::validation::government_id::GovernmentIdError),
    /// Client ID is not in a valid format
    #[error("Client ID is not in a valid format")]
    InvalidClientId,
    /// ClientId does not match expected one
    #[error("ClientId does not match expected one")]
    ClientIdMismatch,
    /// Display name does not match expected one
    #[error("Display name does not match expected one")]
    DisplayNameMismatch,
    /// Handle does not match expected one
    #[error("Handle does not match expected one")]
    HandleMismatch,
    /// Domain does not match expected one
    #[error("Domain does not match expected one")]
    DomainMismatch,
    /// DisplayName is missing from the certificate
    #[error("DisplayName is missing from the certificate")]
    MissingDisplayName,
    /// Handle is missing from the certificate
    #[error("Handle is missing from the certificate")]
    MissingHandle,
    /// Domain is missing from the certificate
    #[error("Domain is missing from the certificate")]
    MissingDomain,
    /// ClientId is missing from the certificate
    #[error("ClientId is missing from the certificate")]
    MissingClientId,
    /// X509 lacks required standard fields
    #[error("X509 lacks required standard fields")]
    InvalidFormat,
    /// Certificate algorithm does not match the one of the signing keypair
    #[error("Certificate algorithm does not match the one of the signing keypair")]
    AlgorithmMismatch,
    /// Certificate public key does not match the one in the signing keypair
    #[error("Certificate public key does not match the one in the signing keypair")]
    KeyMismatch,
    /// The signing keypair could not be parsed for the expected signature algorithm
    #[error("The signing keypair could not be parsed for the expected signature algorithm")]
    InvalidSigningKeypair,
    /// Advertised public key is not supported
    #[error("Advertised public key is not supported")]
    UnsupportedPublicKey,
    /// Validation error
    #[error(transparent)]
    Validation(#[from] crate::validation::Error),
    /// DER error
    #[error(transparent)]
    Der(#[from] spki::der::Error),
    /// UTF-8 error
    #[error(transparent)]
    Utf8(#[from] std::str::Utf8Error),
    /// ACME error
    #[error(transparent)]
    Acme(#[from] crate::acme::Error),
    /// JWT error
    #[error(transparent)]
    RustyJwtError(#[from] RustyJwtError),
    /// jsonwebtoken error
    #[error(transparent)]
    JsonWebToken(#[from] rusty_jwt_tools::jsonwebtoken::errors::Error),
}
