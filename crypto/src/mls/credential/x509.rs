use std::fmt;

use derive_more::derive;
use openmls::prelude::{Certificate as MlsCertificate, Credential as MlsCredential, X509Credential};
use openmls_basic_credential::SignatureKeyPair;
use openmls_traits::{crypto::OpenMlsCrypto as _, types::SignatureScheme};
use wire_e2e_identity::{WireIdentityReader, pki_env::PkiEnvironment};
use x509_cert::der::Decode as _;
#[cfg(test)]
use x509_cert::der::Encode;
use zeroize::Zeroize;

use super::{Error, Result};
#[cfg(test)]
use crate::test_utils::x509::{PkiKeypair, X509Certificate};
use crate::{
    CipherSuite, ClientId, Credential, CredentialType, RecursiveError, TlsCodecError,
    mls::credential::{ext::CredentialExt as _, identity},
    mls_provider::CRYPTO,
};

#[derive(core_crypto_macros::Debug, Clone, Zeroize, derive::Constructor)]
#[zeroize(drop)]
pub struct CertificatePrivateKey {
    #[sensitive]
    value: Vec<u8>,
}

impl CertificatePrivateKey {
    pub(crate) fn into_inner(mut self) -> Vec<u8> {
        std::mem::take(&mut self.value)
    }
}

/// Represents a x509 certificate chain supplied by the client
/// It can fetch it after an end-to-end identity process where it can get back a certificate
/// from the Authentication Service
#[derive(Clone)]
pub struct CertificateBundle {
    /// x509 certificate chain
    /// First entry is the leaf certificate and each subsequent is its issuer
    pub certificate_chain: Vec<Vec<u8>>,
    /// Leaf certificate private key
    pub private_key: CertificatePrivateKey,
    /// Signature scheme of private key
    pub signature_scheme: SignatureScheme,
}

impl fmt::Debug for CertificateBundle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        use base64::prelude::*;

        #[derive(derive_more::Debug)]
        #[debug("{}", BASE64_STANDARD.encode(_0))]
        // this only exists for the debug impl, which is ignored by the dead code check
        #[expect(dead_code)]
        struct CertificateDebugHelper<'a>(&'a Vec<u8>);

        let certificates = self
            .certificate_chain
            .iter()
            .map(CertificateDebugHelper)
            .collect::<Vec<_>>();
        f.debug_struct("CertificateBundle")
            .field("certificate_chain", &certificates)
            .field("private_key", &self.private_key)
            .finish()
    }
}

impl CertificateBundle {
    /// Create a certificate bundle from a DER-encoded certificate chain and raw private key bytes.
    pub fn from_raw(certificate_chain: Vec<Vec<u8>>, private_key: Vec<u8>, signature_scheme: SignatureScheme) -> Self {
        Self {
            certificate_chain,
            private_key: CertificatePrivateKey::new(private_key),
            signature_scheme,
        }
    }

    /// Reads the client_id from the leaf certificate
    pub async fn get_client_id(&self, pki_env: &PkiEnvironment) -> Result<ClientId> {
        let leaf = self.certificate_chain.first().ok_or(Error::InvalidIdentity)?;

        let identity = leaf
            .extract_identity(pki_env)
            .await
            .map_err(|_| Error::InvalidIdentity)?;

        ClientId::try_from_str_with_base64_user_id(&identity.client_id)
            .map_err(RecursiveError::context(
                "converting client id types from leaf certificate",
            ))
            .map_err(Into::into)
    }

    /// Reads the 'Not Before' claim from the leaf certificate
    pub fn get_created_at(&self) -> Result<u64> {
        let leaf = self.certificate_chain.first().ok_or(Error::InvalidIdentity)?;
        leaf.extract_created_at().map_err(|_| Error::InvalidIdentity)
    }
}

impl Credential {
    /// Create a new x509 credential from a certificate bundle.
    pub fn x509(cipher_suite: CipherSuite, cert: CertificateBundle) -> Result<Self> {
        let earliest_validity = cert.get_created_at().map_err(RecursiveError::context(
            "getting credential 'not before' claim from leaf cert in Credential::x509",
        ))?;
        let signature_scheme = cert.signature_scheme;
        let private_key = cert.private_key.into_inner();
        let chain = cert.certificate_chain;

        // Every certificate in the chain has to decode and be valid now.
        let certificates = chain
            .iter()
            .map(|certificate| x509_cert::Certificate::from_der(certificate).map_err(Error::DecodeX509))
            .collect::<Result<Vec<_>>>()?;
        if !certificates.iter().all(identity::is_time_valid) {
            return Err(Error::ExpiredCertificate);
        }
        let leaf = certificates.first().ok_or(Error::InvalidIdentity)?;
        let public_key = leaf.extract_public_key().map_err(|_| Error::InvalidIdentity)?;

        let signature_key_pair = SignatureKeyPair::from_raw(signature_scheme, private_key, public_key.clone());

        // openmls doesn't check that a private key belongs to the public key it's paired with. Check it by signing
        // something with the private key and verifying the signature with the certificate's public key.
        const KEY_CHECK_MESSAGE: &[u8] = b"core-crypto x509 credential key check";
        let signature = CRYPTO
            .sign(signature_scheme, KEY_CHECK_MESSAGE, signature_key_pair.private())
            .map_err(|_| Error::SignatureKeyMismatch)?;
        CRYPTO
            .verify_signature(signature_scheme, KEY_CHECK_MESSAGE, &public_key, &signature)
            .map_err(|_| Error::SignatureKeyMismatch)?;

        let mls_credential = MlsCredential::try_from(X509Credential::new(
            chain.into_iter().map(MlsCertificate::new).collect(),
        ))
        .map_err(TlsCodecError::serialize("x509 credential"))?;
        let client_id = identity::credential_client_id(&mls_credential)?.into_owned();

        Ok(Credential {
            cipher_suite,
            credential_type: CredentialType::X509,
            mls_credential,
            signature_key_pair,
            client_id,
            earliest_validity,
        })
    }

    /// Check an X509 Credential for expiration or revocation
    ///
    /// For now we only care about X509 credentials which require the pki_env as an external resource.
    /// As soon as we have validation logic for other types the pki_env parameter becomes very smelly.
    /// Other credential types will just return.
    pub(crate) async fn check(&self, pki_env: &PkiEnvironment) -> Result<()> {
        if self.credential_type == CredentialType::X509 {
            let cert = self
                .mls_credential()
                .parse_leaf_cert()
                .map_err(RecursiveError::context("parsing leaf certificate"))?
                // This can actually never happen and points to a type issue with credentials
                .expect("parse_leaf_cert to return a Certificate");

            pki_env
                .validate_cert(&cert)
                .await
                .map_err(RecursiveError::e2e_identity("validating credential certificate"))?;
        }
        Ok(())
    }
}

#[cfg(test)]
fn new_rand_client(domain: Option<String>) -> (ClientId, String) {
    let rand_str = |n: usize| {
        use rand::distr::{Alphanumeric, SampleString as _};
        Alphanumeric.sample_string(&mut rand::rng(), n)
    };
    let user_id = uuid::Uuid::new_v4();
    let domain = domain.unwrap_or_else(|| format!("{}.com", rand_str(6)));
    let device_id = rand::random::<u64>();
    let client_id = ClientId::new(user_id, device_id, &domain);
    (client_id, domain)
}

#[cfg(test)]
impl CertificateBundle {
    // test functions are not held to the same standard as real functions
    #![expect(missing_docs)]

    /// Generates a certificate that is later turned into a [Credential]
    ///
    /// `name` is not known to be a qualified e2ei client id so we invent a new one
    pub fn rand(name: &ClientId, signer: &crate::test_utils::x509::X509Certificate) -> Self {
        // here in our tests client_id is generally just "alice" or "bob"
        // so we will use it to augment handle & display_name
        // and not a real client_id, instead we'll generate a random one
        let handle = format!("{name}_wire");
        let display_name = format!("{name} Smith");
        Self::new(&handle, &display_name, None, None, signer)
    }

    pub fn new_with_exact_client_id(client_id: &ClientId, signer: &crate::test_utils::x509::X509Certificate) -> Self {
        // Unlike Self::rand() above, this uses the provided client ID and does not generate a new
        // one.
        // TODO: this should all be reworked by the time WPB-19540 is done.
        let rand_str = |n: usize| {
            use rand::distr::{Alphanumeric, SampleString as _};
            Alphanumeric.sample_string(&mut rand::rng(), n)
        };
        let name = rand_str(10);
        let handle = format!("{name}_wire");
        let display_name = format!("{name} Smith");
        Self::new(&handle, &display_name, Some(client_id), None, signer)
    }

    /// Generates a certificate that is later turned into a [Credential]
    pub fn new(
        handle: &str,
        display_name: &str,
        client_id: Option<&ClientId>,
        cert_keypair: Option<PkiKeypair>,
        signer: &crate::test_utils::x509::X509Certificate,
    ) -> Self {
        Self::new_with_expiration(handle, display_name, client_id, cert_keypair, signer, None)
    }

    pub fn new_with_expiration(
        handle: &str,
        display_name: &str,
        client_id: Option<&ClientId>,
        cert_keypair: Option<PkiKeypair>,
        signer: &crate::test_utils::x509::X509Certificate,
        expiration: Option<std::time::Duration>,
    ) -> Self {
        // here in our tests client_id is generally just "alice" or "bob"
        // so we will use it to augment handle & display_name
        // and not a real client_id, instead we'll generate a random one
        let domain = "wire.com";
        let (client_id, domain) = client_id
            .cloned()
            .map(|cid| (cid, domain.to_string()))
            .unwrap_or_else(|| new_rand_client(Some(domain.to_string())));

        let mut cert_params = crate::test_utils::x509::CertificateParams {
            domain: domain.into(),
            common_name: Some(display_name.to_string()),
            handle: Some(handle.to_string()),
            client_id: Some(client_id),
            cert_keypair,
            ..Default::default()
        };

        if let Some(expiration) = expiration {
            cert_params.expiration = expiration;
        }

        let cert = signer.create_and_sign_end_identity(cert_params);
        Self::from_certificate_and_issuer(&cert, signer)
    }

    pub fn new_with_default_values(
        signer: &crate::test_utils::x509::X509Certificate,
        expiration: Option<std::time::Duration>,
    ) -> Self {
        Self::new_with_expiration("alice_wire@wire.com", "Alice Smith", None, None, signer, expiration)
    }

    pub fn from_self_signed_certificate(cert: &X509Certificate) -> Self {
        Self::from_certificate_and_issuer(cert, cert)
    }

    pub fn from_certificate_and_issuer(cert: &X509Certificate, issuer: &X509Certificate) -> Self {
        Self {
            certificate_chain: vec![cert.certificate.to_der().unwrap(), issuer.certificate.to_der().unwrap()],
            private_key: CertificatePrivateKey::new(cert.pki_keypair.signing_key_bytes()),
            signature_scheme: cert.signature_scheme,
        }
    }
}
