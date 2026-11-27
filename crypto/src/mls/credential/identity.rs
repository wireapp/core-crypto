//! The identity in an MLS credential.
//!
//! openmls treats a credential's content as opaque bytes, so reading an identity out of it is up to us.

use std::borrow::Cow;

use openmls::prelude::{Credential as MlsCredential, CredentialType as MlsCredentialType, X509Credential};
use x509_cert::{
    Certificate,
    der::Decode as _,
    ext::pkix::{SubjectAltName, name::GeneralName},
};

use super::{Error, Result};
use crate::{ClientId, ClientIdRef};

/// A basic credential's content is its identity. An X509 credential's identity is the client id in its leaf
/// certificate's subject alternative name.
pub(crate) fn credential_client_id(credential: &MlsCredential) -> Result<Cow<'_, ClientIdRef>> {
    match credential.credential_type() {
        MlsCredentialType::Basic => Ok(Cow::Borrowed(ClientIdRef::new(credential.serialized_content()))),
        MlsCredentialType::X509 => {
            let leaf = leaf_certificate(credential)?;
            client_id_from_certificate(&leaf)
                .map(Cow::Owned)
                .ok_or(Error::InvalidIdentity)
        }
        other => Err(Error::UnsupportedCredentialType(other.into())),
    }
}

/// The leaf certificate of an X509 credential.
pub(crate) fn leaf_certificate(credential: &MlsCredential) -> Result<Certificate> {
    let credential = X509Credential::try_from(credential.clone()).map_err(Error::DecodeX509Chain)?;
    let leaf = credential.certificates().first().ok_or(Error::InvalidIdentity)?;
    Certificate::from_der(leaf.as_slice()).map_err(Error::DecodeX509)
}

/// Whether the current time is strictly between the certificate's `not_before` and `not_after`.
pub(crate) fn is_time_valid(certificate: &Certificate) -> bool {
    let validity = certificate.tbs_certificate().validity();
    let Ok(now) = web_time::SystemTime::now().duration_since(web_time::UNIX_EPOCH) else {
        return false;
    };
    now > validity.not_before.to_unix_duration() && now < validity.not_after.to_unix_duration()
}

/// The client id in the first `wireapp://` URI of the certificate's subject alternative name.
fn client_id_from_certificate(certificate: &Certificate) -> Option<ClientId> {
    let (_critical, san) = certificate
        .tbs_certificate()
        .filter_extensions::<SubjectAltName>()
        .next()?
        .ok()?;
    san.0
        .iter()
        .filter_map(|name| match name {
            GeneralName::UniformResourceIdentifier(uri) => Some(uri.as_str()),
            _ => None,
        })
        .find_map(|uri| ClientId::try_from_wire_uri(uri).ok())
}
