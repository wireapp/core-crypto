use openmls::prelude::SignatureScheme;
use openmls_basic_credential::SignatureKeyPair;
use openmls_traits::{
    crypto::OpenMlsCrypto as _,
    signatures::{Signer, SignerError},
};

use crate::mls_provider::CRYPTO;

/// Signs through our crypto provider.
pub(crate) struct ProviderSigner<'a>(pub(super) &'a SignatureKeyPair);

impl Signer for ProviderSigner<'_> {
    fn sign(&self, payload: &[u8]) -> Result<Vec<u8>, SignerError> {
        CRYPTO
            .sign(self.0.signature_scheme(), payload, self.0.private())
            .map_err(|_| SignerError::SigningError)
    }

    fn signature_scheme(&self) -> SignatureScheme {
        self.0.signature_scheme()
    }
}
