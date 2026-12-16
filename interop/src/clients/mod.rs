use anyhow::Result;
use core_crypto::{CipherSuite, ClientId, MlsCiphersuite, mls::conversation::TargetedMessagePolicy};

pub(crate) mod corecrypto;

bitflags::bitflags! {
    pub(crate) struct EmulatedClientProtocol: u8 {
        const MLS = 0x01;
        const PROTEUS = 0x02;
    }
}

#[derive(Debug)]
#[non_exhaustive]
#[cfg_attr(not(target_os = "macos"), expect(dead_code))]
pub(crate) enum EmulatedClientType {
    Web,
    AppleiOS,
    Android,
}

impl std::fmt::Display for EmulatedClientType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let repr = match self {
            Self::Web => "Web",
            Self::AppleiOS => "iOS",
            Self::Android => "Android",
        };

        write!(f, "{repr}")
    }
}

#[expect(dead_code)]
pub(crate) trait EmulatedClient {
    fn client_name(&self) -> &str;
    fn client_type(&self) -> EmulatedClientType;
    fn client_id(&self) -> &ClientId;
    fn client_protocol(&self) -> EmulatedClientProtocol;
}

#[async_trait::async_trait(?Send)]
pub(crate) trait EmulatedMlsClient: EmulatedClient {
    /// Add a basic credential in `cipher_suite`, for the client id the client was initialized with.
    async fn add_credential(&self, cipher_suite: MlsCiphersuite) -> Result<()>;
    /// Generate a key package in `cipher_suite`. The client must have a credential in that cipher suite.
    async fn get_keypackage(&self, cipher_suite: MlsCiphersuite) -> Result<Vec<u8>>;
    async fn process_welcome(&self, welcome: &[u8]) -> Result<Vec<u8>>;
    async fn encrypt_message(&self, conversation_id: &[u8], message: &[u8]) -> Result<Vec<u8>>;
    async fn encrypt_targeted_message(
        &self,
        conversation_id: &[u8],
        recipient: &ClientId,
        policy: TargetedMessagePolicy,
        message: &[u8],
    ) -> Result<Vec<u8>>;
    async fn encrypt_transient_message(&self, conversation_id: &[u8], message: &[u8]) -> Result<Vec<u8>>;
    // TODO: Make it more complex so that we can extract other things like proposals etc. Tracking issue: WPB-9647
    async fn decrypt_message(&self, conversation_id: &[u8], message: &[u8]) -> Result<Option<Vec<u8>>>;
}

#[async_trait::async_trait(?Send)]
#[expect(dead_code)]
pub(crate) trait EmulatedProteusClient: EmulatedClient {
    async fn init(&mut self) -> Result<()> {
        Ok(())
    }
    async fn get_prekey(&self) -> Result<Vec<u8>>;
    async fn session_from_prekey(&self, session_id: &str, prekey: &[u8]) -> Result<()>;
    async fn session_from_message(&self, session_id: &str, message: &[u8]) -> Result<Vec<u8>>;
    async fn encrypt(&self, session_id: &str, plaintext: &[u8]) -> Result<Vec<u8>>;
    async fn decrypt(&self, session_id: &str, ciphertext: &[u8]) -> Result<Vec<u8>>;
    async fn fingerprint(&self) -> Result<String>;
}

#[async_trait::async_trait(?Send)]
#[expect(dead_code)]
pub(crate) trait EmulatedE2eIdentityClient: EmulatedClient {
    async fn e2ei_new_enrollment(&mut self, cipher_suite: CipherSuite) -> Result<()>;
}
