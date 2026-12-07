//! Conversation configuration.
//!
//! Use [ConversationConfiguration] when creating a conversation.

use openmls::{
    group::{MlsGroup, MlsGroupBuilder, MlsGroupCreateConfig, MlsGroupJoinConfig},
    prelude::{
        Capabilities, CredentialType, Extension, Extensions, PURE_CIPHERTEXT_WIRE_FORMAT_POLICY,
        PURE_PLAINTEXT_WIRE_FORMAT_POLICY, ProtocolVersion, RequiredCapabilitiesExtension, SenderRatchetConfiguration,
        WireFormatPolicy,
    },
};
use openmls_traits::types::Ciphersuite as MlsCiphersuite;
use serde::{Deserialize, Serialize};

use super::Result;
use crate::{CipherSuite, ExternalSender, OpenMlsError};

/// Sets the config in OpenMls for the oldest possible epoch(past current) that a message can be decrypted
pub(crate) const MAX_PAST_EPOCHS: usize = 3;

/// A CoreCrypto-only configuration: how many epochs in the future we buffer messages for.
pub(crate) const MAX_FUTURE_EPOCHS: u64 = 1;

/// Window for which decryption secrets are kept within an epoch. Use this with caution since this affects forward
/// secrecy within an epoch. Use this when the Delivery Service cannot guarantee application messages order
pub(crate) const OUT_OF_ORDER_TOLERANCE: u32 = 2;

/// How many application messages can be skipped. Use this when the Delivery Service can drop application messages
pub(crate) const MAXIMUM_FORWARD_DISTANCE: u32 = 1000;

/// The configuration parameters for a group/conversation
#[derive(Debug, Clone, Default)]
pub struct ConversationConfiguration {
    /// The `OpenMls` Ciphersuite used in the group
    pub cipher_suite: CipherSuite,
    /// Delivery service public signature key and credential
    pub external_senders: Vec<ExternalSender>,
}

impl ConversationConfiguration {
    /// This is a) passed to openmls when creating a group and b) for transient and targeted messages padding.
    pub(crate) const PADDING_SIZE: usize = 128;

    /// Default protocol
    pub(crate) const DEFAULT_PROTOCOL_VERSION: ProtocolVersion = ProtocolVersion::Mls10;

    /// List all until further notice
    pub(crate) const DEFAULT_SUPPORTED_CREDENTIALS: &'static [CredentialType] =
        &[CredentialType::Basic, CredentialType::X509];

    /// Conservative sensible defaults
    pub(crate) const DEFAULT_SUPPORTED_CIPHERSUITES: &'static [MlsCiphersuite] = &[
        MlsCiphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519,
        MlsCiphersuite::MLS_128_DHKEMP256_AES128GCM_SHA256_P256,
        MlsCiphersuite::MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519,
        MlsCiphersuite::MLS_256_DHKEMP384_AES256GCM_SHA384_P384,
        MlsCiphersuite::MLS_256_DHKEMP521_AES256GCM_SHA512_P521,
        // PQ ciphersuites from draft-ietf-mls-pq-ciphersuites-08
        MlsCiphersuite::MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519,
        MlsCiphersuite::MLS_128_MLKEM768X25519_AES256GCM_SHA384_Ed25519,
        MlsCiphersuite::MLS_128_MLKEM768P256_AES128GCM_SHA256_P256,
        MlsCiphersuite::MLS_128_MLKEM768P256_AES256GCM_SHA384_P256,
        MlsCiphersuite::MLS_192_MLKEM1024P384_AES256GCM_SHA384_P384,
        MlsCiphersuite::MLS_128_MLKEM768_AES256GCM_SHA384_P256,
        MlsCiphersuite::MLS_192_MLKEM1024_AES256GCM_SHA384_P384,
        MlsCiphersuite::MLS_192_MLKEM768_AES256GCM_SHA384_MLDSA65,
        MlsCiphersuite::MLS_256_MLKEM1024_AES256GCM_SHA384_MLDSA87,
        MlsCiphersuite::MLS_128_MLKEM768_AES256GCM_SHA384_Ed25519,
        MlsCiphersuite::MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44,
    ];

    /// Not used at the moment
    const NUMBER_RESUMPTION_PSK: usize = 1;

    /// The openmls configuration for creating a group.
    pub fn as_openmls_create_config(&self) -> Result<MlsGroupCreateConfig> {
        let mut group_context_extensions = vec![Extension::RequiredCapabilities(self.default_required_capabilities())];
        if !self.external_senders.is_empty() {
            group_context_extensions.push(Extension::ExternalSenders(
                self.external_senders.iter().cloned().map(Into::into).collect(),
            ));
        }
        let group_context_extensions = Extensions::from_vec(group_context_extensions)
            .map_err(OpenMlsError::wrap("building group context extensions"))?;

        Ok(MlsGroupCreateConfig::builder()
            .ciphersuite(self.cipher_suite.into())
            .wire_format_policy(WirePolicy::Plaintext.into())
            .max_past_epochs(MAX_PAST_EPOCHS)
            .padding_size(Self::PADDING_SIZE)
            .number_of_resumption_psks(Self::NUMBER_RESUMPTION_PSK)
            .capabilities(Self::default_leaf_capabilities())
            .with_group_context_extensions(group_context_extensions)
            .sender_ratchet_configuration(SenderRatchetConfiguration::new(
                OUT_OF_ORDER_TOLERANCE,
                MAXIMUM_FORWARD_DISTANCE,
            ))
            .use_ratchet_tree_extension(true)
            .build())
    }

    /// The openmls builder for the successor of a reinitialized group.
    ///
    /// Like [`Self::as_openmls_create_config`], but without the ciphersuite and group context extensions: the
    /// successor takes those from the ReInit proposal.
    pub(crate) fn as_openmls_reinit_builder() -> MlsGroupBuilder {
        MlsGroup::builder()
            .with_wire_format_policy(WirePolicy::Plaintext.into())
            .max_past_epochs(MAX_PAST_EPOCHS)
            .padding_size(Self::PADDING_SIZE)
            .number_of_resumption_psks(Self::NUMBER_RESUMPTION_PSK)
            .with_capabilities(Self::default_leaf_capabilities())
            .sender_ratchet_configuration(SenderRatchetConfiguration::new(
                OUT_OF_ORDER_TOLERANCE,
                MAXIMUM_FORWARD_DISTANCE,
            ))
            .use_ratchet_tree_extension(true)
    }

    /// The openmls configuration for joining a group.
    ///
    /// Unlike [`Self::as_openmls_create_config`], this only covers how we handle the group locally. The group's
    /// ciphersuite, capabilities and external senders come from the group we join.
    pub fn as_openmls_join_config(&self) -> MlsGroupJoinConfig {
        MlsGroupJoinConfig::builder()
            .wire_format_policy(WirePolicy::Plaintext.into())
            .max_past_epochs(MAX_PAST_EPOCHS)
            .padding_size(Self::PADDING_SIZE)
            .number_of_resumption_psks(Self::NUMBER_RESUMPTION_PSK)
            .sender_ratchet_configuration(SenderRatchetConfiguration::new(
                OUT_OF_ORDER_TOLERANCE,
                MAXIMUM_FORWARD_DISTANCE,
            ))
            .use_ratchet_tree_extension(true)
            .build()
    }

    /// Default capabilities for every generated [openmls::prelude::KeyPackage]
    pub fn default_leaf_capabilities() -> Capabilities {
        Capabilities::new(
            Some(&[Self::DEFAULT_PROTOCOL_VERSION]),
            Some(Self::DEFAULT_SUPPORTED_CIPHERSUITES),
            Some(&[]),
            Some(&[]),
            Some(Self::DEFAULT_SUPPORTED_CREDENTIALS),
        )
    }

    fn default_required_capabilities(&self) -> RequiredCapabilitiesExtension {
        RequiredCapabilitiesExtension::new(&[], &[], Self::DEFAULT_SUPPORTED_CREDENTIALS)
    }

    /// Updates external senders provided by the delivery service
    /// and updates the conversation's configuration with them.
    pub fn set_external_senders(&mut self, external_senders: impl IntoIterator<Item = ExternalSender>) -> Result<()> {
        self.external_senders = external_senders.into_iter().collect();
        Ok(())
    }
}

/// Wrapper over [WireFormatPolicy]
#[derive(Debug, Copy, Clone, Default, Eq, PartialEq, Serialize, Deserialize)]
#[repr(u8)]
pub enum WirePolicy {
    /// Handshake messages are never encrypted
    #[default]
    Plaintext = 1,
    /// Handshake messages are always encrypted
    Ciphertext = 2,
}

impl From<WirePolicy> for WireFormatPolicy {
    fn from(policy: WirePolicy) -> Self {
        match policy {
            WirePolicy::Ciphertext => PURE_CIPHERTEXT_WIRE_FORMAT_POLICY,
            WirePolicy::Plaintext => PURE_PLAINTEXT_WIRE_FORMAT_POLICY,
        }
    }
}

#[cfg(test)]
mod tests {
    use openmls::prelude::ProtocolVersion;
    use openmls_traits::{crypto::OpenMlsCrypto as _, types::VerifiableCiphersuite};
    use wire_e2e_identity::SignatureSchemeExt as _;

    use crate::{ConversationConfiguration, Credential, ExternalSender, test_utils::*};

    #[macro_rules_attribute::apply(smol_macros::test)]
    async fn group_should_have_required_capabilities() {
        let case = TestContext::default();

        let [session] = case.sessions().await;
        Box::pin(async move {
            let conversation = case.create_conversation([&session]).await;
            let guard = conversation.guard().await;
            let group = guard.group().await;

            let capabilities = group.extensions().required_capabilities().unwrap();

            // see https://www.rfc-editor.org/rfc/rfc9420.html#section-11.1
            assert!(capabilities.extension_types().is_empty());
            assert!(capabilities.proposal_types().is_empty());
            assert_eq!(
                capabilities.credential_types(),
                ConversationConfiguration::DEFAULT_SUPPORTED_CREDENTIALS
            );
        })
        .await
    }

    #[apply(all_cred_cipher)]
    pub async fn creator_leaf_node_should_have_default_capabilities(case: TestContext) {
        let [session] = case.sessions().await;
        Box::pin(async move {
            let conversation = case.create_conversation([&session]).await;
            let guard = conversation.guard().await;
            let group = guard.group().await;

            // verifying https://www.rfc-editor.org/rfc/rfc9420.html#section-7.2
            let creator_capabilities = group.own_leaf().unwrap().capabilities();

            // https://www.rfc-editor.org/rfc/rfc9420.html#section-7.2-5.1.1
            // ProtocolVersion must be the default one
            assert_eq!(creator_capabilities.versions(), &[ProtocolVersion::Mls10]);

            // To prevent downgrade attacks, Ciphersuite MUST ONLY contain the current one
            assert_eq!(
                creator_capabilities.ciphersuites().to_vec(),
                ConversationConfiguration::DEFAULT_SUPPORTED_CIPHERSUITES
                    .iter()
                    .map(|c| VerifiableCiphersuite::from(*c))
                    .collect::<Vec<_>>()
            );

            // Proposals MUST be empty since we support all the default ones
            assert!(creator_capabilities.proposals().is_empty());

            // Extensions MUST only contain non-default extension (i.e. empty for now)
            assert!(creator_capabilities.extensions().is_empty(),);

            // To prevent downgrade attacks, Credentials should just contain the current
            assert_eq!(
                creator_capabilities.credentials(),
                ConversationConfiguration::DEFAULT_SUPPORTED_CREDENTIALS
            );
        })
        .await
    }

    #[apply(all_cred_cipher)]
    pub async fn should_support_raw_external_sender(case: TestContext) {
        let [cc] = case.sessions().await;
        Box::pin(async move {
            let (_sk, pk) = cc
                .transaction
                .mls_provider()
                .await
                .unwrap()
                .crypto()
                .signature_key_gen(case.signature_scheme())
                .unwrap();
            let pk = ExternalSender::parse_public_key(&pk, case.signature_scheme()).unwrap();

            assert!(case.cfg.clone().set_external_senders([pk]).is_ok());
        })
        .await
    }

    #[apply(all_cred_cipher)]
    pub async fn should_support_jwk_external_sender(case: TestContext) {
        Box::pin(async move {
            // no JWK algorithm for the others yet, so nothing to test there
            let Some(alg) = case.signature_scheme().jws_algorithm() else {
                return;
            };

            let [client_id] = case.client_ids();
            let credential = Credential::basic(case.cipher_suite(), client_id).unwrap();
            let kp = alg.keypair_from_bytes(credential.signature_key_bytes()).unwrap();
            let jwk = alg.public_jwk(&kp).unwrap();
            let external_sender = ExternalSender::parse_jwk(&serde_json::to_vec(&jwk).unwrap()).unwrap();
            // our MLS provider generates keys in the format RFC 9420 requires, e.g. uncompressed points for ECDSA
            assert_eq!(external_sender.serialize(), credential.signature_key().public());
            assert!(case.cfg.clone().set_external_senders([external_sender]).is_ok());
        })
        .await;
    }
}
