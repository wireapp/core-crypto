use super::{Error, Result};
use crate::{
    KeystoreError, LeafError, MlsError,
    e2e_identity::NewCrlDistributionPoints,
    group_store::GroupStore,
    prelude::{ConversationId, MlsConversation, MlsConversationConfiguration},
};
use core_crypto_keystore::{
    CryptoKeystoreResult,
    connection::FetchFromDatabase,
    entities::{MlsEncryptionKeyPair, MlsHpkePrivateKey, MlsKeyPackage, PersistedMlsPendingGroup},
};
use mls_crypto_provider::{CryptoKeystore, MlsCryptoProvider};
use openmls::prelude::{KeyPackage, MlsGroup, Welcome};
use openmls_traits::OpenMlsCryptoProvider;

/// Contains everything client needs to know after decrypting an (encrypted) Welcome message
#[derive(Debug)]
pub struct WelcomeBundle {
    /// MLS Group Id
    pub id: ConversationId,
    /// New CRL distribution points that appeared by the introduction of a new credential
    pub crl_new_distribution_points: NewCrlDistributionPoints,
}

impl MlsConversation {
    // ? Do we need to provide the ratchet_tree to the MlsGroup? Does everything crumble down if we can't actually get it?
    /// Create the MLS conversation from an MLS Welcome message
    ///
    /// # Arguments
    /// * `welcome` - welcome message to create the group from
    /// * `config` - group configuration
    /// * `backend` - the KeyStore to persist the group
    ///
    /// # Errors
    /// Errors can happen from OpenMls or from the KeyStore
    pub(crate) async fn from_welcome_message(
        welcome: Welcome,
        configuration: MlsConversationConfiguration,
        backend: &MlsCryptoProvider,
        mls_groups: &mut GroupStore<MlsConversation>,
    ) -> Result<Self> {
        let mls_group_config = configuration.as_openmls_default_configuration()?;

        // OpenMLS deletes the key package, its private key and the leaf encryption key pair while joining, before we
        // know whether we keep the group. Keep copies, to restore them if we don't.
        let key_material = find_key_material(&welcome, backend.key_store())
            .await
            .map_err(KeystoreError::wrap("finding key material"))?;

        let group = MlsGroup::new_from_welcome(backend, &mls_group_config, welcome, None).await;

        let group = match group {
            Err(openmls::prelude::WelcomeError::NoMatchingKeyPackage)
            | Err(openmls::prelude::WelcomeError::NoMatchingEncryptionKey) => return Err(Error::OrphanWelcome),
            _ => group.map_err(MlsError::wrap("group could not be created from welcome"))?,
        };

        let id = ConversationId::from(group.group_id().as_slice());
        let existing_conversation = mls_groups.get_fetch(&id[..], &backend.keystore(), None).await;
        let conversation_exists = existing_conversation.ok().flatten().is_some();

        let pending_group = backend.key_store().find::<PersistedMlsPendingGroup>(&id[..]).await;
        let pending_group_exists = pending_group.ok().flatten().is_some();

        if conversation_exists || pending_group_exists {
            if let Some((key_package, private_key, encryption_key_pair)) = key_material {
                let keystore = backend.key_store();
                async {
                    keystore.save(key_package).await?;
                    keystore.save(private_key).await?;
                    keystore.save(encryption_key_pair).await
                }
                .await
                .map_err(KeystoreError::wrap("restoring key material"))?;
            }
            return Err(LeafError::ConversationAlreadyExists(id).into());
        }

        Self::from_mls_group(group, configuration, backend).await
    }
}

/// Finds the key material of the key package a welcome is for, the same way OpenMLS does.
async fn find_key_material(
    welcome: &Welcome,
    keystore: &CryptoKeystore,
) -> CryptoKeystoreResult<Option<(MlsKeyPackage, MlsHpkePrivateKey, MlsEncryptionKeyPair)>> {
    for secrets in welcome.secrets() {
        let Some(key_package) = keystore.find::<MlsKeyPackage>(secrets.new_member().as_slice()).await? else {
            continue;
        };
        let kp = core_crypto_keystore::deser::<KeyPackage>(&key_package.keypackage)?;
        let private_key = keystore.find(kp.hpke_init_key().as_slice()).await?;
        let encryption_key_pair = keystore.find(kp.leaf_node().encryption_key().as_slice()).await?;
        // Without both, OpenMLS can't join
        return Ok(private_key
            .zip(encryption_key_pair)
            .map(|(private_key, encryption_key_pair)| (key_package, private_key, encryption_key_pair)));
    }
    Ok(None)
}
