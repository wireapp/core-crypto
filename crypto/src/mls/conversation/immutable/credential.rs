use std::{collections::HashMap, sync::Arc};

use openmls::prelude::{Credential as MlsCredential, CredentialWithKey, SignaturePublicKey};

use super::{Error, Result};
use crate::{
    ClientId, Credential, RecursiveError,
    mls::{conversation::group_metadata, credential::identity::readable_client_id},
};

impl super::Conversation {
    /// Find the current leaf node, then load it scredential.
    pub(crate) async fn find_current_credential(&self) -> Result<Arc<Credential>> {
        // if the group has pending proposals one of which is an own update proposal, we should take the credential from
        // there.
        let group = self.group().await;
        let own_leaf =
            group_metadata::current_own_leaf(&group).ok_or(Error::MlsGroupInvalidState("own leaf node not found"))?;
        let credential = self
            .session()?
            .load_credential(own_leaf.signature_key(), own_leaf.credential())
            .await
            .map_err(RecursiveError::context("finding current credential"))?;
        Ok(credential)
    }

    /// Returns all members credentials from the group/conversation
    pub async fn members(&self) -> HashMap<Vec<u8>, MlsCredential> {
        // this fold is the compact way to express this:
        // a normal `.map().collect()` would preserve later instances of duplicated keys,
        // but this preserves the first instance of each key
        self.group().await.members().fold(HashMap::new(), |mut acc, member| {
            if let Some(id) = readable_client_id(&member) {
                acc.entry(id.into()).or_insert(member.credential);
            }
            acc
        })
    }

    /// Returns all members credentials with their signature public key from the group/conversation
    pub async fn members_with_key(&self) -> Result<HashMap<ClientId, CredentialWithKey>> {
        self.group()
            .await
            .members()
            .filter_map(|member| Some((readable_client_id(&member)?, member)))
            .map(|(id, member)| {
                let id: ClientId = id
                    .as_slice()
                    .try_into()
                    .map_err(RecursiveError::context("client id from bytes"))?;

                let credential = CredentialWithKey {
                    credential: member.credential,
                    signature_key: SignaturePublicKey::from(member.signature_key),
                };

                Ok((id, credential))
            })
            .collect()
    }
}
