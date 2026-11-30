use std::borrow::Borrow;

use openmls::prelude::Member;
use tls_codec::{Serialize as _, TlsSerialize, TlsSize};

use super::{TargetedMessage, TargetedMessageContext, extract_hpke_context_data};
use crate::{
    ClientIdRef, MlsProvider, OpenMlsError, RecursiveError, TlsCodecError,
    mls::{
        conversation::{
            ConversationMut, Error, MlsGroupState, Result,
            mutable::tnt::{TntMessageTBS, tls_serialize_padded},
        },
        credential::identity::credential_client_id,
    },
};

/// The policy to encrypt the targeted message with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, TlsSize, TlsSerialize)]
#[repr(u8)]
pub enum TargetedMessagePolicy {
    /// The delivery service won't persist this message: it is delivered only to members who are
    /// connected at the time, and dropped for everyone else.
    ///
    /// Note that this describes the delivery service rather than local storage. Decryption shares
    /// its epoch handling with [`Self::Persisted`], so a message arriving ahead of the commit for
    /// its own epoch is still buffered locally.
    Transient,
    /// May be persisted and buffered by the delivery service, and so will also be delivered to,
    /// and processed by, members who are currently offline.
    Persisted,
}

impl ConversationMut {
    /// Targeted messages are messages distributed to individual clients. They don't mutate regular group state (i.e, as
    /// defined by RFC 9420). That is because many or most clients in a group will never receive those messages, and
    /// will not have the appropriate cryptographic state to decrypt the messages.
    ///
    /// Any feature using a targeted, transient or transient targeted message MUST specify why the lower security
    /// guarantees (compared to MLS application messages) are acceptable and/or how they are mitigated.
    pub async fn encrypt_targeted(
        &mut self,
        recipient: impl Borrow<ClientIdRef>,
        policy: TargetedMessagePolicy,
        message: Vec<u8>,
    ) -> Result<Vec<u8>> {
        let mls_provider = self
            .tx_context
            .mls_provider()
            .await
            .map_err(RecursiveError::transaction("obtaining crypto provider"))?;

        let targeted = self
            .mutate_group(async |_, group_state, _| {
                let recipient = group_state
                    .mls_group()
                    .members()
                    .find(|member| {
                        credential_client_id(&member.credential).is_ok_and(|identity| &*identity == recipient.borrow())
                    })
                    .ok_or_else(|| Error::MemberNotFound(recipient.borrow().to_owned()))?;
                Self::create_targeted_message(policy, group_state, &mls_provider, &recipient, &message)
            })
            .await?;

        let tbs = match policy {
            TargetedMessagePolicy::Transient => TntMessageTBS::new_transient_targeted(targeted),
            TargetedMessagePolicy::Persisted => TntMessageTBS::new_targeted(targeted),
        };
        self.sign_tnt_message(tbs).await
    }

    fn create_targeted_message(
        policy: TargetedMessagePolicy,
        group_state: &mut MlsGroupState,
        mls_provider: &MlsProvider,
        recipient: &Member,
        message: &[u8],
    ) -> Result<TargetedMessage> {
        let counter = group_state.obtain_tnt_message_tx_counter()?;
        let mls_group = group_state.mls_group();
        let aad = counter
            .tls_serialize_detached()
            .map_err(TlsCodecError::serialize("TntMessageCounter"))?;
        let context = TargetedMessageContext::new_with_current_protocol_version(
            policy,
            mls_group.public_group().group_context(),
            mls_group.own_leaf_index(),
            recipient.index,
        );
        let context_data = extract_hpke_context_data(mls_provider.crypto(), &context, mls_group)?;
        let message = tls_serialize_padded(message).map_err(TlsCodecError::serialize("TargetedMessageContent"))?;
        let payload = mls_provider
            .hpke_seal_psk(
                mls_group.ciphersuite().hpke_config(),
                &recipient.encryption_key,
                &context_data.info,
                &aad,
                &context_data.psk,
                &context_data.psk_id,
                &message,
            )
            .map_err(OpenMlsError::wrap("encrypting targeted message"))?;

        let sender = mls_group.own_leaf_index();
        let group_id = mls_group.group_id();
        let epoch = mls_group.epoch();

        let targeted = TargetedMessage::new(
            counter,
            sender,
            recipient.index,
            credential_client_id(&recipient.credential)
                .map_err(RecursiveError::mls_credential("reading a member's identity"))?
                .into_owned()
                .into(),
            epoch,
            group_id.clone(),
            payload,
        );
        Ok(targeted)
    }
}
