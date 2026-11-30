use crate::mls::credential::identity::credential_client_id;
mod targeted;
mod tnt_message_counter;
mod transient;

use std::sync::Arc;

use core_crypto_keystore::{
    Transaction,
    ancillary::{ConversationId as KeystoreConversationId, MessageRxCounterPkRef},
    entities::{OldEpochMemberData, OldEpochMemberDataPkRef, TargetedMessageRxCounter, TransientMessageRxCounter},
    traits::{EntityDatabaseMutation as _, FetchFromDatabase},
};
use openmls::prelude::{
    Credential as MlsCredential, CredentialWithKey, LeafNodeIndex, Member, OpenMlsSignaturePublicKey, Signable as _,
    Signature, Verifiable as _,
};
use tls_codec::{Deserialize as _, Serialize, TlsDeserialize, TlsSerialize, TlsSize, VLBytes};

use self::targeted::TargetedMessage;
pub use self::targeted::encrypt::TargetedMessagePolicy;
pub(crate) use self::tnt_message_counter::TntMessageCounter;
use super::Result;
use crate::{
    ConversationConfiguration, DecryptedBytes, DecryptionOutcome, DeferralReason, KeystoreError, OpenMlsError,
    RecursiveError, RejectionReason, TlsCodecError,
    mls::{
        conversation::{
            ConversationIdRef, ConversationMut, Error,
            config::{MAX_FUTURE_EPOCHS, MAX_PAST_EPOCHS},
            mutable::tnt::transient::TransientMessage,
        },
        credential::ext::CredentialExt as _,
    },
};

const PADDING_SIZE: usize = ConversationConfiguration::PADDING_SIZE;

/// The version of the Transient and Targeted Messages protocol.
#[derive(Clone, Copy, PartialEq, Eq, TlsSize, TlsSerialize, TlsDeserialize)]
#[repr(transparent)]
struct ProtocolVersion(u16);

impl ProtocolVersion {
    /// Transient and Targeted Messages Version 1
    const V1: Self = Self(1);

    const CURRENT: Self = Self::V1;

    const fn as_u16(&self) -> u16 {
        self.0
    }
}

/// The body of [TntMessageTBS], with currently three variants. The wire format is encoded in the leading two
/// bytes of the TLS-serialized version of this struct. The wire-format values are contained in the range reserved for
/// private use in RFC 9420.
#[derive(Clone, TlsSize, TlsSerialize, TlsDeserialize)]
#[repr(u16)]
#[non_exhaustive]
enum TntMessageBody {
    /// A transient message.
    #[tls_codec(discriminant = 0xF000)]
    Transient(TransientMessage),
    /// A targeted message.
    #[tls_codec(discriminant = 0xF001)]
    Targeted(TargetedMessage),
    /// A transient, targeted message.
    #[tls_codec(discriminant = 0xF002)]
    TransientTargeted(TargetedMessage),
}

impl TntMessageBody {
    /// Get the epoch to which this message applies
    pub(crate) fn epoch(&self) -> u64 {
        match self {
            Self::Transient(transient) => transient.epoch().as_u64(),
            Self::Targeted(targeted) | Self::TransientTargeted(targeted) => targeted.epoch.as_u64(),
        }
    }

    /// `true` when this message is transient.
    pub(crate) fn is_transient(&self) -> bool {
        matches!(
            self,
            TntMessageBody::Transient(_) | TntMessageBody::TransientTargeted(_)
        )
    }

    /// The ID of the group for which this message is intended.
    pub(crate) fn group_id(&self) -> &ConversationIdRef {
        let slice = match self {
            TntMessageBody::Transient(transient) => transient.group_context.group_id().as_slice(),
            TntMessageBody::Targeted(targeted) | TntMessageBody::TransientTargeted(targeted) => {
                targeted.group_id.as_slice()
            }
        };
        ConversationIdRef::new(slice)
    }
}

#[derive(Clone, Copy, TlsSize, TlsDeserialize, TlsSerialize, derive_more::From, PartialEq, Eq)]
pub(crate) struct TntWireFormat(u16);

impl TntWireFormat {
    pub(crate) const TRANSIENT_MESSAGE: Self = Self(0xF000);

    pub(crate) const TARGETED_MESSAGE: Self = Self(0xF001);
    pub(crate) const TRANSIENT_TARGETED_MESSAGE: Self = Self(0xF002);

    pub(crate) const MIN: u16 = Self::TRANSIENT_MESSAGE.0;
    pub(crate) const MAX: u16 = Self::TRANSIENT_TARGETED_MESSAGE.0;

    /// The current rx counter value of the given message type, which depends on the given sender, conversation, and
    /// epoch.
    ///
    /// Implementation note: because transient targeted message and targeted message share a type but don't share a
    /// counter table, we're implementing this here instead of on the types themselves.
    async fn current_rx_counter(
        &self,
        database: &impl FetchFromDatabase,
        primary_key: MessageRxCounterPkRef<'_>,
    ) -> Result<u32> {
        let count = match *self {
            // Both transient message types share an rx counter table because they are sent over the
            // same channel.
            Self::TRANSIENT_MESSAGE | Self::TRANSIENT_TARGETED_MESSAGE => database
                .get_borrowed::<TransientMessageRxCounter>(primary_key)
                .await
                .map_err(KeystoreError::wrap("getting TransientMessageRxCounter"))?
                .map(|counter| counter.count)
                .unwrap_or_default(),
            // Targeted messages have their own rx counter type.
            Self::TARGETED_MESSAGE => database
                .get_borrowed::<TargetedMessageRxCounter>(primary_key)
                .await
                .map_err(KeystoreError::wrap("getting TargetedMessageRxCounter"))?
                .map(|counter| counter.count)
                .unwrap_or_default(),

            _ => panic!("All TntWireFormats map to a MessageRxCounter implementation"),
        };

        Ok(count)
    }

    /// Perist the receiver counter for this message type.
    ///
    /// Implementation note: because transient targeted message and targeted message share a type but don't share a
    /// counter table, we're implementing this here instead of on the types themselves.
    fn persist_rx_message_counter(
        &self,
        group_epoch: u64,
        message_sender: LeafNodeIndex,
        message_counter: TntMessageCounter,
        tx: &Transaction,
        conversation_id: KeystoreConversationId,
    ) -> Result<(), Error> {
        match *self {
            TntWireFormat::TRANSIENT_MESSAGE | TntWireFormat::TRANSIENT_TARGETED_MESSAGE => TransientMessageRxCounter {
                conversation_id,
                sender: message_sender.u32(),
                epoch: group_epoch,
                count: message_counter.into(),
            }
            .save(tx)
            .map_err(KeystoreError::wrap("persisting TransientMessageRxCounter"))?,
            TntWireFormat::TARGETED_MESSAGE => TargetedMessageRxCounter {
                conversation_id,
                sender: message_sender.u32(),
                epoch: group_epoch,
                count: message_counter.into(),
            }
            .save(tx)
            .map_err(KeystoreError::wrap("persisting TargetedMessageRxCounter"))?,

            _ => panic!("All TntWireFormats map to a MessageRxCounter implementation"),
        }
        Ok(())
    }
}

/// The to-be-signed [TntMessage].
#[derive(Clone, TlsSize, TlsSerialize, TlsDeserialize)]
struct TntMessageTBS {
    protocol_version: ProtocolVersion,
    body: TntMessageBody,
}

impl TntMessageTBS {
    fn new_transient(transient: TransientMessage) -> Self {
        Self {
            protocol_version: ProtocolVersion::CURRENT,
            body: TntMessageBody::Transient(transient),
        }
    }

    fn new_targeted(targeted: TargetedMessage) -> Self {
        Self {
            protocol_version: ProtocolVersion::CURRENT,
            body: TntMessageBody::Targeted(targeted),
        }
    }

    fn new_transient_targeted(targeted: TargetedMessage) -> Self {
        Self {
            protocol_version: ProtocolVersion::CURRENT,
            body: TntMessageBody::TransientTargeted(targeted),
        }
    }

    pub(super) fn sender_index(&self) -> LeafNodeIndex {
        match &self.body {
            TntMessageBody::Transient(transient_message) => transient_message.sender(),
            TntMessageBody::Targeted(targeted_message) | TntMessageBody::TransientTargeted(targeted_message) => {
                targeted_message.sender()
            }
        }
    }
}

/// A message containing [TntMessageBody] with the corresponding signature.
#[derive(Clone, TlsSize, TlsSerialize, TlsDeserialize)]
pub(in crate::mls::conversation) struct TntMessage {
    content: TntMessageTBS,
    signature: Signature,
}

impl TntMessage {
    /// The epoch of the message
    pub(in crate::mls::conversation) fn epoch(&self) -> u64 {
        self.content.body.epoch()
    }
}

impl openmls::prelude::Signable for TntMessageTBS {
    type SignedOutput = TntMessage;

    fn unsigned_payload(&self) -> Result<Vec<u8>, tls_codec::Error> {
        self.tls_serialize_detached()
    }

    fn label(&self) -> &str {
        match self.body {
            TntMessageBody::Transient(_) => TransientMessage::SIGN_LABEL,
            TntMessageBody::Targeted(_) => TargetedMessage::SIGN_LABEL_PERSISTED,
            TntMessageBody::TransientTargeted(_) => TargetedMessage::SIGN_LABEL_TRANSIENT,
        }
    }
}

impl openmls::prelude::SignedStruct<TntMessageTBS> for TntMessage {
    fn from_payload(
        payload: TntMessageTBS,
        signature: openmls::prelude::Signature,
        _serialized_payload: Vec<u8>,
    ) -> Self {
        Self {
            content: payload,
            signature,
        }
    }
}

/// We only ever check a [TntMessage]'s signature with [`Verifiable::verify_no_out`], which leaves the message as it
/// is, so [`Verifiable::verify`] hands back the message itself.
///
/// [`Verifiable::verify_no_out`]: openmls::prelude::Verifiable::verify_no_out
/// [`Verifiable::verify`]: openmls::prelude::Verifiable::verify
impl openmls::prelude::VerifiedStruct for TntMessage {}

impl openmls::prelude::Verifiable for TntMessage {
    type VerifiedStruct = Self;

    fn verify(
        self,
        crypto: &impl openmls::prelude::OpenMlsCrypto,
        pk: &openmls::prelude::OpenMlsSignaturePublicKey,
    ) -> Result<Self, openmls::prelude::SignatureError> {
        self.verify_no_out(crypto, pk)?;
        Ok(self)
    }

    fn unsigned_payload(&self) -> Result<Vec<u8>, tls_codec::Error> {
        self.content.tls_serialize_detached()
    }

    fn signature(&self) -> &Signature {
        &self.signature
    }

    fn label(&self) -> &str {
        match self.content.body {
            TntMessageBody::Transient(_) => TransientMessage::SIGN_LABEL,
            TntMessageBody::Targeted(_) => TargetedMessage::SIGN_LABEL_PERSISTED,
            TntMessageBody::TransientTargeted(_) => TargetedMessage::SIGN_LABEL_TRANSIENT,
        }
    }
}

impl ConversationMut {
    /// Verify the [TntMessage] signature, then proceed with decryption.
    pub(super) async fn decrypt_tnt_message(&self, message: TntMessage) -> Result<DecryptionOutcome> {
        let protocol_version = message.content.protocol_version;
        // Currently, we only support `ProtocolVersion::V1`, so we're rejecting if anyone from a future version
        // sends us a message.
        if protocol_version != ProtocolVersion::V1 {
            return Ok(RejectionReason::UnsupportedProtocolVersion.into());
        }

        if message.content.body.group_id() != self.id() {
            return Ok(RejectionReason::WrongGroupId.into());
        }

        let message_epoch = message.content.body.epoch();
        let group_epoch = self.epoch().await;
        let sender = if message_epoch == group_epoch {
            // for current-epoch messages regardless of type it is ok to inspect the current group state to find the
            // sender
            let Some(sender) = self
                .group()
                .await
                .members()
                .find(|member| member.index == message.content.sender_index())
            else {
                return Ok(RejectionReason::UnknownMember.into());
            };
            sender
        } else if message_epoch > group_epoch {
            if message_epoch <= group_epoch.saturating_add(MAX_FUTURE_EPOCHS) {
                // returning this outcome here is sufficient to cause the buffering to happen,
                // and should also be ok for transient messages; transience is a backend property
                return Ok(DecryptionOutcome::Deferred(DeferralReason::FutureEpoch {
                    epoch: message_epoch,
                }));
            }
            return Ok(RejectionReason::UnbufferedFarFutureMessage {
                message_epoch,
                group_epoch,
            }
            .into());
        } else if message.content.body.is_transient()
            || message_epoch < group_epoch.saturating_sub(MAX_PAST_EPOCHS as _)
        {
            return Ok(RejectionReason::MessageEpochTooOld {
                message_epoch,
                group_epoch,
            }
            .into());
        } else {
            // for older targeted messages we have to be able to look into the past and get old member data
            let Some(oemd) = self
                .database()?
                .get_borrowed::<OldEpochMemberData>(OldEpochMemberDataPkRef::new(
                    self.id.keystore(),
                    message_epoch,
                    message.content.sender_index().u32(),
                ))
                .await
                .map_err(KeystoreError::wrap("fetching old epoch member data"))?
            else {
                // we've already checked if the message is too old, so missing data here maps to "unknown member"
                return Ok(RejectionReason::UnknownMember.into());
            };
            // FetchFromDatabase impl for Database arc-wraps internally, so this should never clone
            let oemd = Arc::unwrap_or_clone(oemd);
            let credential = MlsCredential::tls_deserialize_exact(&oemd.credential)
                .map_err(TlsCodecError::deserialize("deserializing old epoch member credential"))?;
            Member {
                index: LeafNodeIndex::new(oemd.leaf_node_index),
                signature_key: oemd.signature_key,
                credential,
                // we don't attempt to encrypt anything with this member, only decrypt
                encryption_key: Default::default(),
            }
        };

        let mls_provider = self.mls_provider().await?;
        let signature_algorithm = self.cipher_suite().await.signature_algorithm();

        let sender_public_key =
            OpenMlsSignaturePublicKey::new(sender.signature_key.clone().into(), signature_algorithm)
                .map_err(OpenMlsError::wrap("constructing tnt sender signature key"))?;
        if message
            .verify_no_out(mls_provider.crypto(), &sender_public_key)
            .is_err()
        {
            return Ok(RejectionReason::InvalidSignature.into());
        };

        match message.content.body {
            TntMessageBody::Transient(transient_message) => {
                self.decrypt_transient(transient_message, protocol_version, &sender)
                    .await
            }
            TntMessageBody::Targeted(targeted_message) => {
                self.decrypt_targeted(
                    targeted_message,
                    TargetedMessagePolicy::Persisted,
                    protocol_version,
                    &sender,
                )
                .await
            }
            TntMessageBody::TransientTargeted(targeted_message) => {
                self.decrypt_targeted(
                    targeted_message,
                    TargetedMessagePolicy::Transient,
                    protocol_version,
                    &sender,
                )
                .await
            }
        }
    }

    /// The final steps of each tnt message encryption procedure: sign, format as [TntMessage] and serialize.
    async fn sign_tnt_message(&self, tbs: TntMessageTBS) -> Result<Vec<u8>> {
        let credential = self.find_current_credential().await?;
        let signature_key = credential.signature_key();
        let signed_message: TntMessage = tbs
            .sign(signature_key)
            .map_err(OpenMlsError::wrap("signing TntMessageTBS"))?;

        signed_message
            .tls_serialize_detached()
            .map_err(TlsCodecError::serialize("TntMessage"))
            .map_err(Into::into)
    }

    /// Shared function for all tnt message types, parameterized by message type and sender, because that's how the
    /// receiver counters are split.
    ///
    /// The additional complexity introduced by this split is worthwhile, because each message type may be delivered in
    /// a unique way. We don't want to assume that messages arrive in order across different message types. This is why
    /// we're just checking the counter of the same message type, which is enough for duplicate message detection.
    async fn message_is_duplicate(
        &self,
        group_epoch: u64,
        message_type: TntWireFormat,
        message_sender: LeafNodeIndex,
        message_counter: TntMessageCounter,
    ) -> Result<bool> {
        let database = self.database()?;
        let counter_pk = MessageRxCounterPkRef::new(self.id.as_ref().into(), message_sender.u32(), group_epoch);
        let existing_counter = message_type.current_rx_counter(database.as_ref(), counter_pk).await?;

        if u32::from(message_counter) > existing_counter {
            Ok(false)
        } else {
            Ok(true)
        }
    }

    fn persist_rx_message_counter(
        &self,
        group_epoch: u64,
        message_type: TntWireFormat,
        message_sender: LeafNodeIndex,
        message_counter: TntMessageCounter,
    ) -> Result<()> {
        let tx = self
            .tx_context
            .inner()
            .map_err(RecursiveError::transaction("getting inner context"))?;
        let tx = tx.transaction();
        let conversation_id = self.id().into();

        message_type.persist_rx_message_counter(group_epoch, message_sender, message_counter, tx, conversation_id)?;
        Ok(())
    }

    /// The final step after decrypting a tnt message: extract the sender client id and format as [DecryptedBytes].
    async fn extract_sender_id(&self, sender: &Member, plaintext: Vec<u8>) -> Result<DecryptedBytes> {
        let mls_provider = self.mls_provider().await?;
        let sender_credential_with_key = CredentialWithKey {
            credential: sender.credential.clone(),
            signature_key: sender.signature_key.clone().into(),
        };
        let pki_env = mls_provider.authentication_service().pki_env().await;
        let identity = sender_credential_with_key
            .extract_identity(self.cipher_suite().await.signature_algorithm(), pki_env.as_deref())
            .await
            .map_err(RecursiveError::mls_credential("extracting identity"))?;
        let sender_client_id = credential_client_id(&sender.credential)
            .map_err(RecursiveError::mls_credential("reading a member's identity"))?
            .as_slice()
            .try_into()
            .map_err(RecursiveError::mls_client("client id from credential"))?;
        let decrypted_bytes = DecryptedBytes {
            plaintext,
            sender_client_id,
            identity,
        };
        Ok(decrypted_bytes)
    }
}

/// Used for plaintext padding before encrypting tnt messages.
fn tls_serialize_padded(message: &[u8]) -> Result<Vec<u8>, tls_codec::Error> {
    // VLBytes includes a length prefix, so whoever decrypts the ciphertext will know the payload length.
    let mut payload = VLBytes::from(message).tls_serialize_detached()?;
    payload.resize(payload.len().next_multiple_of(PADDING_SIZE), 0);
    Ok(payload)
}

#[cfg(test)]
mod tests {
    use core_crypto_keystore::{entities::PersistedMlsGroup, traits::FetchFromDatabase as _};

    use crate::{
        RejectionReason,
        mls::conversation::{Conversation, ConversationMut, config::MAX_FUTURE_EPOCHS},
        test_utils::*,
    };

    #[apply(all_cred_cipher)]
    async fn tnt_message_too_far_in_the_future_is_rejected(case: TestContext) {
        let [alice, bob] = case.sessions().await;
        let conversation = case.create_conversation([&alice, &bob]).await;

        // Alice commits twice without Bob hearing of it, so she is two epochs ahead of him.
        let conversation = conversation.update().await.finish().update().await.finish();
        let message_epoch = conversation.guard().await.epoch().await;
        let group_epoch = conversation.guard_of(&bob).await.epoch().await;
        assert!(
            message_epoch > group_epoch + MAX_FUTURE_EPOCHS,
            "the test is only meaningful if the message is beyond the epochs we buffer"
        );

        let encrypted = conversation
            .guard()
            .await
            .encrypt_transient(b"too soon".to_vec())
            .await
            .unwrap();
        let reason = conversation
            .guard_of(&bob)
            .await
            .decrypt_message(&encrypted)
            .await
            .unwrap()
            .into_single_rejected();
        let RejectionReason::UnbufferedFarFutureMessage {
            message_epoch: reported_message_epoch,
            group_epoch: reported_group_epoch,
        } = reason
        else {
            panic!("a TNT message beyond the epochs we buffer must be rejected, got {reason:?}");
        };
        assert_eq!(
            reported_message_epoch, message_epoch,
            "the rejection must report the message's epoch"
        );
        assert_eq!(
            reported_group_epoch, group_epoch,
            "the rejection must report the group's epoch"
        );
        assert_eq!(
            bob.transaction.count_entities().await.pending_messages,
            0,
            "a rejected message must not be buffered"
        );
    }

    #[apply(all_cred_cipher)]
    async fn unrelated_mutation_after_reload_preserves_tnt_counter(case: TestContext) {
        let [mut alice, bob] = case.sessions().await;

        let (conversation_id, epoch) = {
            let conversation = case.create_conversation([&alice, &bob]).await;

            // Encrypt a transient message, bumping the tx counter to 1.
            let first = conversation
                .guard()
                .await
                .encrypt_transient(b"first".to_vec())
                .await
                .unwrap();
            conversation.guard_of(&bob).await.decrypt_message(&first).await.unwrap();
            (conversation.id().to_owned(), conversation.guard().await.epoch().await)
        };
        alice.commit_transaction().await;

        // load the session and mutate its group by sending a normal message
        let session = alice.session().await;
        session.conversation_cache.lock().await.clear();
        let loaded = Conversation::load(&session, conversation_id.as_ref())
            .await
            .unwrap()
            .unwrap();

        let second = {
            let loaded = session.conversation_cache.lock().await.insert(loaded);
            let mut loaded = ConversationMut::new(loaded, alice.transaction.clone());
            loaded.encrypt_message(b"ordinary MLS message").await.unwrap();
            assert_eq!(loaded.epoch().await, epoch);

            let counter = alice
                .database()
                .get_borrowed::<PersistedMlsGroup>(conversation_id.keystore())
                .await
                .unwrap()
                .unwrap()
                .tnt_tx_counter;
            assert_eq!(
                counter, 1,
                "persisting unrelated group state must preserve the stored TNT counter"
            );

            loaded.encrypt_transient(b"second".to_vec()).await.unwrap()
        };
        alice.commit_transaction().await;

        let counter = alice
            .database()
            .get_borrowed::<PersistedMlsGroup>(conversation_id.keystore())
            .await
            .unwrap()
            .unwrap()
            .tnt_tx_counter;
        assert_eq!(
            counter, 2,
            "the next transient message must advance the persisted counter"
        );

        let second = bob
            .transaction
            .conversation(&conversation_id)
            .await
            .unwrap()
            .decrypt_message(second)
            .await
            .unwrap();
        assert_eq!(
            second.into_single_decrypted().into_transient().unwrap().plaintext,
            b"second"
        );
    }

    #[apply(all_cred_cipher)]
    async fn epoch_change_resets_tnt_counter_after_reload(case: TestContext) {
        let [mut alice, bob] = case.sessions().await;
        let conversation = case.create_conversation([&alice, &bob]).await;
        let id = conversation.id().clone();
        let epoch = conversation.guard().await.epoch().await;

        for message in [b"first", b"other"] {
            let encrypted = conversation
                .guard()
                .await
                .encrypt_transient(message.to_vec())
                .await
                .unwrap();
            conversation
                .guard_of(&bob)
                .await
                .decrypt_message(encrypted)
                .await
                .unwrap();
        }
        drop(conversation);
        alice.commit_transaction().await;
        alice.pretend_crash().await;

        let conversation = TestConversation::new_from_existing(&case, id.clone(), vec![&alice, &bob]).await;
        let conversation = conversation.update_notify().await;
        assert_eq!(conversation.guard().await.epoch().await, epoch + 1);
        let counter = alice
            .database()
            .get_borrowed::<PersistedMlsGroup>(id.keystore())
            .await
            .unwrap()
            .unwrap()
            .tnt_tx_counter;
        assert_eq!(
            counter, 0,
            "advancing the epoch must reset the counter, even before it is loaded"
        );

        let encrypted = conversation
            .guard()
            .await
            .encrypt_transient(b"new epoch".to_vec())
            .await
            .unwrap();
        let decrypted = conversation
            .guard_of(&bob)
            .await
            .decrypt_message(encrypted)
            .await
            .unwrap();
        assert_eq!(
            decrypted.into_single_decrypted().into_transient().unwrap().plaintext,
            b"new epoch"
        );
        let counter = alice
            .database()
            .get_borrowed::<PersistedMlsGroup>(id.keystore())
            .await
            .unwrap()
            .unwrap()
            .tnt_tx_counter;
        assert_eq!(counter, 1);
    }
}
