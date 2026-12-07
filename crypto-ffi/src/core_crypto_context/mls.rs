use std::{fmt, sync::Arc, time::Duration};

use core_crypto::{ConversationConfiguration, PendingStatus};

use crate::{
    CipherSuite, ClientId, ConversationId, CoreCryptoContext, CoreCryptoError, CoreCryptoResult, Credential,
    CredentialRef, DecryptionOutcome, ExternalSender, KeyPackage, KeyPackageRef, MlsTransport,
    bytes_wrapper::bytes_wrapper, core_crypto::mls_transport::callback_shim,
};

bytes_wrapper!(
    /// A secret key derived from the group secret.
    ///
    /// This is intended to be used for AVS.
    #[derive(Debug, Clone, PartialEq, Eq, Hash)]
    #[uniffi::export(Eq, Hash, Display)]
    SecretKey infallibly wraps core_crypto::mls::conversation::SecretKey; copy_bytes
);
impl fmt::Display for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let hash = obfuscate::compute_hash(&self.0);
        let mut buffer = [0; 20];
        hex::encode_to_slice(hash, &mut buffer).expect("hash has constant length 10 therefore encodes to 20 bytes");
        // SAFETY: hex crate always produces valid utf-8
        let data = unsafe { str::from_utf8_unchecked(&buffer) };
        f.write_str(data)
    }
}

/// MLS Group Information
///
/// This is used when joining by external commit.
/// It can be found within the `GroupInfoBundle` within a `CommitBundle`.
//
// We can't use the `bytes_wrapper` macro here because it requires certain
// trait implementations for its implementation, and `VerifiableGroupInfo`
// does not and cannot implement these because despite the import path it is
// an OpenMLS type, not a CoreCrypto type.
//
// So we just reimplement it manually.
#[derive(Debug, Clone, uniffi::Object, derive_more::From, derive_more::Into)]
pub struct GroupInfo(pub(crate) core_crypto::VerifiableGroupInfo);

#[uniffi::export]
impl GroupInfo {
    /// Fallibly instantiate an instance from a TLS-serialized byte array.
    #[uniffi::constructor]
    pub fn new(bytes: Vec<u8>) -> CoreCryptoResult<Self> {
        use tls_codec::Deserialize as _;
        core_crypto::VerifiableGroupInfo::tls_deserialize(&mut bytes.as_slice())
            .map(GroupInfo)
            .map_err(CoreCryptoError::generic())
    }
}

bytes_wrapper!(
    /// A TLS-serialized Welcome message.
    ///
    /// This structure is defined in RFC 9420:
    /// <https://www.rfc-editor.org/rfc/rfc9420.html#joining-via-welcome-message>.
    #[derive(Debug, Clone)]
    Welcome fallibly wraps core_crypto::mls::conversation::WelcomeMessage
);

/// The policy to encrypt the targeted message with.
#[derive(Debug, Clone, Copy, uniffi::Enum)]
pub enum TargetedMessagePolicy {
    /// The delivery service won't persist this message: it is delivered only to members who are
    /// connected at the time, and dropped for everyone else.
    Transient,
    /// May be persisted and buffered by the delivery service, and so will also be delivered to,
    /// and processed by, members who are currently offline.
    Persisted,
}

impl From<TargetedMessagePolicy> for core_crypto::mls::conversation::TargetedMessagePolicy {
    fn from(value: TargetedMessagePolicy) -> Self {
        match value {
            TargetedMessagePolicy::Transient => core_crypto::mls::conversation::TargetedMessagePolicy::Transient,
            TargetedMessagePolicy::Persisted => core_crypto::mls::conversation::TargetedMessagePolicy::Persisted,
        }
    }
}

#[uniffi::export]
impl Welcome {
    /// TLS-serialize this message
    pub fn serialize(&self) -> CoreCryptoResult<Vec<u8>> {
        self.0.serialize().map_err(Into::into)
    }
}

#[uniffi::export]
impl CoreCryptoContext {
    /// Initializes the MLS client with the given client ID and message transport.
    ///
    /// In general this method should be called at most once per core-crypto instance.
    /// Calling it multiple times with the same parameters should silently succeed, but this is not
    /// a supported or tested mode of operation.
    /// Calling it multiple times with varying parameters might succeed, but this is not a supported or tested mode of
    /// operation.
    pub async fn mls_init(&self, client_id: &Arc<ClientId>, transport: Arc<dyn MlsTransport>) -> CoreCryptoResult<()> {
        #[cfg(feature = "cancellable-transactions")]
        let transport = callback_shim(transport, self.cancellation_slot.clone());
        #[cfg(not(feature = "cancellable-transactions"))]
        let transport = callback_shim(transport);
        self.inner
            .mls_init(client_id.as_ref().as_ref().to_owned(), transport)
            .await?;
        Ok(())
    }

    /// Returns the current MLS epoch of the given conversation.
    pub async fn conversation_epoch(&self, conversation_id: &ConversationId) -> CoreCryptoResult<u64> {
        let conversation = self.inner.conversation(conversation_id.as_ref()).await?;
        Ok(conversation.epoch().await)
    }

    /// Returns the cipher suite in use for the given conversation.
    pub async fn conversation_cipher_suite(&self, conversation_id: &ConversationId) -> CoreCryptoResult<CipherSuite> {
        let cs = self
            .inner
            .conversation(conversation_id.as_ref())
            .await?
            .cipher_suite()
            .await;
        Ok(CipherSuite::from(cs))
    }

    /// Get the credential ref for the given conversation.
    pub async fn conversation_credential(&self, conversation_id: &ConversationId) -> CoreCryptoResult<CredentialRef> {
        self.inner
            .conversation(conversation_id.as_ref())
            .await?
            .credential_ref()
            .await
            .map(Into::into)
            .map_err(Into::into)
    }

    /// Set the credential ref for the given conversation.
    pub async fn set_conversation_credential(
        &self,
        conversation_id: &ConversationId,
        credential_ref: Arc<CredentialRef>,
    ) -> CoreCryptoResult<()> {
        self.inner
            .conversation(conversation_id.as_ref())
            .await?
            .set_credential_by_ref(&credential_ref.0)
            .await
            .map_err(Into::into)
    }

    /// Returns true if a conversation with the given id exists in the local state.
    pub async fn conversation_exists(&self, conversation_id: &ConversationId) -> CoreCryptoResult<bool> {
        self.inner
            .conversation_exists(conversation_id.as_ref(), Some(PendingStatus::Operational))
            .await
            .map_err(Into::into)
    }

    /// Returns the client ids of all members of the given conversation.
    pub async fn get_client_ids(&self, conversation_id: &ConversationId) -> CoreCryptoResult<Vec<Arc<ClientId>>> {
        let conversation = self.inner.conversation(conversation_id.as_ref()).await?;
        let client_ids = conversation
            .get_client_ids()
            .await?
            .into_iter()
            .map(Into::into)
            .map(Arc::new)
            .collect();
        Ok(client_ids)
    }

    /// Derives and exports a secret of `key_length` bytes for the given conversation.
    ///
    /// The secret is derived from the MLS key schedule's exporter mechanism (RFC 9420 §8.5),
    /// which produces output bound to the current group state and epoch. The exported value
    /// changes whenever the epoch advances.
    pub async fn export_secret_key(
        &self,
        conversation_id: &ConversationId,
        key_length: u32,
    ) -> CoreCryptoResult<SecretKey> {
        let conversation = self.inner.conversation(conversation_id.as_ref()).await?;
        conversation
            .export_secret_key(key_length as usize)
            .await
            .map(Into::into)
            .map_err(Into::into)
    }

    /// Returns the serialized public key of the external sender for the given conversation.
    pub async fn get_external_sender(&self, conversation_id: &ConversationId) -> CoreCryptoResult<ExternalSender> {
        let conversation = self.inner.conversation(conversation_id.as_ref()).await?;
        conversation
            .get_external_sender()
            .await
            .map(Into::into)
            .map_err(Into::into)
    }

    /// Creates a new MLS group with the given conversation ID, using the specified credential.
    #[uniffi::method(default(external_sender = None))]
    pub async fn create_conversation(
        &self,
        conversation_id: &ConversationId,
        credential_ref: &CredentialRef,
        external_sender: Option<Arc<ExternalSender>>,
    ) -> CoreCryptoResult<()> {
        let lower_cfg = ConversationConfiguration {
            cipher_suite: credential_ref.cipher_suite().into(),
            external_senders: external_sender
                .into_iter()
                .map(|arc_external_sender| Arc::unwrap_or_clone(arc_external_sender).into())
                .collect(),
        };

        self.inner
            .new_conversation(conversation_id.as_ref(), &credential_ref.0, lower_cfg)
            .await?;
        Ok(())
    }

    /// Joins a conversation by processing an MLS Welcome message, returning the new conversation's ID.
    ///
    /// NOTE: Will retain the referenced key package in case of an error only if it was created in an earlier
    /// transaction.
    ///
    /// A welcome to the successor of a reinitialized conversation can only be processed after the commit which
    /// reinitialized it. Until then, this fails with `MlsError.PredecessorNotReinitialized`.
    pub async fn process_welcome_message(&self, welcome_message: Arc<Welcome>) -> CoreCryptoResult<ConversationId> {
        let result = self
            .inner
            .process_welcome_message(Arc::unwrap_or_clone(welcome_message).0)
            .await?
            .into();
        Ok(result)
    }

    /// Adds members to the conversation using their key packages, sending the resulting commit via the transport.
    pub async fn add_clients_to_conversation(
        &self,
        conversation_id: &ConversationId,
        key_packages: Vec<Arc<KeyPackage>>,
    ) -> CoreCryptoResult<()> {
        let keypackages = key_packages
            .into_iter()
            .map(std::sync::Arc::unwrap_or_clone)
            .map(Into::into)
            .collect();

        let mut conversation = self.inner.conversation(conversation_id.as_ref()).await?;
        conversation.add_members(keypackages).await.map_err(Into::into)
    }

    /// Removes the specified clients from the conversation, sending the resulting commit via the transport.
    pub async fn remove_clients_from_conversation(
        &self,
        conversation_id: &ConversationId,
        clients: Vec<Arc<ClientId>>,
    ) -> CoreCryptoResult<()> {
        let clients: Vec<&core_crypto::ClientIdRef> = clients.iter().map(|c| c.as_ref().as_ref()).collect();
        let mut conversation = self.inner.conversation(conversation_id.as_ref()).await?;
        conversation.remove_members(&clients).await.map_err(Into::into)
    }

    /// Updates this client's key material in the conversation by sending an update commit.
    pub async fn update_keying_material(&self, conversation_id: &ConversationId) -> CoreCryptoResult<()> {
        let mut conversation = self.inner.conversation(conversation_id.as_ref()).await?;
        conversation.update_key_material().await.map_err(Into::into)
    }

    /// Commits all pending proposals in the conversation, sending the resulting commit via the transport.
    pub async fn commit_pending_proposals(&self, conversation_id: &ConversationId) -> CoreCryptoResult<()> {
        let mut conversation = self.inner.conversation(conversation_id.as_ref()).await?;
        conversation.commit_pending_proposals().await.map_err(Into::into)
    }

    /// Reinitializes the conversation, for example to switch cipher suites, sending the resulting commit via the
    /// transport.
    ///
    /// This suspends the conversation: it can't be used any more, and waits for its successor, which gets the ID
    /// `new_conversation_id` and uses `cipher_suite`. Commit this transaction, then create the successor with
    /// `complete_conversation_reinit` in a new one.
    ///
    /// The successor keeps the conversation's external senders, so if there are any, `cipher_suite` must use the same
    /// signature scheme as the current cipher suite.
    pub async fn reinit_conversation(
        &self,
        conversation_id: &ConversationId,
        new_conversation_id: &ConversationId,
        cipher_suite: CipherSuite,
    ) -> CoreCryptoResult<()> {
        let mut conversation = self.inner.conversation(conversation_id.as_ref()).await?;
        conversation
            .reinit(new_conversation_id.0.clone(), cipher_suite.into())
            .await
            .map_err(Into::into)
    }

    /// Creates the successor of a conversation this client reinitialized, sending the resulting commit and welcome
    /// via the transport.
    ///
    /// Call this in a new transaction, once the transaction which called `reinit_conversation` has been committed.
    /// `credential_ref` and `key_packages` must be in the successor's cipher suite, with one key package for each
    /// client in the conversation other than this one.
    ///
    /// Once the successor exists, the old conversation is deleted. If this fails, the old conversation stays
    /// suspended, and this can be retried. Returns the successor's ID.
    pub async fn complete_conversation_reinit(
        &self,
        conversation_id: &ConversationId,
        credential_ref: &CredentialRef,
        key_packages: Vec<Arc<KeyPackage>>,
    ) -> CoreCryptoResult<ConversationId> {
        let key_packages = key_packages
            .into_iter()
            .map(Arc::unwrap_or_clone)
            .map(Into::into)
            .collect();

        let mut conversation = self.inner.conversation(conversation_id.as_ref()).await?;
        let new_conversation_id = conversation.complete_reinit(&credential_ref.0, key_packages).await?;
        Ok(new_conversation_id.into())
    }

    /// Destroys the local state of the given conversation; it can no longer be used locally after this call.
    pub async fn wipe_conversation(&self, conversation_id: &ConversationId) -> CoreCryptoResult<()> {
        let mut conversation = self
            .inner
            .conversation_regardless_of_pending_status(conversation_id.as_ref())
            .await?;
        conversation.wipe().await.map_err(Into::into)
    }

    /// Decrypts an MLS message received in the given conversation.
    ///
    /// ## Commit races
    ///
    /// A commit from another member supersedes any local pending commit and consumes the pending
    /// proposals it references. Our own commit, delivered back to us, is merged. Proposals and
    /// application messages leave local pending state untouched.
    ///
    /// ## Decryption produces a list of outcomes
    ///
    /// The first item in the returned list is always the outcome of decrypting the provided payload.
    /// This function will never return an empty list.
    ///
    /// Sometimes a decrypted message is not yet processable, but is expected to be processable
    /// later given an appropriate trigger. For example, a commit may be delivered for decryption
    /// before a proposal it references. In that case, the message is buffered for automatic
    /// inclusion in a later decryption and the `Deferred` outcome variant is returned, indicating
    /// what this message is waiting for.
    ///
    /// Sometimes a decrypted message is incorrect in some way which means it will never be processable.
    /// In that case, the `Rejected` outcome variant is returned, indicating what is wrong with the
    /// message. Rejected variants are not errors and will not cause transaction rollback.
    ///
    /// If the decrypted message produces an event causing previously-buffered messages to be decrypted,
    /// i.e. an out-of-order proposal arriving after a commit which was deferred, the outcomes of
    /// those messages' decryption are appended to the output list in processing order.
    ///
    /// If a commit ejects us from the group, no further messages are considered. This means that
    /// if we are ejected, the final message will always be a `Commit` variant with `isActive: false`.
    ///
    /// ## Error handling
    ///
    /// When decrypting buffered messages, we distinguish betwen infrastructural errors and other errors.
    /// Infrastructural errors are those which we would expect not to reappear if we re-attempted the decryption
    /// in a new, perfectly healthy environment.
    ///
    /// If decryption of a buffered message triggers an infrastructural
    /// error, that error is propagated so that the transaction is rolled back. Once the environment is healthy,
    /// reattempting can be expected to succeed.
    ///
    /// Non-infrastructural errors when decrypting buffered messages produce a log line, but they are not
    /// propagated, and the buffered message is dropped.
    ///
    /// All errors produced when decrypting the initial message are propagated, whether or not they are infrastructural.
    pub async fn decrypt_message(
        &self,
        conversation_id: &ConversationId,
        payload: Vec<u8>,
    ) -> CoreCryptoResult<Vec<DecryptionOutcome>> {
        self.inner
            .decrypt_message(conversation_id.as_ref(), &payload)
            .await
            .map(|messages| messages.into_iter().map(Into::into).collect())
            .map_err(Into::into)
    }

    /// Encrypts a plaintext message for all members of the given conversation.
    pub async fn encrypt_message(
        &self,
        conversation_id: &ConversationId,
        message: Vec<u8>,
    ) -> CoreCryptoResult<Vec<u8>> {
        let mut conversation = self.inner.conversation(conversation_id.as_ref()).await?;
        conversation.encrypt_message(message).await.map_err(Into::into)
    }

    /// Encrypts a transient plaintext message for all members of the given conversation.
    ///
    /// Any feature using a targeted, transient or transient targeted message MUST specify why the lower security
    /// guarantees (compared to MLS application messages) are acceptable and/or how they are mitigated.
    pub async fn encrypt_transient_message(
        &self,
        conversation_id: &ConversationId,
        message: Vec<u8>,
    ) -> CoreCryptoResult<Vec<u8>> {
        let mut conversation = self.inner.conversation(conversation_id.as_ref()).await?;
        conversation.encrypt_transient(message).await.map_err(Into::into)
    }

    /// Encrypts a plaintext message for one member of the given conversation.
    ///
    /// Any feature using a targeted, transient or transient targeted message MUST specify why the lower security
    /// guarantees (compared to MLS application messages) are acceptable and/or how they are mitigated.
    pub async fn encrypt_targeted_message(
        &self,
        conversation_id: &ConversationId,
        recipient: Arc<ClientId>,
        policy: TargetedMessagePolicy,
        message: Vec<u8>,
    ) -> CoreCryptoResult<Vec<u8>> {
        let mut conversation = self.inner.conversation(conversation_id.as_ref()).await?;
        conversation
            .encrypt_targeted(recipient.as_ref().as_ref(), policy.into(), message)
            .await
            .map_err(Into::into)
    }

    /// Joins an existing conversation by constructing an external commit from the given group info.
    pub async fn join_by_external_commit(
        &self,
        group_info: Arc<GroupInfo>,
        credential_ref: Arc<CredentialRef>,
    ) -> CoreCryptoResult<ConversationId> {
        let conversation_id = self
            .inner
            .join_by_external_commit(Arc::unwrap_or_clone(group_info).0, &credential_ref.0)
            .await?;
        Ok(conversation_id.into())
    }

    /// Enables history sharing for the given conversation.
    pub async fn enable_history_sharing(&self, conversation_id: &ConversationId) -> CoreCryptoResult<()> {
        let mut conversation = self.inner.conversation(conversation_id.as_ref()).await?;
        conversation.enable_history_sharing().await.map_err(Into::into)
    }

    /// Disables history sharing for the given conversation.
    pub async fn disable_history_sharing(&self, conversation_id: &ConversationId) -> CoreCryptoResult<()> {
        let mut conversation = self.inner.conversation(conversation_id.as_ref()).await?;
        conversation.disable_history_sharing().await.map_err(Into::into)
    }

    /// Adds a `Credential` to this client.
    pub async fn add_credential(&self, credential: Arc<Credential>) -> CoreCryptoResult<CredentialRef> {
        let credential = std::sync::Arc::unwrap_or_clone(credential);
        let credential_ref = self.inner.add_credential(credential.0).await?;
        Ok(credential_ref.into())
    }

    /// Removes a `Credential` from this client.
    pub async fn remove_credential(&self, credential_ref: &Arc<CredentialRef>) -> CoreCryptoResult<()> {
        let credential_ref = credential_ref.as_ref();
        self.inner.remove_credential(&credential_ref.0).await?;
        Ok(())
    }

    /// Check all X509 credentials for expiration and revocation
    ///
    /// This function must be called at least once every 24 hours. It is recommended to do this during an idle period,
    /// because in case x509 credentials are used, HTTP requests are done to fetch new certificate revocation lists.
    pub async fn check_credentials(&self) -> CoreCryptoResult<()> {
        self.inner.check_credentials().await.map_err(Into::into)
    }

    /// Generate a `KeyPackage` from the referenced credential.
    ///
    /// Makes no attempt to look up or prune existing keypackages.
    ///
    /// If `lifetime` is set, the keypackages will expire that span into the future.
    /// If it is unset, a default lifetime of approximately 3 months is used.
    #[uniffi::method(default(lifetime = None))]
    pub async fn generate_key_package(
        &self,
        credential_ref: &Arc<CredentialRef>,
        lifetime: Option<Duration>,
    ) -> CoreCryptoResult<Arc<KeyPackage>> {
        let credential_ref = &credential_ref.0;
        self.inner
            .generate_key_package(credential_ref, lifetime)
            .await
            .map(KeyPackage::coerce_arc)
            .map_err(Into::into)
    }

    /// Get a reference to each `KeyPackage` in the database.
    pub async fn get_key_packages(&self) -> CoreCryptoResult<Vec<Arc<KeyPackageRef>>> {
        self.inner
            .get_key_package_refs()
            .await
            .map(|kp_refs| kp_refs.into_iter().map(KeyPackageRef::coerce_arc).collect())
            .map_err(Into::into)
    }

    /// Remove a `KeyPackage` from the database.
    pub fn remove_key_package(&self, kp_ref: &Arc<KeyPackageRef>) -> CoreCryptoResult<()> {
        self.inner.remove_key_package(kp_ref.as_cc()).map_err(Into::into)
    }

    /// Remove all `KeyPackage`s associated with this credential ref.
    pub fn remove_key_packages_for(&self, credential_ref: &Arc<CredentialRef>) -> CoreCryptoResult<()> {
        self.inner
            .remove_key_packages_for(&credential_ref.0)
            .map_err(Into::into)
    }
}

#[cfg(all(test, not(target_os = "unknown")))]
mod tests {
    use std::sync::{Arc, OnceLock};

    use core_crypto::{
        CommitBundle, CoreCrypto, CoreCryptoTransportNotImplementedProvider, GroupInfoPayload, HistorySecret,
        MlsMessageBodyIn, MlsMessageIn, MlsTransport, TransportData, VerifiableGroupInfo,
    };
    use tls_codec::Deserialize as _;

    use super::{ConversationId, CoreCryptoContext, PendingStatus};

    #[derive(Debug, Default)]
    struct GroupInfoTransport(OnceLock<VerifiableGroupInfo>);

    #[async_trait::async_trait]
    impl MlsTransport for GroupInfoTransport {
        async fn send_commit_bundle(&self, bundle: CommitBundle) -> core_crypto::Result<()> {
            let GroupInfoPayload::Plaintext(bytes) = bundle.group_info.payload;
            let MlsMessageBodyIn::GroupInfo(group_info) = MlsMessageIn::tls_deserialize_exact(bytes).unwrap().extract()
            else {
                panic!("expected GroupInfo in the commit bundle");
            };
            self.0.set(group_info).unwrap();
            Ok(())
        }

        async fn prepare_for_transport(&self, _: &HistorySecret) -> core_crypto::Result<TransportData> {
            unreachable!("this test does not share history")
        }
    }

    #[macro_rules_attribute::apply(smol_macros::test)]
    async fn wipe_conversation_removes_a_pending_join() {
        let new_client = async |device_id, transport: Arc<dyn MlsTransport>| {
            let client = CoreCrypto::new(core_crypto::Database::open_in_memory().unwrap());
            let tx = client.new_transaction().await.unwrap();
            let id = core_crypto::ClientId::new(
                uuid::uuid!("00000000-0000-4000-8000-000000000000"),
                device_id,
                "example.com",
            );
            tx.mls_init(id.clone(), transport).await.unwrap();
            let credential = core_crypto::Credential::basic(Default::default(), id).unwrap();
            let credential = tx.add_credential(credential).await.unwrap();
            (client, tx, credential)
        };

        let id = ConversationId::new(b"pending join".to_vec());
        let transport = Arc::new(GroupInfoTransport::default());
        let (_, alice, alice_credential) = new_client(1, transport.clone()).await;
        alice
            .new_conversation(id.as_ref(), &alice_credential, Default::default())
            .await
            .unwrap();
        alice
            .conversation(id.as_ref())
            .await
            .unwrap()
            .update_key_material()
            .await
            .unwrap();
        let group_info = transport.0.get().unwrap().clone();

        // A transport failure leaves Bob's external join pending.
        let (bob, tx, bob_credential) =
            new_client(2, Arc::new(CoreCryptoTransportNotImplementedProvider::default())).await;
        tx.join_by_external_commit(group_info, &bob_credential)
            .await
            .unwrap_err();
        assert!(
            tx.conversation_exists(id.as_ref(), Some(PendingStatus::Pending))
                .await
                .unwrap()
        );

        let context = CoreCryptoContext {
            inner: Arc::new(tx),
            #[cfg(feature = "cancellable-transactions")]
            cancellation_slot: Default::default(),
        };
        context.wipe_conversation(&id).await.unwrap();
        context.finish().await.unwrap();

        let tx = bob.new_transaction().await.unwrap();
        assert!(!tx.conversation_exists(id.as_ref(), None).await.unwrap());
    }
}
