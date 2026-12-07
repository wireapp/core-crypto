use crate::{CipherSuite, ClientId, ConversationId, TlsCodecError, WireIdentity};

/// Decrypted Bytes
#[derive(Debug)]
pub struct DecryptedBytes {
    /// Decrypted content
    pub plaintext: Vec<u8>,
    /// The sender's [ClientId].
    pub sender_client_id: ClientId,
    /// Identity claims present in the sender credential
    pub identity: WireIdentity,
}

/// The data relevant after a Proposal was processed.
#[derive(Debug)]
pub struct Proposal {
    /// Delay time in seconds to feed caller timer for committing
    pub delay: Option<u64>,
    /// Identity claims present in the sender credential
    pub identity: WireIdentity,
}

/// The data relevant after a Commit was processed.
#[derive(Debug)]
pub struct Commit {
    /// Is the conversation still active after receiving this commit, i.e., has the user been removed from the group
    pub is_active: bool,
    /// Identity claims present in the sender credential
    pub identity: WireIdentity,
}

/// The data relevant after a commit reinitializing the conversation was processed.
///
/// The conversation is suspended: it can't be used any more, and waits for its successor. Join the successor when its
/// welcome arrives. If you committed the reinit, create the successor instead.
#[derive(Debug)]
pub struct ReInit {
    /// The id of the conversation that committed to reinit.
    pub old_conversation_id: ConversationId,
    /// The id of the conversation's successor.
    pub new_conversation_id: ConversationId,
    /// The cipher suite of the conversation's successor.
    pub cipher_suite: CipherSuite,
    /// Identity claims present in the sender credential
    pub identity: WireIdentity,
}

/// Represents the items a consumer might require after decrypting a message.
#[derive(Debug, enum_as_inner::EnumAsInner)]
pub enum DecryptedMessage {
    /// The decrypted message is an MLS application message.
    ApplicationMessage(DecryptedBytes),
    /// The decrypted message is a commit.
    Commit(Commit),
    /// The decrypted message is a commit which reinitializes the conversation.
    ReInit(ReInit),
    /// The decrypted message is a proposal.
    Proposal(Proposal),
    /// The decrypted message is a transient message.
    Transient(DecryptedBytes),
    /// The decrypted message is a transient targeted message.
    TransientTargeted(DecryptedBytes),
    /// The decrypted message is a persisted targeted message.
    PersistedTargeted(DecryptedBytes),
}

impl DecryptedMessage {
    /// Identity claims present in the sender credential
    pub fn identity(&self) -> &WireIdentity {
        match self {
            DecryptedMessage::ApplicationMessage(decrypted_bytes)
            | DecryptedMessage::Transient(decrypted_bytes)
            | DecryptedMessage::TransientTargeted(decrypted_bytes)
            | DecryptedMessage::PersistedTargeted(decrypted_bytes) => &decrypted_bytes.identity,
            DecryptedMessage::Commit(commit) => &commit.identity,
            DecryptedMessage::ReInit(reinit) => &reinit.identity,
            DecryptedMessage::Proposal(proposal) => &proposal.identity,
        }
    }
}

/// A reason why processing this message had to be deferred.
#[derive(Debug)]
pub enum DeferralReason {
    /// Message comes from a future epoch and can be processed once we arrive in that epoch
    FutureEpoch {
        /// The epoch at which this message should become decryptable.
        epoch: u64,
    },
    /// Message attempts to commit a proposal by reference, but we have not yet received the referenced proposal
    MissingProposal,
    /// Message was delivered for a pending group which we haven't fully joined yet.
    PendingJoin,
}

/// A reason why this message could not be decrypted.
#[derive(Debug, derive_more::From)]
pub enum RejectionReason {
    /// This message has already been processed, or replays a message which has.
    DuplicateMessage,
    /// This message self-identified as sent by our own leaf; OpenMLS skipped content decryption and signature
    /// verification.
    OwnPrivateMessage,
    /// This commit is for an epoch which this conversation has already moved past.
    StaleCommit,
    /// This proposal is for an epoch which this conversation has already moved past.
    StaleProposal,
    /// Either this message is from an epoch whose secrets are no longer available,
    /// or the current epoch but the sender generation has fallen out of the receive window
    /// due to out-of-order delivery.
    ///
    /// This includes transient messages from any epoch older than the current one.
    #[from(skip)]
    MessageEpochTooOld {
        /// Epoch of the message
        message_epoch: u64,
        /// Epoch of the group
        group_epoch: u64,
    },
    /// Either this message is from an epoch too far in the future to buffer,
    /// or the current epoch but the sender generation exceeds the ratchet's forward limit.
    #[from(skip)]
    UnbufferedFarFutureMessage {
        /// Epoch of the message
        message_epoch: u64,
        /// Epoch of the group
        group_epoch: u64,
    },
    /// This message's ciphertext failed authentication, so it could not be decrypted.
    ///
    /// The ciphertext may have been corrupted or tampered with, or encrypted with keys we don't have.
    /// Authenticated encryption deliberately doesn't distinguish between these.
    InvalidAuthentication,
    /// This message could not be deserialized.
    Unparseable(TlsCodecError),
    /// This message is valid MLS, but not a public or private message, so it cannot be decrypted.
    ///
    /// For example, a welcome or a key package.
    InappropriateMessageBodyType,
    /// This message uses a protocol version we don't support.
    UnsupportedProtocolVersion,
    /// This message uses a wire format which the conversation's wire format policy doesn't allow,
    /// or an unencrypted application message.
    IncompatibleWireFormat,
    /// This message's signature doesn't match its sender's signature key.
    InvalidSignature,
    /// A credential this message brings into the conversation could not be read.
    #[from(skip)]
    MalformedCredential(crate::mls::credential::Error),
    /// The authentication service doesn't accept a credential this message brings into the conversation.
    #[from(skip)]
    UntrustedCredential(crate::mls::credential::Error),
    /// This message belongs to a different conversation.
    WrongGroupId,
    /// This message's sender is not a member of the conversation in the message's epoch.
    UnknownMember,
    /// This targeted message is addressed to a different member of the conversation.
    WrongRecipient,
    /// This public message's membership tag is missing or invalid.
    InvalidMembershipTag,
    /// This message comes from an external sender not authorized in this conversation.
    UnauthorizedExternalSender,
    /// This external proposal is of a type which external senders may not send.
    UnsupportedProposalType,
    /// This commit's confirmation tag doesn't match the one we computed.
    ///
    /// Either the commit is invalid, or our view of the conversation has diverged from the sender's.
    ConfirmationTagMismatch,
    /// An incoming commit from this client requires local pending commit state that is missing.
    ///
    /// This can happen, for example, if the pending commit was cleared or lost before the delivery service sent it
    /// back.
    OwnCommitWithoutPendingCommit,
    /// The incoming commit was authored by this client, but a different commit is still pending locally.
    ///
    /// This can happen in two cases:
    ///
    /// 1. OpenMLS staged the incoming commit. Merging that would discard the pending commit.
    /// 2. OpenMLS could not stage the incoming commit because its update path was encrypted for the other members.
    OwnCommitDoesNotMatchPending,
}

/// Outcome of attempting to decrypt a message.
#[derive(Debug, derive_more::From, derive_more::IsVariant)]
pub enum DecryptionOutcome {
    /// The message was successfully decrypted.
    Decrypted(DecryptedMessage),
    /// The message could not be processed yet, but is expected to be processable in the future.
    Deferred(DeferralReason),
    /// The message could not be processed.
    ///
    /// This is a stable condition; reattempts will produce the same rejection in the future.
    /// Even so, this message's rejection doesn't indicate a fundamental error and is no reason
    /// to abort the transaction.
    Rejected(RejectionReason),
}

/// A change in state due to this message being processed
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Effect {
    /// The message was just a message.
    None,
    /// The message was a proposal, which was stored.
    ProposalStored,
    /// The message was a commit, which advanced the epoch.
    EpochAdvanced {
        /// the new epoch value
        new_epoch: u64,
        /// whether we are still a member of this conversation after this commit
        is_active: bool,
    },
}
