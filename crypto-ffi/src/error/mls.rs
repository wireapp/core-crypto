use core_crypto::InnermostErrorMessage as _;

/// Errors produced by the MLS layer.
#[derive(Debug, thiserror::Error, uniffi::Error)]
#[expect(missing_docs)] // error variants are self-describing
pub enum MlsError {
    /// The byte vector included in this error variant is the raw conversation id.
    ///
    /// We cannot provide a proper `ConversationId` instance because of a uniffi bug:
    /// <https://github.com/mozilla/uniffi-rs/issues/2409>.
    #[error("Conversation already exists")]
    ConversationAlreadyExists { conversation_id: Vec<u8> },
    /// A Welcome message references a KeyPackage that has already been deleted locally.
    ///
    /// This happens when the distribution service cannot flag KeyPackages as claimed. A client
    /// requests its old KeyPackages to be deleted, but one has already been claimed by another client
    /// to create a Welcome. The only solution is for the recipient to join the group with an external
    /// commit instead.
    #[error(
        "Although this Welcome seems valid, the local KeyPackage it references has already been deleted locally. Join this group with an external commit"
    )]
    OrphanWelcome,
    /// A Welcome message is for the successor of a conversation, but the commit reinitializing that conversation
    /// hasn't been processed yet.
    ///
    /// The byte vector is the raw ID of the conversation being reinitialized. Decrypt its pending messages, then
    /// process the Welcome again.
    #[error("The welcome is for the successor of a conversation which hasn't been reinitialized yet")]
    PredecessorNotReinitialized { predecessor_id: Vec<u8> },
    #[error("Message rejected by the delivery service. Reason: {reason}")]
    MessageRejected { reason: String },
    #[error("One or several of your own credentials are invalid/revoked")]
    InvalidCredentials { reason: String },
    #[error("{msg}")]
    Other { msg: String },
}

impl From<core_crypto::OpenMlsError> for MlsError {
    #[inline]
    fn from(e: core_crypto::OpenMlsError) -> Self {
        Self::Other {
            msg: e.innermost_error_message(),
        }
    }
}
