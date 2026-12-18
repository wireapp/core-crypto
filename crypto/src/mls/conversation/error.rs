//! MLS conversation errors

// We allow missing documentation in the error module because the types are generally self-descriptive.
#![expect(missing_docs)]

use crate::ClientId;

pub type Result<T, E = Error> = core::result::Result<T, E>;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("Member with id {_0} doesn't exist")]
    MemberNotFound(ClientId),
    #[error(
        "The tnt message counter has overflowed. You sent 2^32 targeted or transient messages in this epoch. Increment
        the epoch and try again."
    )]
    TntMessageCounterOverflow,
    /// Message rejected by the delivery service
    #[error("Message rejected by the delivery service. Reason: {reason}")]
    MessageRejected {
        /// Why was the message rejected by the delivery service?
        reason: String,
    },
    #[error("MLS Client was not initialized the right way")]
    IdentityInitializationError,
    #[error("MLS group is in an invalid state: {0}")]
    MlsGroupInvalidState(&'static str),
    #[error("MLS message is in an invalid state: {0}")]
    MlsMessageInvalidState(&'static str),
    #[error("The group lacks an ExternalSender extension whereas it should have at least one")]
    MissingExternalSenderExtension,
    #[error("unexpectedly failed to retrieve group info")]
    MissingGroupInfo,
    #[error("Couldn't find pending commit")]
    PendingCommitNotFound,
    #[error("caller error: {0}")]
    CallerError(&'static str),
    /// This happens when the DS cannot flag KeyPackages as claimed or not. In this scenario, a client
    /// requests their old KeyPackages to be deleted but one has already been claimed by another client to create a
    /// Welcome. In that case the only solution is that the client receiving such a Welcome tries to join the group
    /// with an External Commit instead
    #[error(
        "Although this Welcome seems valid, the local KeyPackage it references has already been deleted locally. Join this group with an external commit"
    )]
    OrphanWelcome,
    #[error("Operation couldn't be performed due to duplicate signature for clients: {affected_clients:?}")]
    DuplicateSignature {
        affected_clients: Vec<(crate::ClientId, crate::ClientId)>,
    },
    #[error("this conversation has been invalidated due to its `Session` reference dropping")]
    SessionDropped,
    #[error(transparent)]
    Tls(#[from] crate::TlsCodecError),
    #[error(transparent)]
    OpenMls(#[from] crate::OpenMlsError),
    #[error(transparent)]
    Keystore(#[from] crate::KeystoreError),
    #[error(transparent)]
    Recursive(#[from] crate::RecursiveError),
}

impl Error {
    /// Whether the delivery service rejected the message, according to this error or any of its sources.
    ///
    /// Any other transport error leaves open whether the delivery service accepted the message.
    pub(crate) fn was_rejected_by_ds(mut err: &(dyn std::error::Error + 'static)) -> bool {
        loop {
            if matches!(err.downcast_ref(), Some(Self::MessageRejected { .. })) {
                return true;
            }
            match err.source() {
                Some(inner) => err = inner,
                None => return false,
            }
        }
    }
}
