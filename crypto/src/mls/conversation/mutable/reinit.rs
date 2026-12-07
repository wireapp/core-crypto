//! Bookkeeping for reinitializing a conversation (RFC 9420 §11.2).
//!
//! Merging a commit with a ReInit proposal suspends the group until its successor exists. openmls needs it again to
//! create or join the successor, so we store it next to the conversation.

use core_crypto_keystore::{entities::StoredReInitProposal, traits::EntityDatabaseMutation as _};
use openmls::prelude::ReInitProposal;
use tls_codec::Serialize as _;

use super::{ConversationMut, Result};
use crate::{KeystoreError, RecursiveError, TlsCodecError};

impl ConversationMut {
    /// Store the ReInit proposal this conversation committed to.
    pub(super) fn store_reinit_proposal(&self, proposal: &ReInitProposal) -> Result<()> {
        let proposal = proposal
            .tls_serialize_detached()
            .map_err(TlsCodecError::serialize("reinit proposal"))?;
        let inner = self
            .tx_context
            .inner()
            .map_err(RecursiveError::context("getting tx context to store reinit proposal"))?;
        StoredReInitProposal {
            conversation_id: self.id.as_ref().into(),
            proposal,
        }
        .save(inner.transaction())
        .map_err(KeystoreError::wrap("storing reinit proposal"))?;
        Ok(())
    }
}
