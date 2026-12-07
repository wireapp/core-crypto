use crate::{
    CryptoKeystoreResult, Transactionlike,
    ancillary::{ConversationId, ConversationIdRef, helpers},
    traits::{BorrowPrimaryKey, Entity, EntityDatabaseMutation, EntityDeleteBorrowed, EntityGetBorrowed, PrimaryKey},
};

/// The ReInit proposal a conversation committed to.
#[derive(core_crypto_macros::Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ReInitProposal {
    pub conversation_id: ConversationId,
    /// The TLS-serialized proposal.
    pub proposal: Vec<u8>,
}

impl ReInitProposal {
    fn from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            conversation_id: row.get("conversation_id")?,
            proposal: row.get("proposal")?,
        })
    }
}

impl PrimaryKey for ReInitProposal {
    type PrimaryKey = ConversationId;

    fn primary_key(&self) -> Self::PrimaryKey {
        self.conversation_id.clone()
    }
}

impl BorrowPrimaryKey for ReInitProposal {
    type BorrowedPrimaryKey<'a> = &'a ConversationIdRef;

    fn borrow_primary_key(&self) -> Self::BorrowedPrimaryKey<'_> {
        self.conversation_id.as_ref()
    }
}

impl Entity for ReInitProposal {
    const TABLE_NAME: &'static str = "reinit_proposals";

    fn get(conn: &rusqlite::Connection, key: &ConversationId) -> CryptoKeystoreResult<Option<Self>> {
        helpers::get_helper(conn, "conversation_id", key, Self::from_row)
    }

    fn count(conn: &rusqlite::Connection) -> CryptoKeystoreResult<u32> {
        helpers::count_helper::<Self>(conn)
    }

    fn load_all(conn: &rusqlite::Connection) -> CryptoKeystoreResult<Vec<Self>> {
        helpers::load_all_helper(conn, Self::from_row)
    }
}

impl EntityGetBorrowed for ReInitProposal {
    fn get_borrowed(conn: &rusqlite::Connection, key: &ConversationIdRef) -> CryptoKeystoreResult<Option<Self>> {
        helpers::get_helper(conn, "conversation_id", key, Self::from_row)
    }
}

impl EntityDatabaseMutation for ReInitProposal {
    fn save<'a, Tx>(&self, tx: &'a Tx) -> CryptoKeystoreResult<()>
    where
        &'a Tx: Into<Transactionlike<'a>>,
    {
        let conn = tx.into().conn()?;
        let mut stmt = conn.prepare_cached(
            "INSERT INTO reinit_proposals (conversation_id, proposal) VALUES (:conversation_id, :proposal)
             ON CONFLICT (conversation_id) DO UPDATE SET proposal = excluded.proposal",
        )?;
        stmt.execute(rusqlite::named_params! {
            ":conversation_id": self.conversation_id,
            ":proposal": self.proposal,
        })?;
        Ok(())
    }

    fn delete<'a, Tx>(tx: &'a Tx, id: &ConversationId) -> CryptoKeystoreResult<bool>
    where
        &'a Tx: Into<Transactionlike<'a>>,
    {
        helpers::delete_helper::<Self, _>(tx, "conversation_id", id)
    }
}

impl EntityDeleteBorrowed for ReInitProposal {
    fn delete_borrowed<'a, Tx>(tx: &'a Tx, id: &ConversationIdRef) -> CryptoKeystoreResult<bool>
    where
        &'a Tx: Into<Transactionlike<'a>>,
    {
        helpers::delete_helper::<Self, _>(tx, "conversation_id", id)
    }
}
