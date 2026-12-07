//! The MLS conversation cache keeps deserialised conversations in memory to
//! reduce DB / deserialisation latency.

use std::sync::Arc;

use core_crypto_keystore::{
    Transaction,
    entities::{PersistedMlsGroup, StoredReInitProposal},
    traits::{EntityDeleteBorrowed, FetchFromDatabase},
};
use schnellru::{ByLength, LruMap};

use super::conversation::{ConversationId, ConversationIdRef};
use crate::{
    ImmutableDatabase, KeystoreError, PendingStatus, RecursiveError, Result, Session, mls::conversation::Conversation,
};

/// LRU cache of live [`Conversation`]s, keyed by conversation id.
///
/// On a cache miss, [`Self::get_or_fetch`] loads the persisted MLS group state
/// from the keystore and deserialises it. Persisted-but-inactive groups are
/// treated as missing, unless a reinit suspended them.
///
/// **Rollback invariant:** because the cache outlives any single transaction,
/// [`Self::clear`] must be called when a transaction is rolled back. Otherwise,
/// in-memory state mutated during the aborted transaction would diverge from
/// the keystore.
pub(crate) struct ConversationCache {
    // `Arc<_>` is required here so that `ConversationMut` can
    // hold a handle that outlives any single cache lookup.
    entries: LruMap<ConversationId, Arc<Conversation>, ByLength>,
}

impl ConversationCache {
    /// Maximum number of conversations kept in memory before LRU eviction.
    const CAPACITY: u32 = 200;

    pub(crate) fn new() -> Self {
        Self {
            entries: LruMap::new(ByLength::new(Self::CAPACITY)),
        }
    }

    /// Returns the cached conversation if present; otherwise loads it from the keystore.
    ///
    /// `Ok(None)` means the conversation is neither cached nor persisted.
    /// Groups which are inactive (i.e. those from which this client has been removed)
    /// are treated as if they are missing and are not cached.
    pub(crate) async fn get_or_fetch(
        &mut self,
        id: &ConversationIdRef,
        transaction: &Transaction,
        session: &Arc<Session>,
    ) -> Result<Option<Arc<Conversation>>> {
        if let Some(entry) = self.entries.get(id) {
            return Ok(Some(entry.clone()));
        }

        let Some(conversation) = Conversation::load_including_pending(session, id)
            .await
            .map_err(RecursiveError::context("fetching persisted mls group from keystore"))?
        else {
            return Ok(None);
        };

        // A group suspended by a reinit is inactive too, but it's still needed to create or join its successor.
        if !conversation.group().await.is_active()
            && transaction
                .get_borrowed::<StoredReInitProposal>(id.keystore())
                .await
                .map_err(KeystoreError::wrap(
                    "finding the reinit proposal of an inactive conversation",
                ))?
                .is_none()
        {
            PersistedMlsGroup::delete_borrowed(transaction, id.keystore())
                .map_err(KeystoreError::wrap("deleting inactive conversation from keystore"))?;
            return Ok(None);
        }

        let key = conversation.id().to_owned();
        let handle = Arc::new(conversation);
        self.entries.insert(key, handle.clone());
        Ok(Some(handle))
    }

    /// Returns `true` when a conversation with the given ID exists in the cache or the database.
    ///
    /// Does not load the converation into the cache or change the order of the LRU cache.
    ///
    /// If `filter_pending` is set, only returns `true` if a conversation exists whose pending status
    /// matches the filter.
    pub(crate) async fn exists(
        &self,
        id: &ConversationIdRef,
        database: &ImmutableDatabase,
        filter_pending: Option<PendingStatus>,
    ) -> Result<bool> {
        if let Some(conversation) = self.entries.peek(id) {
            if let Some(filter) = filter_pending {
                return Ok(conversation.group().await.pending_status == filter);
            } else {
                return Ok(true);
            }
        }

        let Some(entry_is_pending) = database
            .get_borrowed::<PersistedMlsGroup>(id.keystore())
            .await
            .map(|maybe_entry| maybe_entry.map(|entry| PendingStatus::from_is_pending(entry.is_pending)))
            .map_err(KeystoreError::wrap("checking for existence of mls group"))?
        else {
            return Ok(false);
        };

        Ok(filter_pending.is_none_or(|filter| filter == entry_is_pending))
    }

    /// Inserts a freshly-created conversation and returns the cached handle.
    pub(crate) fn insert(&mut self, conversation: Conversation) -> Arc<Conversation> {
        let key = conversation.id().to_owned();
        let handle = Arc::new(conversation);
        self.entries.insert(key, handle.clone());
        handle
    }

    /// Removes an entry from the cache, if present.
    pub(crate) fn remove(&mut self, id: &ConversationIdRef) -> Option<Arc<Conversation>> {
        self.entries.remove(id)
    }

    /// Reload the given conversations from the database after a savepoint rollback.
    ///
    /// Cached ones are reloaded in place, ones no longer in the database are dropped, and uncached ones
    /// are skipped.
    pub(crate) async fn restore<'a>(&mut self, ids: impl IntoIterator<Item = &'a ConversationIdRef>) -> Result<()> {
        for id in ids {
            let Some(conversation) = self.entries.peek(id) else {
                continue;
            };
            let persisted = conversation
                .reload()
                .await
                .map_err(RecursiveError::context("reloading conversation from the database"))?;
            if !persisted {
                self.entries.remove(id);
            }
        }
        Ok(())
    }

    /// Empties the cache.
    ///
    /// Must be called on transaction rollback to avoid serving
    /// stale state that was mutated in-memory but never persisted.
    pub(crate) fn clear(&mut self) {
        self.entries.clear();
    }
}

impl std::fmt::Debug for ConversationCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MlsConversationCache")
            .field("len", &self.entries.len())
            .finish_non_exhaustive()
    }
}
