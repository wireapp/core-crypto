use std::sync::Arc;

use event_listener::Event;

use crate::transaction_context::{Error, Result, TransactionContext, TransactionContextInner};

/// Marks an operation as running for as long as it exists.
#[derive(Debug, derive_more::Deref)]
pub(crate) struct InnerGuard {
    // Fields are dropped in declaration order, and whoever gets notified expects this one to be gone.
    #[deref(forward)]
    inner: Arc<TransactionContextInner>,
    _notify: NotifyOnDrop,
}

#[derive(Debug)]
struct NotifyOnDrop(Arc<Event>);

impl Drop for NotifyOnDrop {
    fn drop(&mut self) {
        self.0.notify(usize::MAX);
    }
}

impl TransactionContext {
    /// Get a guard which derefs to [`TransactionContextInner`], or produce an appropriate error.
    ///
    /// This may be held across await points. Finishing the transaction waits for it, aborting doesn't.
    pub(crate) fn inner(&self) -> Result<InnerGuard> {
        let inner = self.inner.read().clone().ok_or(Error::InvalidTransactionContext)?;
        Ok(InnerGuard {
            inner,
            _notify: NotifyOnDrop(self.operation_ended.clone()),
        })
    }

    /// Take the [`TransactionContextInner`] from self, leaving it in an invalid state.
    ///
    /// Operations which are still running keep it alive, but can't get to it again.
    pub(super) fn take_inner(&self) -> Result<Arc<TransactionContextInner>> {
        self.inner.write().take().ok_or(Error::InvalidTransactionContext)
    }

    /// Like [`Self::take_inner`], but wait until no operation is running.
    ///
    /// Until then the context stays valid, because running operations may need it again to complete.
    pub(super) async fn take_unused_inner(&self) -> Result<Arc<TransactionContextInner>> {
        loop {
            // start listening before checking, so we can't miss the last operation ending in between
            let operation_ended = self.operation_ended.listen();
            {
                let mut guard = self.inner.write();
                let inner = guard.take().ok_or(Error::InvalidTransactionContext)?;
                // While we hold the lock, nobody can clone this through `Self::inner`, and `InnerGuard` never does.
                if Arc::strong_count(&inner) == 1 {
                    return Ok(inner);
                }
                *guard = Some(inner);
            }
            operation_ended.await;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use core_crypto_keystore::{entities::ConsumerData, traits::FetchFromDatabase as _};
    use smol::future::{poll_once, yield_now};

    use crate::{
        CommitBundle, CoreCrypto, Database, HistorySecret, MlsTransport, TransportData, test_utils::*,
        transaction_context::Error,
    };

    /// The operation has to be able to complete in the meantime, or we'd commit only a part of it.
    #[macro_rules_attribute::apply(smol_macros::test)]
    async fn finish_waits_for_a_running_operation() {
        let database = Database::open_in_memory().unwrap();
        let core_crypto = CoreCrypto::new(database.clone());
        let context = core_crypto.new_transaction().await.unwrap();

        let operation = context.inner().unwrap();
        let mut finish = Box::pin(context.finish());
        assert!(poll_once(&mut finish).await.is_none());

        context.set_data(b"some data".to_vec()).unwrap();
        assert!(poll_once(&mut finish).await.is_none());

        drop(operation);
        finish.await.unwrap();
        assert!(database.exists::<ConsumerData>().await.unwrap());
    }

    /// Accepts every commit, but not right away.
    #[derive(Debug)]
    struct SlowTransport;

    #[cfg_attr(target_os = "unknown", async_trait::async_trait(?Send))]
    #[cfg_attr(not(target_os = "unknown"), async_trait::async_trait)]
    impl MlsTransport for SlowTransport {
        async fn send_commit_bundle(&self, _commit_bundle: CommitBundle) -> crate::Result<()> {
            yield_now().await;
            Ok(())
        }

        async fn prepare_for_transport(&self, _secret: &HistorySecret) -> crate::Result<TransportData> {
            unreachable!("this test transport only sends commits")
        }
    }

    #[cfg_attr(target_os = "unknown", async_trait::async_trait(?Send))]
    #[cfg_attr(not(target_os = "unknown"), async_trait::async_trait)]
    impl MlsTransportTestExt for SlowTransport {
        async fn latest_commit_bundle(&self) -> CommitBundle {
            unreachable!("this test transport doesn't store commits")
        }
    }

    /// Without waiting, we'd persist the pending commit, but never merge it.
    #[macro_rules_attribute::apply(smol_macros::test)]
    async fn finish_waits_while_a_commit_is_being_sent() {
        let case = TestContext::default();
        let [mut alice] = case.sessions().await;
        let id = case.create_conversation([&alice]).await.id().clone();
        alice.commit_transaction().await;
        alice.replace_transport(Arc::new(SlowTransport)).await;

        let mut update = Box::pin(async {
            let mut conversation = alice.transaction.conversation(&id).await.unwrap();
            conversation.update_key_material().await
        });
        assert!(poll_once(&mut update).await.is_none());

        let mut finish = Box::pin(alice.transaction.finish());
        assert!(poll_once(&mut finish).await.is_none());

        update.await.unwrap();
        finish.await.unwrap();

        // don't let the cache hide what was persisted
        alice.session().await.conversation_cache.lock().await.clear();
        let transaction = alice.core_crypto().new_transaction().await.unwrap();
        let conversation = transaction.conversation(&id).await.unwrap();
        assert_eq!(conversation.epoch().await, 1);
        assert!(conversation.group().await.pending_commit().is_none());
    }

    #[macro_rules_attribute::apply(smol_macros::test)]
    async fn abort_does_not_wait_for_a_running_operation() {
        let database = Database::open_in_memory().unwrap();
        let core_crypto = CoreCrypto::new(database.clone());
        let context = core_crypto.new_transaction().await.unwrap();
        context.set_data(b"some data".to_vec()).unwrap();

        let operation = context.inner().unwrap();
        context.abort().await.unwrap();

        // the operation can neither carry on nor keep the next transaction from starting
        assert!(operation.transaction.get_unique::<ConsumerData>().await.is_err());
        assert!(matches!(
            context.inner().map(|_| ()),
            Err(Error::InvalidTransactionContext)
        ));
        assert!(!database.exists::<ConsumerData>().await.unwrap());
        core_crypto.new_transaction().await.unwrap();
    }
}
