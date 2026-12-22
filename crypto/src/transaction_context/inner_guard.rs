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
    use core::time::Duration;

    use smol::future::{or, poll_once};

    use crate::{CoreCrypto, Database};

    /// Nesting [`TransactionContext::inner`] must not deadlock against
    /// [`TransactionContext::take_inner`].
    ///
    /// `async_lock::RwLock` is write-preferring: the write future sets its writer bit while the
    /// existing readers are still live, and new readers park as soon as that bit is set. So a task
    /// which holds an [`InnerGuard`] across an await point and then re-enters `inner()` cannot get
    /// the second guard once another task has asked for the write lock in between — and that writer
    /// is itself waiting for the first guard to drop.
    ///
    /// Real code has this shape: `remove_credential` holds a guard across
    /// `remove_key_packages_for`, which holds one across `remove_key_package`, which takes a third;
    /// `check_credentials` does the same across `clean_up_irrelevant_crls`. The writer is any
    /// concurrent `finish` or `abort` on a retained context.
    ///
    /// Whichever side wins, both must terminate: the nesting caller either gets its second guard or
    /// gets [`Error::InvalidTransactionContext`], and the writer either takes the inner or reports
    /// that it was already taken.
    #[macro_rules_attribute::apply(smol_macros::test)]
    async fn nested_inner_calls_with_take_inner_do_not_deadlock() {
        let core_crypto = CoreCrypto::new(Database::open_in_memory().unwrap());
        let context = core_crypto.new_transaction().await.unwrap();

        // The nesting caller: take a guard, await something, then take the guard again.
        let mut nested = Box::pin({
            let context = context.clone();
            async move {
                let _outer_guard = context.inner().expect("outer guard is valid");
                smol::future::yield_now().await;
                context.inner().map(|_| ())
            }
        });

        // The writer: `finish`/`abort` from a retained context or a callback-spawned task.
        let mut taker = Box::pin({
            let context = context.clone();
            async move { context.take_inner().await.map(|_| ()) }
        });

        // Force the interleaving: the nesting caller parks holding the outer guard, then the writer
        // parks behind it, setting the writer bit.
        assert!(
            poll_once(nested.as_mut()).await.is_none(),
            "the nesting caller should suspend while holding the outer guard"
        );
        assert!(
            poll_once(taker.as_mut()).await.is_none(),
            "the writer should park behind the outer guard"
        );

        // Now let both of them run. Each must reach some conclusion, successful or not.
        let timed_out = or(
            async {
                let _ = futures_util::future::join(nested, taker).await;
                false
            },
            async {
                smol::Timer::after(Duration::from_secs(1)).await;
                true
            },
        )
        .await;

        assert!(
            !timed_out,
            "nesting `inner()` deadlocked against a concurrent `take_inner()`"
        );
    }
}
