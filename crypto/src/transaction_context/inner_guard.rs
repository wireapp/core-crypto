use std::{ops::Deref, sync::Arc};

use crate::transaction_context::{Error, Result, TransactionContext, TransactionContextInner};

/// Marks an operation as in flight for as long as it exists.
#[derive(derive_more::Deref)]
struct InnerGuard(#[deref(forward)] Arc<TransactionContextInner>);

impl TransactionContext {
    /// Get a guard which derefs to [`TransactionContextInner`], or produce an appropriate error.
    ///
    /// This may be held across await points. It doesn't keep the transaction from ending, but it does keep
    /// it from being committed.
    pub(crate) fn inner(&self) -> Result<impl use<> + Deref<Target = TransactionContextInner>> {
        self.inner
            .read()
            .clone()
            .map(InnerGuard)
            .ok_or(Error::InvalidTransactionContext)
    }

    /// Take the [`TransactionContextInner`] from self, leaving it in an invalid state.
    ///
    /// Also returns whether an operation was in flight.
    pub(super) fn take_inner(&self) -> Result<(Arc<TransactionContextInner>, bool)> {
        let mut guard = self.inner.write();
        let inner = guard.take().ok_or(Error::InvalidTransactionContext)?;
        // While we hold the lock, nobody can clone this through `Self::inner`, and `InnerGuard` never does.
        let operation_in_flight = Arc::strong_count(&inner) > 1;
        Ok((inner, operation_in_flight))
    }
}

#[cfg(test)]
mod tests {
    use core_crypto_keystore::{entities::ConsumerData, traits::FetchFromDatabase as _};

    use crate::{CoreCrypto, Database, transaction_context::Error};

    #[macro_rules_attribute::apply(smol_macros::test)]
    async fn finish_rolls_back_while_an_operation_is_in_flight() {
        let database = Database::open_in_memory().unwrap();
        let core_crypto = CoreCrypto::new(database.clone());
        let context = core_crypto.new_transaction().await.unwrap();
        context.set_data(b"some data".to_vec()).unwrap();

        let operation = context.inner().unwrap();
        assert!(matches!(context.finish().await, Err(Error::OperationInFlight)));

        // the operation can neither carry on nor keep the next transaction from starting
        assert!(operation.transaction.get_unique::<ConsumerData>().await.is_err());
        assert!(!database.exists::<ConsumerData>().await.unwrap());
        core_crypto.new_transaction().await.unwrap();
    }

    #[macro_rules_attribute::apply(smol_macros::test)]
    async fn abort_does_not_wait_for_an_operation_in_flight() {
        let core_crypto = CoreCrypto::new(Database::open_in_memory().unwrap());
        let context = core_crypto.new_transaction().await.unwrap();

        let _operation = context.inner().unwrap();
        context.abort().await.unwrap();

        assert!(matches!(
            context.inner().map(|_| ()),
            Err(Error::InvalidTransactionContext)
        ));
        core_crypto.new_transaction().await.unwrap();
    }
}
