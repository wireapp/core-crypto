use std::sync::Arc;

use async_trait::async_trait;
use core_crypto_keystore::{
    CryptoKeystoreResult, Database, MlsReadConnection,
    traits::{BorrowPrimaryKey, Entity, EntityGetBorrowed, FetchFromDatabase, SearchableEntity},
};

/// This database only exposes immutable operations.
///
/// This makes it easier on a type level to get things right:
/// [`CoreCrypto`][crate::CoreCrypto] and [`Session`][crate::Session]
/// have access to the immutable variant, while
/// [`TransactionContext`][crate::transaction_context::TransactionContext]
/// can still access the mutable variant on request.
#[derive(Debug, Clone, derive_more::From)]
pub struct ImmutableDatabase(Arc<Database>);

impl ImmutableDatabase {
    /// Wait for a connection to read openmls's storage through.
    ///
    /// It holds a lock on the database until it is dropped, so don't hold it across an `await`.
    pub(crate) async fn mls_read_connection(&self) -> CryptoKeystoreResult<MlsReadConnection<'_>> {
        self.0.mls_read_connection().await
    }
}

#[cfg_attr(not(target_os = "unknown"), async_trait)]
#[cfg_attr(target_os = "unknown", async_trait(?Send))]
impl FetchFromDatabase for ImmutableDatabase {
    async fn get<E>(&self, id: &E::PrimaryKey) -> CryptoKeystoreResult<Option<Arc<E>>>
    where
        E: Entity + Clone + Send + Sync + 'static,
    {
        self.0.get::<E>(id).await
    }

    async fn count<E>(&self) -> CryptoKeystoreResult<u32>
    where
        E: Entity + Clone + Send + Sync + 'static,
    {
        self.0.count::<E>().await
    }

    async fn load_all<E>(&self) -> CryptoKeystoreResult<Vec<Arc<E>>>
    where
        E: Entity + Clone + Send + Sync + 'static,
    {
        self.0.load_all::<E>().await
    }

    async fn get_borrowed<E>(
        &self,
        id: <E as BorrowPrimaryKey>::BorrowedPrimaryKey<'_>,
    ) -> CryptoKeystoreResult<Option<Arc<E>>>
    where
        E: EntityGetBorrowed + Clone + Send + Sync + 'static,
    {
        self.0.get_borrowed::<E>(id).await
    }

    async fn search<E, SearchKey>(&self, search_key: &SearchKey) -> CryptoKeystoreResult<Vec<Arc<E>>>
    where
        E: Entity + SearchableEntity<SearchKey> + Clone + Send + Sync + 'static,
        SearchKey: Send + Sync + ?Sized,
    {
        self.0.search::<E, SearchKey>(search_key).await
    }
}
