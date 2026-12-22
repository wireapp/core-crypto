use std::sync::Arc;

use crate::{
    CryptoKeystoreResult,
    traits::{BorrowPrimaryKey, Entity, EntityGetBorrowed, SearchableEntity, UniqueEntityExt},
};

/// Interface to immutably access the database either from the connection directly or through a transaction.
pub trait FetchFromDatabase: Send + Sync {
    /// Get an instance of `E` from the database by its primary key.
    fn get<E>(&self, id: &E::PrimaryKey) -> CryptoKeystoreResult<Option<Arc<E>>>
    where
        E: 'static + Entity + Clone + Send + Sync;

    /// Count the number of `E`s in the database.
    fn count<E>(&self) -> CryptoKeystoreResult<u32>
    where
        E: 'static + Entity + Clone + Send + Sync;

    /// Load all `E`s from the database.
    fn load_all<E>(&self) -> CryptoKeystoreResult<Vec<Arc<E>>>
    where
        E: 'static + Entity + Clone + Send + Sync;

    /// Get an instance of `E` from the database by the borrowed form of its primary key.
    fn get_borrowed<E>(
        &self,
        id: <E as BorrowPrimaryKey>::BorrowedPrimaryKey<'_>,
    ) -> CryptoKeystoreResult<Option<Arc<E>>>
    where
        E: 'static + EntityGetBorrowed + Clone + Send + Sync;

    /// Get the requested unique entity from the database.
    fn get_unique<U>(&self) -> CryptoKeystoreResult<Option<Arc<U>>>
    where
        U: 'static + UniqueEntityExt + Entity + Clone + Send + Sync,
    {
        self.get::<U>(&U::KEY)
    }

    /// Determine whether a unique entity is present in the database.
    fn exists<U>(&self) -> CryptoKeystoreResult<bool>
    where
        U: 'static + UniqueEntityExt + Entity + Clone + Send + Sync,
    {
        let count = self.count::<U>()?;
        Ok(count > 0)
    }

    /// Search for relevant instances of `E` given a search key.
    fn search<E, SearchKey>(&self, search_key: &SearchKey) -> CryptoKeystoreResult<Vec<Arc<E>>>
    where
        E: 'static + Entity + SearchableEntity<SearchKey> + Clone + Send + Sync,
        SearchKey: Send + Sync + ?Sized;
}
