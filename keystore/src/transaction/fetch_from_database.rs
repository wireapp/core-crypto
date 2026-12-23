use std::sync::Arc;

use crate::{
    CryptoKeystoreResult, Transaction,
    traits::{BorrowPrimaryKey, Entity, EntityGetBorrowed, FetchFromDatabase, SearchableEntity},
};

impl FetchFromDatabase for Transaction {
    fn get<E>(&self, id: &E::PrimaryKey) -> CryptoKeystoreResult<Option<Arc<E>>>
    where
        E: 'static + Entity + Clone + Send + Sync,
    {
        let conn = self.conn()?;
        let db_entity = E::get(&conn, id)?;
        Ok(db_entity.map(Arc::new))
    }

    fn get_borrowed<E>(
        &self,
        id: <E as BorrowPrimaryKey>::BorrowedPrimaryKey<'_>,
    ) -> CryptoKeystoreResult<Option<Arc<E>>>
    where
        E: 'static + EntityGetBorrowed + Clone + Send + Sync,
    {
        let conn = self.conn()?;
        let db_entity = E::get_borrowed(&conn, id)?;
        Ok(db_entity.map(Arc::new))
    }

    fn count<E>(&self) -> CryptoKeystoreResult<u32>
    where
        E: 'static + Entity + Clone + Send + Sync,
    {
        let conn = self.conn()?;
        E::count(&conn)
    }

    fn load_all<E>(&self) -> CryptoKeystoreResult<Vec<Arc<E>>>
    where
        E: 'static + Entity + Clone + Send + Sync,
    {
        let conn = self.conn()?;
        let items = E::load_all(&conn)?.into_iter().map(Arc::new).collect();
        Ok(items)
    }

    fn search<E, SearchKey>(&self, search_key: &SearchKey) -> CryptoKeystoreResult<Vec<Arc<E>>>
    where
        E: 'static + Entity + SearchableEntity<SearchKey> + Clone + Send + Sync,
        SearchKey: Send + Sync + ?Sized,
    {
        let conn = self.conn()?;
        let items = E::find_all_matching(&conn, search_key)?
            .into_iter()
            .map(Arc::new)
            .collect();
        Ok(items)
    }
}
