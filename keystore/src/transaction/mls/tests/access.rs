//! Reading and writing through each way of reaching the tables.

use openmls::group::GroupId;
use openmls_traits::storage::StorageProvider as _;

use super::{Bytes, GROUP_ID, bytes, database};
use crate::{CryptoKeystoreError, transaction::mls::MlsStorage};

#[macro_rules_attribute::apply(smol_macros::test)]
async fn read_only_storage_reads_committed_state() {
    let database = database(true).await;
    let group_id = GroupId::from_slice(GROUP_ID);
    let tx = database.new_transaction().await.unwrap();
    MlsStorage::from(&*tx).write_tree(&group_id, &bytes(b"tree")).unwrap();
    tx.commit().await.unwrap();

    let storage = MlsStorage::read_only(&database);
    assert_eq!(storage.tree::<_, Bytes>(&group_id).unwrap(), Some(bytes(b"tree")));
}

#[macro_rules_attribute::apply(smol_macros::test)]
async fn read_only_storage_reads_through_the_transaction_in_flight() {
    let database = database(true).await;
    let group_id = GroupId::from_slice(GROUP_ID);
    let tx = database.new_transaction().await.unwrap();
    MlsStorage::from(&*tx).write_tree(&group_id, &bytes(b"tree")).unwrap();

    let storage = MlsStorage::read_only(&database);
    assert_eq!(storage.tree::<_, Bytes>(&group_id).unwrap(), Some(bytes(b"tree")));
}

#[macro_rules_attribute::apply(smol_macros::test)]
async fn read_only_storage_rejects_writes() {
    let database = database(true).await;
    let storage = MlsStorage::read_only(&database);
    let result = storage.write_tree(&GroupId::from_slice(GROUP_ID), &bytes(b"tree"));
    assert!(matches!(
        result,
        Err(CryptoKeystoreError::MutatingOperationWithoutTransaction)
    ));
}

#[macro_rules_attribute::apply(smol_macros::test)]
async fn a_read_connection_rejects_writes() {
    let database = database(true).await;
    let read_connection = database.mls_read_connection().await.unwrap();
    let result = read_connection
        .storage()
        .write_tree(&GroupId::from_slice(GROUP_ID), &bytes(b"tree"));
    assert!(matches!(
        result,
        Err(CryptoKeystoreError::MutatingOperationWithoutTransaction)
    ));
}

#[macro_rules_attribute::apply(smol_macros::test)]
async fn read_only_storage_fails_instead_of_waiting_for_a_held_lock() {
    let database = database(true).await;
    let _held = database.raw_conn().await;
    let storage = MlsStorage::read_only(&database);
    let result = storage.tree::<_, Bytes>(&GroupId::from_slice(GROUP_ID));
    assert!(matches!(result, Err(CryptoKeystoreError::Busy)));
}
