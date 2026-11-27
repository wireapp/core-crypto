use aes_gcm::KeyInit as _;
use idb::TransactionMode;
use js_sys::{ArrayBuffer, Uint8Array};
use serde::de::DeserializeOwned;
use sha2::Digest as _;
use wasm_bindgen::{JsCast as _, JsValue};

use super::{super::WasmConnection, WasmStorageWrapper};
use crate::{
    CryptoKeystoreError, CryptoKeystoreResult, DatabaseKey,
    connection::idb_migration::legacy::traits::{Decryptable, Decrypting, Entity},
};

pub(crate) struct WasmEncryptedStorage {
    pub(crate) storage: WasmStorageWrapper,
    pub(crate) cipher: aes_gcm::Aes256Gcm,
}

impl std::fmt::Debug for WasmEncryptedStorage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WasmEncryptedStorage")
            .field("storage", &self.storage)
            .field("cipher", &"[REDACTED]")
            .finish()
    }
}

impl Drop for WasmEncryptedStorage {
    fn drop(&mut self) {
        match &self.storage {
            WasmStorageWrapper::Persistent(idb) => {
                idb.close();
            }
            WasmStorageWrapper::InMemory(map) => {
                map.borrow_mut().clear();
            }
        }
    }
}

impl WasmEncryptedStorage {
    pub(crate) fn new(key: &DatabaseKey, storage: WasmStorageWrapper) -> Self {
        let cipher = aes_gcm::Aes256Gcm::new(AsRef::<[u8; _]>::as_ref(key).into());
        Self { cipher, storage }
    }

    pub(crate) fn new_with_pre_v4_key(key: &str, storage: WasmStorageWrapper) -> Self {
        let cipher = aes_gcm::Aes256Gcm::new(&sha2::Sha256::digest(key));
        Self { cipher, storage }
    }

    pub(crate) fn is_persistent(&self) -> bool {
        match self.storage {
            WasmStorageWrapper::Persistent(_) => true,
            WasmStorageWrapper::InMemory(_) => false,
        }
    }

    pub(crate) fn wrapper(&self) -> &WasmStorageWrapper {
        &self.storage
    }

    pub(crate) fn close(self) -> CryptoKeystoreResult<()> {
        match &self.storage {
            WasmStorageWrapper::Persistent(idb) => {
                idb.close();
            }
            WasmStorageWrapper::InMemory(map) => {
                map.borrow_mut().clear();
            }
        }
        Ok(())
    }

    /// Count the number of entities in this storage.
    pub(crate) async fn count<E>(&self) -> CryptoKeystoreResult<u32>
    where
        E: Entity<ConnectionType = WasmConnection>,
    {
        match &self.storage {
            WasmStorageWrapper::Persistent(idb) => {
                let transaction = idb.transaction(&[E::TABLE_NAME], TransactionMode::ReadOnly)?;
                let store = transaction.object_store(E::TABLE_NAME)?;
                let request = store.count(None)?;
                let data = request.await?;

                Ok(data)
            }
            WasmStorageWrapper::InMemory(map) => Ok(map
                .borrow()
                .get(E::TABLE_NAME)
                .map(|v| v.values().len() as _)
                .unwrap_or_default()),
        }
    }

    /// Load the binary keys stored in the object store for `E`.
    pub(crate) async fn get_all_storage_keys<E>(&self) -> CryptoKeystoreResult<Vec<Vec<u8>>>
    where
        E: Entity<ConnectionType = WasmConnection>,
    {
        match &self.storage {
            WasmStorageWrapper::Persistent(idb) => {
                let transaction = idb.transaction(&[E::TABLE_NAME], TransactionMode::ReadOnly)?;
                let store = transaction.object_store(E::TABLE_NAME)?;
                store
                    .get_all_keys(None, None)?
                    .await?
                    .into_iter()
                    .map(|key| {
                        // IndexedDB returns binary keys as ArrayBuffers, including keys written as Uint8Arrays.
                        let key = key.dyn_into::<ArrayBuffer>().map_err(|_| {
                            CryptoKeystoreError::MigrationFailed(format!(
                                "non-binary IndexedDB storage key in {}",
                                E::TABLE_NAME
                            ))
                        })?;
                        Ok(Uint8Array::new(&key).to_vec())
                    })
                    .collect()
            }
            WasmStorageWrapper::InMemory(map) => Ok(map
                .borrow()
                .get(E::TABLE_NAME)
                .map(|store| store.keys().cloned().collect())
                .unwrap_or_default()),
        }
    }

    /// Get the instance of `E` whose primary key serializes to `key`.
    ///
    /// Note that `key`'s type is not directly tied to `E`. We don't know if `E` implements
    /// `BorrowPrimaryKey` or not, and without specialization, we can't just do the right thing
    /// and accept the more general form. But we do know the primary key and its borrowed form
    /// both implement `KeyType`, so it's always safe to accept a byte reference.
    ///
    /// We're forced to require that `E`'s decryptable form is `DeserializeOwned`, not just `Deserialize`.
    /// This is an annoying limitation, because it obviates the work done to ensure that a decrypting instance
    /// could borrow from serialized data without necessarily copying everything.
    /// We can't really get around it, though: it stems from the `T: DeserializeOwned` bound in
    /// [`serde_wasm_bindgen::from_value`].
    //
    // After putting some thought into it, I'd prefer not to redesign the `Decrypting` trait, though.
    // There's always the chance that `serde_wasm_bindgen` will relax that restriction, at which point
    // we can just relax this bound and all will be good.
    pub(crate) async fn get<'a, E>(&self, key: impl AsRef<[u8]>) -> CryptoKeystoreResult<Option<E>>
    where
        E: Entity<ConnectionType = WasmConnection> + Decryptable<'a>,
        <E as Decryptable<'a>>::DecryptableFrom: DeserializeOwned,
    {
        let key = key.as_ref();
        let js_value = match &self.storage {
            WasmStorageWrapper::Persistent(idb) => {
                let transaction = idb.transaction(&[E::TABLE_NAME], TransactionMode::ReadOnly)?;
                let store = transaction.object_store(E::TABLE_NAME)?;
                let id = Uint8Array::from(key);
                let Some(js_value) = store.get(JsValue::from(id))?.await? else {
                    return Ok(None);
                };
                js_value
            }
            WasmStorageWrapper::InMemory(map) => {
                let map = map.borrow();
                let Some(store) = map.get(E::TABLE_NAME) else {
                    return Ok(None);
                };
                let Some(js_value) = store.get(key).cloned() else {
                    return Ok(None);
                };
                js_value
            }
        };

        self.decode::<E>(js_value).map(Some)
    }

    /// Get all instances of `E` from the database.
    pub(crate) async fn get_all<'a, E>(&self) -> CryptoKeystoreResult<Vec<E>>
    where
        E: Entity<ConnectionType = WasmConnection> + Decryptable<'a>,
        <E as Decryptable<'a>>::DecryptableFrom: DeserializeOwned,
    {
        self.get_all_with_query(None).await
    }

    /// Get all instance of `E` from the database, limiting to the key or key range specified in `query`.
    pub(crate) async fn get_all_with_query<'a, E>(&self, query: Option<idb::Query>) -> CryptoKeystoreResult<Vec<E>>
    where
        E: Entity<ConnectionType = WasmConnection> + Decryptable<'a>,
        <E as Decryptable<'a>>::DecryptableFrom: DeserializeOwned,
    {
        let js_values = match &self.storage {
            WasmStorageWrapper::Persistent(idb) => {
                let transaction = idb.transaction(&[E::TABLE_NAME], TransactionMode::ReadOnly)?;
                let store = transaction.object_store(E::TABLE_NAME)?;
                store.get_all(query, None)?.await?
            }
            WasmStorageWrapper::InMemory(map) => {
                let map = map.borrow();
                map.get(E::TABLE_NAME)
                    .map(|v| {
                        v.values()
                            .cloned()
                            // Annoying that we have to allocate a vector of the collected values instead of just
                            // iterating over borrowed values, but that's the simplest way to keep compat with
                            // the idb version
                            .collect()
                    })
                    .unwrap_or_default()
            }
        };

        js_values.into_iter().map(|value| self.decode::<E>(value)).collect()
    }

    fn decode<'a, E>(&self, value: JsValue) -> CryptoKeystoreResult<E>
    where
        E: Entity<ConnectionType = WasmConnection> + Decryptable<'a>,
        <E as Decryptable<'a>>::DecryptableFrom: DeserializeOwned,
    {
        let decryptable = serde_wasm_bindgen::from_value::<E::DecryptableFrom>(value).map_err(|err| {
            CryptoKeystoreError::SerdeWasmBindgenError(format!(
                "while reading IndexedDB object store {}: {err}",
                E::TABLE_NAME
            ))
        })?;
        decryptable.decrypt(&self.cipher)
    }
}
