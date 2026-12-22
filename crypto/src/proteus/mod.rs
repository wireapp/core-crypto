mod conversation_session;
mod core_crypto;
mod message;
mod prekey;
mod session;
mod session_cache;

use std::{
    pin::pin,
    sync::Arc,
    task::{Context, Poll, Waker},
};

pub use conversation_session::{ProteusConversationSession, SessionIdentifier};
use core_crypto_keystore::{
    Transaction,
    entities::ProteusIdentity,
    traits::{EntityDatabaseMutation as _, FetchFromDatabase as _},
};
use proteus_wasm::keys::IdentityKeyPair;
pub(crate) use session_cache::ProteusSessionCache;

use crate::{KeystoreError, ProteusError, Result};

/// Get the result of a proteus operation which is only async because [`proteus_traits::PreKeyStore`] is.
///
/// Our implementation of that trait never waits, so these futures are always done the first time they are
/// polled. This lets us use them while holding a synchronous lock.
fn resolve_immediately<T>(operation: impl Future<Output = T>) -> T {
    match pin!(operation).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(result) => result,
        Poll::Pending => unreachable!("our prekey store never waits for anything"),
    }
}

/// Proteus counterpart of [crate::mls::session::Session]
///
/// The big difference is that [ProteusCentral] doesn't *own* its own keystore but must borrow it from the outside.
/// Whether it's exclusively for this struct's purposes or it's shared with our main struct,
/// [crate::mls::session::Session]
#[derive(Debug)]
pub struct ProteusCentral {
    proteus_identity: Arc<IdentityKeyPair>,
    proteus_sessions: ProteusSessionCache,
}

impl ProteusCentral {
    /// Initializes the [ProteusCentral]
    pub async fn try_new(transaction: &Transaction) -> Result<Self> {
        let proteus_identity: Arc<IdentityKeyPair> = Arc::new(Self::load_or_create_identity(transaction).await?);
        let proteus_sessions = ProteusSessionCache::new(proteus_identity.clone());

        Ok(Self {
            proteus_identity,
            proteus_sessions,
        })
    }

    /// This function will try to load a proteus Identity from our keystore; If it cannot, it will create a new one
    /// This means this function doesn't fail except in cases of deeper errors (such as in the Keystore and other crypto
    /// errors)
    async fn load_or_create_identity(transaction: &Transaction) -> Result<IdentityKeyPair> {
        let Some(identity) = transaction
            .get_unique::<ProteusIdentity>()
            .await
            .map_err(KeystoreError::wrap("finding proteus identity"))?
        else {
            return Self::create_identity(transaction);
        };

        let sk = identity
            .sk_raw()
            .map_err(KeystoreError::wrap("reading the stored proteus identity secret key"))?;
        let pk = identity
            .pk_raw()
            .map_err(KeystoreError::wrap("reading the stored proteus identity public key"))?;

        IdentityKeyPair::from_raw_key_pair(*sk, *pk)
            .map_err(ProteusError::wrap("constructing identity keypair"))
            .map_err(Into::into)
    }

    /// Internal function to create and save a new Proteus Identity
    fn create_identity(transaction: &Transaction) -> Result<IdentityKeyPair> {
        let kp = IdentityKeyPair::new();
        let pk = kp.public_key.public_key.as_slice().to_vec();

        let ks_identity = ProteusIdentity {
            sk: kp.secret_key.to_keypair_bytes().into(),
            pk,
        };
        ks_identity
            .save(transaction)
            .map_err(KeystoreError::wrap("saving new proteus identity"))?;

        Ok(kp)
    }

    /// Proteus identity keypair
    pub fn identity(&self) -> &IdentityKeyPair {
        self.proteus_identity.as_ref()
    }

    /// Proteus Public key hex-encoded fingerprint
    pub fn fingerprint(&self) -> String {
        self.proteus_identity.as_ref().public_key.fingerprint()
    }
}

#[cfg(test)]
mod tests {
    use core_crypto_keystore::DatabaseKey;

    use super::*;
    use crate::test_utils::*;

    #[macro_rules_attribute::apply(smol_macros::test)]
    async fn can_init() {
        #[cfg(not(target_os = "unknown"))]
        let (path, db_file) = tmp_db_file();
        #[cfg(target_os = "unknown")]
        let (path, _) = tmp_db_file();
        let key = DatabaseKey::generate();
        let keystore = core_crypto_keystore::Database::open(&path, &key).await.unwrap();
        let tx = keystore.new_transaction().await.unwrap();
        let central = ProteusCentral::try_new(&tx).await.unwrap();
        let identity = (*central.proteus_identity).clone();
        tx.commit().await.unwrap();

        let keystore = core_crypto_keystore::Database::open(&path, &key).await.unwrap();
        let tx = keystore.new_transaction().await.unwrap();
        let central = ProteusCentral::try_new(&tx).await.unwrap();
        tx.commit().await.unwrap();
        assert_eq!(identity, *central.proteus_identity);

        #[cfg(not(target_os = "unknown"))]
        drop(db_file);
    }
}
