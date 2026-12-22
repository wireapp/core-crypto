pub use rusqlite::{Error as RusqliteError, ErrorCode as RusqliteErrorCode};
#[cfg(target_os = "unknown")]
use sqlite_wasm_vfs::sahpool::OpfsSAHError;

/// Error type to represent various errors that can happen in the KeyStore
#[derive(Debug, thiserror::Error)]
pub enum CryptoKeystoreError {
    #[error("The given key doesn't contain valid utf-8")]
    KeyReprError(#[from] std::str::Utf8Error),
    #[error("A transaction must be in progress to perform this operation.")]
    MutatingOperationWithoutTransaction,
    #[error("cannot open a new transaction as there exists another transaction currently in progress")]
    TransactionInProgress,
    #[error("this transaction has already been committed or rolled back")]
    TransactionEnded,
    #[error("the transaction can't be committed while an operation is still using it")]
    TransactionInUse,
    #[error("the database is in use, and this operation can't wait for it")]
    Busy,
    #[error("the transaction was unexpectedly rolled back by sqlite")]
    UnexpectedRollback,
    #[error("failed to operate the cross-process transaction lock at {path}")]
    TransactionLock {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error(transparent)]
    TryFromSliceError(#[from] std::array::TryFromSliceError),
    #[error("One of the Keystore locks has been poisoned")]
    LockPoisonError,
    #[error("The keystore has run out of keypackage bundles!")]
    OutOfKeyPackageBundles,
    #[error("Incorrect API usage: {0}")]
    IncorrectApiUsage(&'static str),
    #[error("Invalid X509 credential: {0}")]
    InvalidX509Credential(String),
    #[error("The credential tied to this signature keypair is different from the provided one")]
    SignatureKeyPairDoesNotBelongToCredential,
    #[error("The uniqueness constraint has been violated for {0}")]
    AlreadyExists(&'static str),
    #[error("The provided buffer is too big to be persisted in the store")]
    BlobTooBig,
    #[error("This database connection has been closed")]
    Closed,
    #[error(transparent)]
    KeyStoreValueTransformError(#[from] postcard::Error),
    #[error(transparent)]
    IoError(#[from] std::io::Error),
    #[cfg(not(target_os = "unknown"))]
    #[error(transparent)]
    TimeError(#[from] std::time::SystemTimeError),
    #[error("aead::Error: {0}")]
    AesGcmError(&'static str),
    #[cfg(target_os = "unknown")]
    #[error("{0}")]
    SerdeWasmBindgenError(String),
    #[error(transparent)]
    DbError(#[from] RusqliteError),
    #[error(transparent)]
    DbMigrationError(#[from] Box<refinery::Error>),
    #[cfg(test)]
    #[error(transparent)]
    MlsKeyPackageIdError(#[from] openmls::prelude::KeyPackageIdError),
    #[cfg(test)]
    #[error(transparent)]
    MlsExtensionError(#[from] openmls::prelude::ExtensionError),
    #[error("Invalid database key size, expected {expected}, got {actual}")]
    InvalidDbKeySize { expected: usize, actual: usize },
    #[cfg(feature = "proteus-keystore")]
    #[error("Invalid key [{key}] size, expected {expected}, got {actual}")]
    InvalidKeySize {
        expected: usize,
        actual: usize,
        key: &'static str,
    },
    #[cfg(feature = "proteus-keystore")]
    #[error(transparent)]
    ParseIntError(#[from] std::num::ParseIntError),
    #[cfg(feature = "proteus-keystore")]
    #[error("Could not find a free prekey id")]
    NoFreePrekeyId,
    #[error("{0}")]
    MlsKeyStoreError(String),
    #[error(transparent)]
    HexDecodeError(#[from] hex::FromHexError),
    #[error(transparent)]
    FromUtf8Error(#[from] std::string::FromUtf8Error),
    #[cfg(target_os = "ios")]
    #[error(transparent)]
    HexSaltDecodeError(hex::FromHexError),
    #[cfg(target_os = "ios")]
    #[error(transparent)]
    SecurityFrameworkError(#[from] security_framework::base::Error),
    #[error("Not implemented (and probably never will)")]
    NotImplemented,
    #[error("Failed getting current timestamp")]
    TimestampError,
    #[error("Could not find {0} in keystore with value {1}")]
    NotFound(&'static str, String),
    #[error(transparent)]
    SerdeJsonError(#[from] serde_json::Error),
    #[cfg(target_os = "unknown")]
    #[error(transparent)]
    IdbError(#[from] idb::Error),
    #[cfg(target_os = "unknown")]
    #[error("Migration from version {0} is not supported")]
    MigrationNotSupported(u32),
    #[cfg(target_os = "unknown")]
    #[error("CoreCrypto 10.x databases are unsupported and must be discarded")]
    CoreCrypto10DatabaseUnsupported,
    #[error("The migration failed: {0}")]
    MigrationFailed(String),
    #[cfg(target_os = "unknown")]
    #[error("{context}")]
    OpfsError {
        context: &'static str,
        #[source]
        error: OpfsSAHError,
    },
    #[cfg(target_os = "unknown")]
    #[error("{context}")]
    LegacyOpfsMigration {
        context: &'static str,
        #[source]
        error: Box<dyn std::error::Error>,
    },
    #[cfg(target_os = "unknown")]
    #[error("Invalid database name {0:?}: elements separated by '/' can't be blank, '.' or '..'")]
    InvalidDatabaseName(String),
    #[error("The database includes migrations newer than this version of CC knows about")]
    DatabaseFromTheFuture,
}

impl CryptoKeystoreError {
    /// If the produced rusqlite error came from a uniqueness violation, then map it to our
    /// AlreadyExists variant. Otherwise pass it through.
    ///
    /// Only `UNIQUE` and `PRIMARY KEY` conflicts count. Other constraint violations, such as a
    /// foreign key with no parent row, mean something else went wrong.
    pub(crate) fn map_already_exists(table_name: &'static str) -> impl FnOnce(rusqlite::Error) -> Self {
        move |err| {
            if let rusqlite::Error::SqliteFailure(inner, _) = err
                && matches!(
                    inner.extended_code,
                    rusqlite::ffi::SQLITE_CONSTRAINT_UNIQUE | rusqlite::ffi::SQLITE_CONSTRAINT_PRIMARYKEY
                )
            {
                Self::AlreadyExists(table_name)
            } else {
                err.into()
            }
        }
    }

    #[cfg(target_os = "unknown")]
    pub(crate) fn opfs(context: &'static str) -> impl FnOnce(OpfsSAHError) -> Self {
        move |error| Self::OpfsError { context, error }
    }

    #[cfg(target_os = "unknown")]
    pub(crate) fn legacy_opfs<E: std::error::Error + 'static>(context: &'static str) -> impl FnOnce(E) -> Self {
        move |error| Self::LegacyOpfsMigration {
            context,
            error: Box::new(error),
        }
    }
}

#[cfg(target_os = "unknown")]
#[expect(clippy::from_over_into)]
impl Into<wasm_bindgen::JsValue> for CryptoKeystoreError {
    fn into(self) -> wasm_bindgen::JsValue {
        wasm_bindgen::JsValue::from_str(&self.to_string())
    }
}

#[cfg(target_os = "unknown")]
impl From<serde_wasm_bindgen::Error> for CryptoKeystoreError {
    fn from(jsv: serde_wasm_bindgen::Error) -> Self {
        Self::SerdeWasmBindgenError(jsv.to_string())
    }
}

#[cfg(feature = "proteus-keystore")]
impl proteus_traits::ProteusErrorCode for CryptoKeystoreError {
    fn code(&self) -> proteus_traits::ProteusErrorKind {
        use proteus_traits::ProteusErrorKind;
        match self {
            CryptoKeystoreError::KeyReprError(_) => ProteusErrorKind::DecodeError,
            CryptoKeystoreError::TryFromSliceError(_) => ProteusErrorKind::DecodeError,
            CryptoKeystoreError::LockPoisonError => ProteusErrorKind::OtherSystemError,
            CryptoKeystoreError::BlobTooBig => ProteusErrorKind::IoError,
            CryptoKeystoreError::KeyStoreValueTransformError(_) => ProteusErrorKind::DecodeError,
            CryptoKeystoreError::IoError(_) => ProteusErrorKind::IoError,
            CryptoKeystoreError::DbError(_) => ProteusErrorKind::IoError,
            CryptoKeystoreError::DbMigrationError(_) => ProteusErrorKind::IoError,
            CryptoKeystoreError::InvalidKeySize { .. } => ProteusErrorKind::InvalidArrayLen,
            CryptoKeystoreError::ParseIntError(_) => ProteusErrorKind::DecodeError,
            CryptoKeystoreError::HexDecodeError(_) => ProteusErrorKind::DecodeError,
            CryptoKeystoreError::FromUtf8Error(_) => ProteusErrorKind::DecodeError,
            _ => unreachable!(),
        }
    }
}

/// A specialized Result for the KeyStore functions
pub type CryptoKeystoreResult<T> = Result<T, CryptoKeystoreError>;
