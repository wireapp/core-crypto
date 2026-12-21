// disabling the requirement for documentation here because these test utils should not be held to the same standard,
// and historically have not been.
#![expect(missing_docs)]

pub mod context;
mod epoch_observer;
mod error;
mod history_observer;
pub mod message;
pub mod test_context;
mod test_conversation;
pub mod x509;
// Cannot name it `proteus` because then it conflicts with proteus the crate :(
#[cfg(feature = "proteus")]
pub mod proteus_utils;

use std::sync::Arc;

use async_lock::RwLock;
use der::Encode as _;
use openmls::framing::MlsMessageOut;
pub use openmls_traits::types::SignatureScheme;
use uuid::Uuid;
use wire_e2e_identity::pki_env::PkiEnvironment;

use self::error::Result;
pub(crate) use self::{epoch_observer::TestEpochObserver, history_observer::TestHistoryObserver};
pub use self::{error::Error as TestError, message::*, test_context::*, test_conversation::TestConversation};
pub use crate::CredentialType;
use crate::{
    CertificateBundle, ClientId, CommitBundle, ConversationId, CoreCrypto, Credential, CredentialRef, Database,
    DatabaseKey, GroupInfoBundle, MlsTransport, RecursiveError, Session, TransportData,
    mls::HistoryObserver,
    test_utils::x509::{CertificateParams, X509TestChain, X509TestChainActorArg, X509TestChainArgs},
    transaction_context::TransactionContext,
};

pub const GROUP_SAMPLE_SIZE: usize = 9;

/// Trace up the error's source chain, and return whether the innermost matches the
/// provided pattern, and guard if supplied.
///
/// Basic syntax matches that of [`std::matches`].
///
/// In case the innermost error of your type is wrapped in a `Box` or similar, you can use
/// an expanded syntax: after the pattern or guard expression, a third argument like
/// `deref Box<ExpectedType>: *`. If you have a more deeply nested type, you can add as
/// many deref operations (stars) as you need.
///
/// We can't write `fn innermost_source` because Rust can't prove that the innermost
/// error lives as long as the original error, and demands that it live as long as
/// `'static`, which is unhelpful. But we can inline the whole thing with a macro, as here.
macro_rules! innermost_source_matches {
    // sure would be nice if we didn't have to write the whole body of this macro twice here.
    // doesn't work though: pass the `matches!` line as a simple `matches!` expression, and
    // `err` is out of scope in the outer context.
    // pass it as a lambda expression taking `err` as a function, and rustc decides that somehow
    // we're causing borrowed data to escape from a closure's scope.
    ($err:expr, $pattern:pat $(if $guard:expr)? $(,)?) => {{
        let mut err: &dyn std::error::Error = &$err;
        while let Some(inner) = err.source() {
            err = inner;
        }

        let outcome = matches!(err.downcast_ref(), Some($pattern) $(if $guard)?);
        if !outcome {
            eprintln!("{err:?}: {err}");
        }

        outcome
    }};
    ($err:expr, $pattern:pat $(if $guard:expr)?, deref $t:ty : $($deref:tt)* $(,)?) => {{
        let mut err: &dyn std::error::Error = &$err;
        while let Some(inner) = err.source() {
            err = inner;
        }

        let outcome = matches!(err.downcast_ref::<$t>().map(|t| &*$($deref)* t), Some($pattern) $(if $guard)?);
        if !outcome {
            eprintln!("{err:?}: {err}");
        }

        outcome
    }};
}

use crate::{ephemeral::HistorySecret, test_utils::TestError::ImplementationError};

#[derive(Debug, Clone)]
pub struct SessionContext {
    pub transaction: TransactionContext,
    pub session: Arc<RwLock<Arc<Session>>>,
    pub initial_credential: CredentialRef,
    mls_transport: Arc<RwLock<Arc<dyn MlsTransportTestExt + 'static>>>,
    x509_test_chain: Arc<Option<X509TestChain>>,
    history_observer: Arc<RwLock<Option<Arc<TestHistoryObserver>>>>,
    core_crypto: Arc<CoreCrypto>,
    /// Where the database lives and how to unlock it, so that a test can open a second,
    /// independent connection to it. `None` for in-memory databases.
    db_location: Option<(String, DatabaseKey)>,
    // We need to store the `TempDir` struct for the duration of the test session,
    // because its drop implementation takes care of the directory deletion.
    _db_dir: Option<Arc<tempfile::TempDir>>,
}

impl SessionContext {
    /// Use this if you want to instantiate a session with a credential different from
    /// the default one of the test context
    ///
    /// `in_memory` controls whether the database is a "real" one on disc, or a transient one in memory.
    pub async fn new_with_credential(
        context: &TestContext,
        credential: Credential,
        in_memory: bool,
    ) -> crate::Result<Self> {
        let (db_dir, db_location, db) = if in_memory {
            (None, None, Database::open_in_memory().unwrap())
        } else {
            // We need to store the `TempDir` struct for the duration of the test session,
            // because its drop implementation takes care of the directory deletion.
            let (db_path, db_dir) = tmp_db_file();
            let db_key = DatabaseKey::generate();
            let db = Database::open(&db_path, &db_key).await.unwrap();
            (Some(Arc::new(db_dir)), Some((db_path, db_key)), db)
        };

        let core_crypto = CoreCrypto::new(db.clone());
        let transaction = core_crypto.new_transaction().await.unwrap();

        let maybe_chain = context.chain.read().await.clone();
        if let Some(chain) = maybe_chain.as_ref() {
            // Setup the X509 PKI environment
            let dummy_hooks = Arc::new(DummyPkiEnvironmentHooks(context.chain.clone()));
            let pki_env = PkiEnvironment::new(dummy_hooks, db.clone())
                .await
                .expect("Constructing pki environment");
            core_crypto.set_pki_environment(Some(Arc::new(pki_env))).await;
            chain.register_with_central(&transaction).await;
        }

        let session_id = credential.client_id().to_owned();
        transaction
            .mls_init(session_id, context.transport.clone())
            .await
            .map_err(RecursiveError::context("mls init"))?;

        let session = transaction.session().await.unwrap();

        let initial_credential = transaction.add_credential(credential).await.unwrap();

        let session_context = Self {
            transaction,
            session: Arc::new(RwLock::new(session)),
            initial_credential,
            mls_transport: Arc::new(RwLock::new(context.transport.clone())),
            x509_test_chain: Arc::new(maybe_chain),
            history_observer: Default::default(),
            core_crypto,
            db_location,
            _db_dir: db_dir,
        };
        Ok(session_context)
    }

    pub(crate) async fn new_from_cc(context: &TestContext, core_crypto: Arc<CoreCrypto>) -> Self {
        let transport = context.transport.clone();
        let transaction = core_crypto.new_transaction().await.unwrap();

        let session = core_crypto.mls_session().await.unwrap();
        let maybe_chain = context.chain.read().await.clone();
        // Setup the X509 PKI environment
        if let Some(chain) = maybe_chain.as_ref() {
            let dummy_hooks = Arc::new(DummyPkiEnvironmentHooks(context.chain.clone()));
            let pki_env = PkiEnvironment::new(dummy_hooks, core_crypto.database.clone())
                .await
                .expect("Constructing pki environment");
            core_crypto.set_pki_environment(Some(Arc::new(pki_env))).await;
            chain.register_with_central(&transaction).await;
        }

        let initial_credential = context.generate_credential().await;
        let initial_credential = CredentialRef::from_credential(&initial_credential);

        Self {
            transaction,
            session: Arc::new(RwLock::new(session)),
            initial_credential,
            mls_transport: Arc::new(RwLock::new(transport)),
            x509_test_chain: Arc::new(maybe_chain),
            history_observer: Default::default(),
            core_crypto,
            db_location: None,
            _db_dir: None,
        }
    }

    pub(crate) fn core_crypto(&self) -> Arc<CoreCrypto> {
        self.core_crypto.clone()
    }

    /// Open another [`CoreCrypto`] instance on this session's database, with an MLS session for the same client.
    ///
    /// The new instance has its own connection and its own in-memory caches, just like a second process
    /// (an app extension, say) using the same database file.
    ///
    /// Panics if the database is in memory. This takes the transaction lock, so this session's own
    /// transaction must be finished first.
    pub(crate) async fn open_another_instance(&self) -> Arc<CoreCrypto> {
        let (path, key) = self
            .db_location
            .as_ref()
            .expect("an in-memory database can't be opened a second time");
        let database = Database::open(path, key).await.unwrap();
        let core_crypto = CoreCrypto::new(database);
        let transaction = core_crypto.new_transaction().await.unwrap();
        transaction
            .mls_init(self.get_client_id().await, self.mls_transport().await)
            .await
            .unwrap();
        transaction.finish().await.unwrap();
        core_crypto
    }

    pub fn x509_chain(&self) -> Option<&X509TestChain> {
        self.x509_test_chain.as_ref().as_ref()
    }

    pub fn x509_chain_unchecked(&self) -> &X509TestChain {
        self.x509_chain().expect("No x509 test chain setup")
    }

    /// Add one X509 credential per entry of `not_before`, all for this session's client and certifying the same new
    /// signature key, as a series of certificate rotations would.
    ///
    /// Each certificate is valid from its `not_before` (seconds since the unix epoch) for 30 days.
    pub async fn add_x509_credentials_sharing_a_key<const N: usize>(
        &self,
        cipher_suite: crate::CipherSuite,
        not_before: [u64; N],
    ) -> [CredentialRef; N] {
        use openmls_traits::crypto::OpenMlsCrypto as _;

        let signature_scheme = cipher_suite.signature_algorithm();
        let (secret_key, _) = crate::mls_provider::CRYPTO.signature_key_gen(signature_scheme).unwrap();
        let keypair = x509::PkiKeypair::new(signature_scheme, secret_key).unwrap();
        let client_id = self.get_client_id().await;
        let issuer = self.x509_chain_unchecked().find_local_intermediate_ca();

        let mut credentials = Vec::with_capacity(N);
        for not_before in not_before {
            let bundle = issuer.issue_bundle_for_keypair(&client_id, &keypair, not_before);
            let credential = Credential::x509(cipher_suite, bundle).unwrap();
            credentials.push(self.transaction.add_credential(credential).await.unwrap());
        }
        credentials.try_into().unwrap()
    }

    pub fn database(&self) -> Arc<Database> {
        self.transaction.database().expect("database from transaction context")
    }

    pub async fn session(&self) -> Arc<Session> {
        self.session.read().await.clone()
    }

    pub async fn get_client_id(&self) -> ClientId {
        self.session.read().await.id()
    }

    pub async fn replace_transport(&self, new_transport: Arc<dyn MlsTransportTestExt>) {
        let mut guard = self.mls_transport.write().await;
        *guard = new_transport.clone();
        let session = self.session().await;
        let mls_provider = session.mls_provider.clone();
        let database = self.transaction.database().unwrap().into();
        let new_session = Session::new(self.get_client_id().await, mls_provider, database, new_transport);
        self.set_session(&new_session).await;
    }

    pub async fn reinit_session(&self, session_id: ClientId) {
        self.transaction
            .mls_init(session_id, self.mls_transport().await)
            .await
            .unwrap();

        let session = self.transaction.session().await.unwrap();

        self.set_session(&session).await;
    }

    async fn set_session(&self, session: &Arc<Session>) {
        let mut guard = self.session.write().await;
        *guard = session.clone();

        self.transaction.set_session_if_exists(session).await;
    }

    pub async fn mls_transport(&self) -> Arc<dyn MlsTransportTestExt> {
        self.mls_transport.read().await.clone()
    }

    async fn setup_history_observer(&self) {
        let new_observer = TestHistoryObserver::new();
        let new_observer_dyn = new_observer.clone() as Arc<dyn HistoryObserver>;

        let mut history_observer = self.history_observer.write().await;

        *history_observer = Some(new_observer);
        self.session()
            .await
            .register_history_observer(new_observer_dyn)
            .await
            .unwrap();
    }

    pub(crate) async fn history_observer(&self) -> Arc<TestHistoryObserver> {
        self.history_observer.read().await.clone().unwrap()
    }

    /// Replace any existing credentials, identities, client_id, and similar with newly generated ones.
    pub async fn random_generate(
        &self,
        case: &crate::test_utils::TestContext,
        signer: Option<&crate::test_utils::x509::X509Certificate>,
    ) -> Result<()> {
        let user_id = uuid::Uuid::new_v4();
        let device_id = rand::random::<u64>();
        let session_id = ClientId::new(user_id, device_id, "members.wire.com");

        let (session_id, credential) = match case.credential_type {
            CredentialType::Basic => {
                let credential =
                    Credential::basic(case.cipher_suite(), session_id.clone()).expect("creating basic credential ");

                (session_id, credential)
            }
            CredentialType::X509 => {
                let signer = signer.expect("Missing intermediate CA");
                let cert = CertificateBundle::rand(&session_id, signer);
                let session = self.session.read().await;
                let pki_env = session
                    .mls_provider
                    .authentication_service()
                    .pki_env()
                    .await
                    .ok_or_else(|| RecursiveError::context("")(crate::mls::credential::Error::MissingPKIEnvironment))?;
                let session_id = cert
                    .get_client_id(&pki_env)
                    .await
                    .expect("Getting client id from certificate bundle");
                let credential = Credential::x509(case.cipher_suite(), cert).expect("creating  x509 credential");

                (session_id, credential)
            }
        };

        self.reinit_session(session_id).await;
        self.transaction
            .add_credential(credential)
            .await
            .expect("adding credential");
        Ok(())
    }
}

fn init_x509_test_chain(
    case: &TestContext,
    client_ids: &[(ClientId, Uuid)],
    revoked_display_names: &[&str],
    cert_params: CertificateParams,
) -> X509TestChain {
    let root_params = {
        let mut params = cert_params.clone();
        if let Some(root_cn) = &cert_params.common_name {
            params.common_name.replace(format!("{root_cn} Root CA"));
        }
        params
    };
    let local_ca_params = {
        let mut params = cert_params.clone();
        if let Some(root_cn) = &cert_params.common_name {
            params.common_name.replace(format!("{root_cn} Intermediate CA"));
        }
        params
    };

    let local_actors = client_ids
        .iter()
        .map(|(client_id, display_name)| X509TestChainActorArg {
            name: display_name.to_string(),
            handle: format!("{display_name}_wire"),
            client_id: client_id.clone(),
            is_revoked: revoked_display_names.contains(&display_name.hyphenated().to_string().as_str()),
        })
        .collect();

    X509TestChain::init(X509TestChainArgs {
        root_params,
        local_ca_params,
        signature_scheme: case.signature_scheme(),
        local_actors,
        dump_pem_certs: false,
    })
}

#[cfg(not(target_os = "unknown"))]
pub fn tmp_db_file() -> (String, tempfile::TempDir) {
    let tmp_dir = tempfile::tempdir().unwrap();
    let path = tmp_dir.path().join("store.edb");
    std::fs::File::create(&path).unwrap();

    (path.to_str().unwrap().to_string(), tmp_dir)
}

#[cfg(target_os = "unknown")]
pub fn tmp_db_file() -> (String, ()) {
    use rand::distributions::{Alphanumeric, DistString};
    let path = format!("{}.idb", Alphanumeric.sample_string(&mut rand::thread_rng(), 16));
    (path, ())
}

pub fn conversation_id() -> ConversationId {
    let uuid = uuid::Uuid::new_v4();
    ConversationId::from(format!("{}@conversations.wire.com", uuid.hyphenated()).as_bytes())
}

#[cfg_attr(target_os = "unknown", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_os = "unknown"), async_trait::async_trait)]
pub trait MlsTransportTestExt: MlsTransport {
    async fn latest_commit_bundle(&self) -> CommitBundle;
    async fn latest_welcome_message(&self) -> MlsMessageOut {
        self.latest_commit_bundle().await.welcome.unwrap().clone()
    }

    async fn latest_commit(&self) -> MlsMessageOut {
        self.latest_commit_bundle().await.commit.clone()
    }

    async fn latest_group_info(&self) -> GroupInfoBundle {
        self.latest_commit_bundle().await.group_info.clone()
    }
}

#[derive(Debug, Default)]
pub struct CoreCryptoTransportSuccessProvider {
    latest_commit_bundle: RwLock<Option<CommitBundle>>,
}

#[cfg_attr(target_os = "unknown", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_os = "unknown"), async_trait::async_trait)]
impl MlsTransport for CoreCryptoTransportSuccessProvider {
    async fn send_commit_bundle(&self, commit_bundle: CommitBundle) -> crate::Result<()> {
        self.latest_commit_bundle.write().await.replace(commit_bundle);
        Ok(())
    }

    async fn prepare_for_transport(&self, secret: &HistorySecret) -> crate::Result<TransportData> {
        Ok(format!("history secret: {}", secret.client_id).into_bytes().into())
    }
}

#[cfg_attr(target_os = "unknown", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_os = "unknown"), async_trait::async_trait)]
impl MlsTransportTestExt for CoreCryptoTransportSuccessProvider {
    async fn latest_commit_bundle(&self) -> CommitBundle {
        self.latest_commit_bundle
            .read()
            .await
            .clone()
            .expect("latest_commit_bundle")
    }
}

#[derive(Debug, Default)]
pub struct CoreCryptoTransportAbortProvider;

#[cfg_attr(target_os = "unknown", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_os = "unknown"), async_trait::async_trait)]
impl MlsTransport for CoreCryptoTransportAbortProvider {
    async fn send_commit_bundle(&self, _commit_bundle: CommitBundle) -> crate::Result<()> {
        Err(
            crate::RecursiveError::context("send commit bundle")(crate::mls::conversation::Error::MessageRejected {
                reason: "abort provider always aborts".into(),
            })
            .into(),
        )
    }

    async fn prepare_for_transport(&self, _secret: &HistorySecret) -> crate::Result<TransportData> {
        Err(RecursiveError::context("preparing history secret for transport")(ImplementationError).into())
    }
}

#[cfg_attr(target_os = "unknown", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_os = "unknown"), async_trait::async_trait)]
impl MlsTransportTestExt for CoreCryptoTransportAbortProvider {
    async fn latest_commit_bundle(&self) -> CommitBundle {
        unreachable!("abort provider never stores a commit bundle")
    }
}

/// Delivers a single commit bundle, then fails as if the delivery service's response was lost.
///
/// The failure is not a rejection, so the caller can't tell whether the delivery service accepted the commit.
#[derive(Debug, Default)]
pub struct TransportWithLostCommitResponse {
    sent_bundle: RwLock<Option<CommitBundle>>,
}

#[cfg_attr(target_os = "unknown", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_os = "unknown"), async_trait::async_trait)]
impl MlsTransport for TransportWithLostCommitResponse {
    async fn send_commit_bundle(&self, commit_bundle: CommitBundle) -> crate::Result<()> {
        let replaced = self.sent_bundle.write().await.replace(commit_bundle);
        assert!(replaced.is_none(), "this provider only tests sending a single bundle");
        Err(crate::Error::ErrorDuringMlsTransport("commit response lost".into()))
    }

    async fn prepare_for_transport(&self, _secret: &HistorySecret) -> crate::Result<TransportData> {
        unreachable!("this test transport only sends commits")
    }
}

#[cfg_attr(target_os = "unknown", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_os = "unknown"), async_trait::async_trait)]
impl MlsTransportTestExt for TransportWithLostCommitResponse {
    async fn latest_commit_bundle(&self) -> CommitBundle {
        self.sent_bundle.read().await.clone().expect("a commit was sent")
    }
}

use wire_e2e_identity::pki_env::hooks::{
    HttpHeader, HttpMethod, HttpResponse, PkiEnvironmentHooks, PkiEnvironmentHooksError,
};

/// Dummy struct for tests
#[derive(derive_more::Debug)]
pub struct DummyPkiEnvironmentHooks(#[debug(skip)] pub Arc<RwLock<Option<X509TestChain>>>);

#[cfg_attr(target_os = "unknown", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_os = "unknown"), async_trait::async_trait)]
impl PkiEnvironmentHooks for DummyPkiEnvironmentHooks {
    async fn http_request(
        &self,
        _method: HttpMethod,
        url: String,
        _headers: Vec<HttpHeader>,
        _body: Vec<u8>,
    ) -> Result<HttpResponse, PkiEnvironmentHooksError> {
        if url.ends_with(".crl.der") {
            // Check if the URL points to a CRL issuing distribution point that was
            // registered with the test chain.
            let guard = self.0.read().await;
            if let Some(chain) = guard.as_ref()
                && let Some(der) = chain.crls.get(&url)
            {
                let der = der.to_der().unwrap();
                return Ok(HttpResponse {
                    status: 200,
                    headers: vec![],
                    body: der,
                });
            }
            // We could not find the CRL, return HTTP 503 Service Unavailable
            // to exercise HTTP response error handling.
            return Ok(HttpResponse {
                status: 503,
                headers: vec![],
                body: vec![],
            });
        }
        Ok(HttpResponse {
            status: 200,
            headers: vec![],
            body: vec![],
        })
    }

    async fn authenticate(
        &self,
        _idp: String,
        _key_auth: String,
        _acme_aud: String,
        _acquisition_snapshot: Vec<u8>,
    ) -> Result<String, PkiEnvironmentHooksError> {
        Ok("dummy-id-token".to_string())
    }

    async fn get_backend_nonce(&self) -> Result<String, PkiEnvironmentHooksError> {
        Ok("dummy-backend-nonce".to_string())
    }

    async fn fetch_backend_access_token(&self, _dpop: String) -> Result<String, PkiEnvironmentHooksError> {
        Ok("dummy-backend-token".to_string())
    }
}
