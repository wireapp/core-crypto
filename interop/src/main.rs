#![cfg_attr(target_os = "unknown", allow(dead_code, unused_imports))]

use std::sync::Arc;

use anyhow::{Result, anyhow};
#[cfg(target_os = "unknown")]
use core_crypto::DatabaseKey;
use core_crypto::MlsCiphersuite;
use tls_codec::Serialize;

#[cfg(not(target_os = "unknown"))]
use crate::util::{MlsTransportSuccessProvider, MlsTransportTestExt};

#[cfg(not(target_os = "unknown"))]
mod clients;
#[cfg(not(target_os = "unknown"))]
mod util;

const MLS_CONVERSATION_ID: &[u8] = b"test_conversation";
const MLS_SUCCESSOR_CONVERSATION_ID: &[u8] = b"test_conversation_successor";
const ROUNDTRIP_MSG_COUNT: usize = 10;

const CIPHERSUITE_IN_USE: MlsCiphersuite = MlsCiphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;
/// The cipher suite the conversation is reinitialized with.
const CIPHERSUITE_AFTER_REINIT: MlsCiphersuite = MlsCiphersuite::MLS_128_MLKEM768X25519_AES256GCM_SHA384_Ed25519;

fn main() -> Result<()> {
    run_test()
}

#[cfg(not(target_os = "unknown"))]
async fn create_mls_clients<'a>(
    chrome_driver_addr: &'a std::net::SocketAddr,
    web_server: &'a std::net::SocketAddr,
) -> Vec<Box<dyn clients::EmulatedMlsClient>> {
    vec![
        Box::new(clients::corecrypto::android::CoreCryptoAndroidClient::new().unwrap()),
        #[cfg(target_os = "macos")]
        Box::new(clients::corecrypto::ios::CoreCryptoIosClient::new().unwrap()),
        Box::new(
            clients::corecrypto::web::CoreCryptoWebClient::new(chrome_driver_addr, web_server)
                .await
                .unwrap(),
        ),
    ]
}

#[cfg(all(not(target_os = "unknown"), feature = "proteus"))]
async fn create_proteus_clients<'a>(
    chrome_driver_addr: &'a std::net::SocketAddr,
    web_server: &'a std::net::SocketAddr,
) -> Vec<Box<dyn clients::EmulatedProteusClient>> {
    vec![
        Box::new(clients::corecrypto::android::CoreCryptoAndroidClient::new().unwrap()),
        #[cfg(target_os = "macos")]
        Box::new(clients::corecrypto::ios::CoreCryptoIosClient::new().unwrap()),
        Box::new(
            clients::corecrypto::web::CoreCryptoWebClient::new(chrome_driver_addr, web_server)
                .await
                .unwrap(),
        ),
    ]
}

// need to be handled like this because https://github.com/rust-lang/cargo/issues/5220, otherwise
// it complains over a lacking main function
#[cfg(not(target_os = "unknown"))]
fn run_test() -> Result<()> {
    use std::time::{Duration, Instant};

    use tokio::net::{TcpListener, TcpStream};

    env_logger::init();

    // Check if we have a correct pwd
    let current_dir = std::env::current_dir()?;
    if current_dir.ends_with("interop") {
        let new_cwd = current_dir.parent().unwrap();
        log::info!("cwd was {current_dir:?}; setting it to {new_cwd:?}");
        std::env::set_current_dir(new_cwd)?;
    }
    let tempdir = tempfile::tempdir()?;

    // because cannot use `#[tokio::main]` on wasm target because tokio does not compile on this target
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();

    runtime.block_on(async {
        util::cp_wasm_files(tempdir.path().to_path_buf())?;

        let spinner = util::RunningProcess::new("Starting HTTP server...", false);
        let (server, server_task) = util::bind_http_server(tempdir.path().to_path_buf()).await;
        let http_server_hwnd = tokio::task::spawn(server_task);
        spinner.success(format!("HTTP server started {server} [OK]"));

        let mut spinner = util::RunningProcess::new("Starting WebDriver [ChromeDriver & GeckoDriver]...", false);
        let chrome_driver_addr = TcpListener::bind("127.0.0.1:0").await?.local_addr()?;
        let mut chrome_webdriver = util::start_webdriver_chrome(&chrome_driver_addr)?;
        spinner.update("Sleeping to wait for Webdrivers to get ready...");
        let timeout = Duration::from_secs(5);
        let start = Instant::now();
        while start.elapsed() < timeout {
            let chrome_ready = TcpStream::connect(&chrome_driver_addr).await.is_ok();
            if chrome_ready {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        spinner.success("WebDriver [OK]");

        run_mls_test(&chrome_driver_addr, &server).await?;

        #[cfg(feature = "proteus")]
        run_proteus_test(&chrome_driver_addr, &server).await?;

        chrome_webdriver.kill().await?;
        http_server_hwnd.abort();
        Ok(())
    })
}

#[cfg(target_os = "unknown")]
fn run_test() -> Result<()> {
    panic!("E2E tests cannot be run on WASM")
}

#[cfg(not(target_os = "unknown"))]
async fn run_mls_test(chrome_driver_addr: &std::net::SocketAddr, web_server: &std::net::SocketAddr) -> Result<()> {
    use core_crypto::{mls::conversation::TargetedMessagePolicy, *};

    log::info!("Using cipher suite {CIPHERSUITE_IN_USE}");

    let mut spinner = util::RunningProcess::new("[MLS] Step 0: Initializing clients & env...", true);
    let db = Database::open_in_memory().unwrap();

    let mut clients = create_mls_clients(chrome_driver_addr, web_server).await;

    let conversation_id: ConversationId = MLS_CONVERSATION_ID.into();
    let config = ConversationConfiguration {
        cipher_suite: CIPHERSUITE_IN_USE.into(),
        ..Default::default()
    };
    let cc = CoreCrypto::new(db);
    spinner.update("initialized cc...");

    let user_id = uuid::Uuid::new_v4();
    let device_id = rand::random::<u64>();
    let master_client_id = ClientId::new(user_id, device_id, "wire.com");
    let credential = Credential::basic(CIPHERSUITE_IN_USE.into(), master_client_id.clone())?;
    spinner.update("created credential...");

    let transaction = cc.new_transaction().await?;
    let success_provider = Arc::new(MlsTransportSuccessProvider::default());
    transaction
        .mls_init(master_client_id.clone(), success_provider.clone())
        .await?;
    let credential_ref = transaction.add_credential(credential).await?;
    transaction
        .new_conversation(&conversation_id, &credential_ref, config)
        .await?;

    spinner.success("[MLS] Step 0: Initializing clients [OK]");

    let spinner = util::RunningProcess::new("[MLS] Step 1: Fetching KeyPackages from clients...", true);

    use tls_codec::Deserialize as _;
    let mut key_packages = vec![];
    for c in clients.iter() {
        let kp = c.get_keypackage(CIPHERSUITE_IN_USE).await?;
        let kp = KeyPackageIn::tls_deserialize(&mut kp.as_slice())?;
        key_packages.push(kp);
    }

    spinner.success("[MLS] Step 1: KeyPackages [OK]");

    let spinner = util::RunningProcess::new("[MLS] Step 2: Adding clients to conversation...", true);

    transaction
        .conversation(&conversation_id)
        .await?
        .add_members(key_packages)
        .await?;

    let conversation_add_msg = success_provider.latest_welcome_message().await;
    let welcome_raw = conversation_add_msg.tls_serialize_detached()?;

    for c in clients.iter_mut() {
        let conversation_id_from_welcome = c.process_welcome(&welcome_raw).await?;
        assert_eq!(conversation_id_from_welcome, conversation_id.as_ref().as_ref());
    }

    spinner.success("[MLS] Step 2: Added clients [OK]");

    roundtrip_messages(
        "[MLS] Step 3",
        &transaction,
        &master_client_id,
        &conversation_id,
        &mut clients,
    )
    .await?;

    const STEP_4_MESSAGE: &str =
        "[MLS] Step 4: Send and receive a transient targeted and persisted targeted message from/to each client...";
    let spinner = util::RunningProcess::new(STEP_4_MESSAGE, true);
    for client in &mut clients {
        for policy in [TargetedMessagePolicy::Persisted, TargetedMessagePolicy::Transient] {
            let message = format!("targeted message for {} ({policy:?})", client.client_name());
            let encrypted = transaction
                .conversation(&conversation_id)
                .await?
                .encrypt_targeted(client.client_id(), policy, message.as_bytes().to_vec())
                .await?;
            let decrypted = client
                .decrypt_message(conversation_id.as_ref().as_ref(), &encrypted)
                .await?
                .ok_or_else(|| anyhow!("[MLS] Targeted message decrypted as a protocol message"))?;
            assert_eq!(decrypted, message.as_bytes());

            let encrypted = client
                .encrypt_targeted_message(
                    conversation_id.as_ref().as_ref(),
                    &master_client_id,
                    policy,
                    message.as_bytes(),
                )
                .await?;
            let decrypted = transaction
                .decrypt_message(&conversation_id, encrypted)
                .await
                .map_err(anyhow::Error::from)
                .and_then(single_message)?;
            let plaintext = match decrypted {
                DecryptedMessage::PersistedTargeted(message) | DecryptedMessage::TransientTargeted(message) => {
                    message.plaintext
                }
                _ => {
                    return Err(anyhow!(
                        "[MLS] Targeted message decrypted as an unexpected message type"
                    ));
                }
            };
            assert_eq!(plaintext, message.as_bytes());
        }
    }
    spinner.success(format!("{} [OK]", STEP_4_MESSAGE));

    const STEP_5_MESSAGE: &str = "[MLS] Step 5: Decrypt and encrypt a transient message on each client...";
    let spinner = util::RunningProcess::new(STEP_5_MESSAGE, true);
    let message = b"transient interop message";
    let encrypted = transaction
        .conversation(&conversation_id)
        .await?
        .encrypt_transient(message.to_vec())
        .await?;
    for client in &mut clients {
        let decrypted = client
            .decrypt_message(conversation_id.as_ref().as_ref(), &encrypted)
            .await?
            .ok_or_else(|| anyhow!("[MLS] Transient message decrypted as a protocol message"))?;
        assert_eq!(decrypted, message);

        let encrypted = client
            .encrypt_transient_message(conversation_id.as_ref().as_ref(), message)
            .await?;
        let decrypted = transaction
            .decrypt_message(&conversation_id, encrypted)
            .await
            .map_err(anyhow::Error::from)
            .and_then(single_message)?;
        let plaintext = decrypted
            .into_transient()
            .map_err(|_| anyhow!("[MLS] Transient message decrypted as an unexpected message type"))?
            .plaintext;
        assert_eq!(plaintext, message);
    }
    spinner.success(format!("{} [OK]", STEP_5_MESSAGE));

    let mut spinner = util::RunningProcess::new(
        format!("[MLS] Step 6: Reinitializing the conversation with {CIPHERSUITE_AFTER_REINIT}..."),
        true,
    );
    let successor_id: ConversationId = MLS_SUCCESSOR_CONVERSATION_ID.into();
    transaction
        .conversation(&conversation_id)
        .await?
        .reinit(successor_id.clone(), CIPHERSUITE_AFTER_REINIT.into())
        .await?;
    // The successor has to be created in a new transaction, after the one which sent the reinit commit.
    transaction.finish().await?;
    let transaction = cc.new_transaction().await?;

    let reinit_commit = success_provider
        .latest_commit_bundle()
        .await
        .commit
        .tls_serialize_detached()?;
    let mut key_packages = vec![];
    for client in &clients {
        spinner.update(format!(
            "[MLS] Step 6: Reinitializing the conversation - {}",
            client.client_name()
        ));
        let decrypted = client
            .decrypt_message(conversation_id.as_ref().as_ref(), &reinit_commit)
            .await?;
        assert!(
            decrypted.is_none(),
            "[MLS] Reinit commit decrypted as a message with content [Client = {}]",
            client.client_type()
        );

        client.add_credential(CIPHERSUITE_AFTER_REINIT).await?;
        let key_package = client.get_keypackage(CIPHERSUITE_AFTER_REINIT).await?;
        key_packages.push(KeyPackageIn::tls_deserialize(&mut key_package.as_slice())?);
    }

    let credential = Credential::basic(CIPHERSUITE_AFTER_REINIT.into(), master_client_id.clone())?;
    let credential_ref = transaction.add_credential(credential).await?;
    let completed_id = transaction
        .conversation(&conversation_id)
        .await?
        .complete_reinit(&credential_ref, key_packages)
        .await?;
    assert_eq!(completed_id, successor_id);

    let welcome = success_provider
        .latest_welcome_message()
        .await
        .tls_serialize_detached()?;
    for client in &clients {
        let joined_id = client.process_welcome(&welcome).await?;
        assert_eq!(joined_id, MLS_SUCCESSOR_CONVERSATION_ID);
    }
    spinner.success(format!(
        "[MLS] Step 6: Reinitialized the conversation with {CIPHERSUITE_AFTER_REINIT} [OK]"
    ));

    roundtrip_messages(
        "[MLS] Step 7",
        &transaction,
        &master_client_id,
        &successor_id,
        &mut clients,
    )
    .await?;

    Ok(())
}

/// Send [`ROUNDTRIP_MSG_COUNT`] messages around the conversation.
///
/// The master client encrypts each message. Every client in turn decrypts it and encrypts it again for the next one,
/// and the master client decrypts the last one.
#[cfg(not(target_os = "unknown"))]
async fn roundtrip_messages(
    step: &str,
    transaction: &core_crypto::transaction_context::TransactionContext,
    master_client_id: &core_crypto::ClientId,
    conversation_id: &core_crypto::ConversationId,
    clients: &mut [Box<dyn clients::EmulatedMlsClient>],
) -> Result<()> {
    use rand::distr::SampleString as _;

    let mut spinner = util::RunningProcess::new(
        format!("{step}: Roundtripping messages [0/{ROUNDTRIP_MSG_COUNT}]"),
        true,
    );

    let mut prng = rand::rng();
    let mut message;
    for i in 1..=ROUNDTRIP_MSG_COUNT {
        message = rand::distr::Alphanumeric.sample_string(&mut prng, 16);

        log::info!(
            "Master client [{}] >>> {}",
            hex::encode(master_client_id.as_slice()),
            message
        );

        let mut message_to_decrypt = transaction
            .conversation(conversation_id)
            .await?
            .encrypt_message(&message)
            .await?;

        for c in clients.iter_mut() {
            let decrypted_message_raw = c
                .decrypt_message(conversation_id.as_ref().as_ref(), &message_to_decrypt)
                .await?
                .ok_or_else(|| {
                    anyhow!(
                        "[MLS] No message, something went very wrong [Client = {}]",
                        c.client_type()
                    )
                })?;

            let decrypted_message = String::from_utf8(decrypted_message_raw)?;

            log::info!(
                "{} [{}] <<< {}",
                c.client_name(),
                hex::encode(c.client_id()),
                decrypted_message
            );

            assert_eq!(
                decrypted_message,
                message,
                "[MLS] Messages differ [Client = {}]",
                c.client_type()
            );

            message_to_decrypt = c
                .encrypt_message(conversation_id.as_ref().as_ref(), decrypted_message.as_bytes())
                .await?;
        }

        let decrypted_master_raw = transaction
            .decrypt_message(conversation_id, message_to_decrypt)
            .await
            .map_err(anyhow::Error::from)
            .and_then(single_message)?
            .into_application_message()
            .map_err(|_| anyhow!("[MLS] No message received on master client"))?
            .plaintext;

        let decrypted_master = String::from_utf8(decrypted_master_raw)?;

        assert_eq!(decrypted_master, message);

        spinner.update(format!("{step}: Roundtripping messages... [{i}/{ROUNDTRIP_MSG_COUNT}]"));
    }

    spinner.success(format!("{step}: Roundtripping {ROUNDTRIP_MSG_COUNT} messages... [OK]"));

    Ok(())
}

/// Take the only message decrypted from a single input.
///
/// None of the messages in this test should be deferred or rejected, or unblock any buffered messages.
#[cfg(not(target_os = "unknown"))]
fn single_message(outcomes: Vec<core_crypto::DecryptionOutcome>) -> Result<core_crypto::DecryptedMessage> {
    let count = outcomes.len();
    let [outcome] = <[_; 1]>::try_from(outcomes)
        .map_err(|_| anyhow!("[MLS] expected exactly one decryption outcome, but got {count}"))?;
    match outcome {
        core_crypto::DecryptionOutcome::Decrypted(message) => Ok(message),
        other => Err(anyhow!("[MLS] expected a decrypted message, but got {other:?}")),
    }
}

#[cfg(all(not(target_os = "unknown"), feature = "proteus"))]
async fn run_proteus_test(chrome_driver_addr: &std::net::SocketAddr, web_server: &std::net::SocketAddr) -> Result<()> {
    use core_crypto::*;

    let spinner = util::RunningProcess::new("[Proteus] Step 0: Initializing clients & env...", true);

    let mut clients = create_proteus_clients(chrome_driver_addr, web_server).await;

    for client in &mut clients {
        client.init().await?;
    }

    let db = Database::open_in_memory().unwrap();

    let master_client = CoreCrypto::new(db);
    let transaction = master_client.new_transaction().await?;
    transaction.proteus_init().await?;

    let master_fingerprint = master_client.proteus_fingerprint().await?;

    spinner.success("[Proteus] Step 0: Initializing clients [OK]");

    let mut spinner = util::RunningProcess::new("[Proteus] Step 1: Fetching PreKeys from clients...", true);

    let mut client_type_mapping = std::collections::HashMap::new();
    let mut prekeys = std::collections::HashMap::new();
    for c in clients.iter_mut() {
        let client_name = c.client_name();
        spinner.update(format!("[Proteus] Step 1: PreKeys - {client_name}"));
        let fingerprint = c.fingerprint().await?;
        spinner.update(format!("[Proteus] Step 1: PreKeys - {fingerprint}@{client_name}"));
        client_type_mapping.insert(fingerprint.clone(), client_name.to_string());
        let prekey = c.get_prekey().await?;
        prekeys.insert(fingerprint, prekey);
    }

    spinner.success("[Proteus] Step 1: PreKeys [OK]");

    let mut spinner = util::RunningProcess::new("[Proteus] Step 2: Creating sessions...", true);

    let mut master_sessions = vec![];
    let mut messages = std::collections::HashMap::new();
    const PROTEUS_INITIAL_MESSAGE: &[u8] = b"Hello world!";
    for (fingerprint, prekey) in prekeys {
        spinner.update(format!(
            "[Proteus] Step 2: Session master -> {fingerprint}@{}",
            client_type_mapping[&fingerprint]
        ));
        transaction.proteus_session_from_prekey(&fingerprint, &prekey).await?;
        messages.insert(
            fingerprint.clone(),
            transaction
                .proteus_encrypt(&fingerprint, PROTEUS_INITIAL_MESSAGE)
                .await?,
        );
        master_sessions.push(fingerprint);
    }

    let session_id_with_master = format!("session-{master_fingerprint}");
    for c in clients.iter_mut() {
        let fingerprint = c.fingerprint().await?;
        spinner.update(format!(
            "[Proteus] Step 2: Session {fingerprint}@{} -> master",
            c.client_name()
        ));
        let message = messages.remove(&fingerprint).unwrap();
        let message_recv = c.session_from_message(&session_id_with_master, &message).await?;
        assert_eq!(PROTEUS_INITIAL_MESSAGE, message_recv);
    }

    assert!(messages.is_empty());

    spinner.success("[Proteus] Step 2: Creating sessions [OK]");

    let mut spinner = util::RunningProcess::new(
        format!("[Proteus] Step 3: Roundtripping messages [0/{ROUNDTRIP_MSG_COUNT}]"),
        true,
    );

    let mut prng = rand::rng();
    let mut message = [0u8; 128];
    let mut master_messages_to_decrypt = std::collections::HashMap::new();
    for i in 0..ROUNDTRIP_MSG_COUNT {
        use rand::Rng as _;

        prng.fill_bytes(&mut message);

        let mut messages_to_decrypt = transaction.proteus_encrypt_batched(&master_sessions, &message).await?;

        for c in clients.iter_mut() {
            let fingerprint = c.fingerprint().await?;
            let decrypted_message = c
                .decrypt(
                    &session_id_with_master,
                    &messages_to_decrypt.remove(&fingerprint).unwrap(),
                )
                .await?;

            assert_eq!(
                decrypted_message,
                message,
                "[Proteus] Messages differ [Client = {}::{}]",
                c.client_name(),
                c.client_type(),
            );

            let ciphertext = c.encrypt(&session_id_with_master, &decrypted_message).await?;
            master_messages_to_decrypt.insert(fingerprint, ciphertext);
        }

        for (fingerprint, encrypted) in master_messages_to_decrypt.drain() {
            let decrypted = transaction.proteus_decrypt(&fingerprint, &encrypted).await?;
            assert_eq!(decrypted, message);
        }

        spinner.update(format!(
            "[Proteus] Step 3: Roundtripping messages... [{i}/{ROUNDTRIP_MSG_COUNT}]"
        ));
    }

    clients.clear();

    spinner.success(format!(
        "[Proteus] Step 3: Roundtripping {ROUNDTRIP_MSG_COUNT} messages... [OK]"
    ));

    Ok(())
}
