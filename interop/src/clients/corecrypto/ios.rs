#[cfg(feature = "proteus")]
use std::cell::Cell;
use std::{
    fs,
    io::Read,
    process::{Child, Command, Output, Stdio},
    time::Duration,
};

use anyhow::{Context as _, Result};
use base64::{Engine as _, engine::general_purpose};
use core_crypto::{ClientId, MlsCiphersuite, mls::conversation::TargetedMessagePolicy};
use thiserror::Error;

use crate::{
    CIPHERSUITE_IN_USE,
    clients::{EmulatedClient, EmulatedClientProtocol, EmulatedClientType, EmulatedMlsClient},
    util::ChildLines,
};

/// How long the app may take to print its ready signal after launching.
const READY_TIMEOUT: Duration = Duration::from_secs(60);
/// How long the app may take to answer a single action. Real actions take well under a second.
const ACTION_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug)]
struct SimulatorDriver {
    device: String,
    process: Child,
    output: ChildLines,
}

#[derive(Debug, serde::Deserialize)]
enum InteropResult {
    #[serde(rename = "success")]
    Success { value: String },
    #[serde(rename = "failure")]
    Failure { message: String },
}

#[derive(Error, Debug)]
#[error("simulator driver error: {msg}")]
struct SimulatorDriverError {
    msg: String,
}

impl SimulatorDriver {
    fn new(device: String, application: String) -> Self {
        let (process, output) =
            Self::launch_application(&device, &application, true).expect("Failed ot launch application");

        Self {
            device,
            process,
            output,
        }
    }

    fn boot_device(device: &str) -> std::io::Result<Output> {
        Command::new("xcrun").args(["simctl", "boot", device]).output()
    }

    fn launch_application(device: &str, application: &str, boot_device: bool) -> Result<(Child, ChildLines)> {
        log::info!("launching application: {} on {}", application, device);

        let mut process = Command::new("xcrun")
            .args([
                "simctl",
                "launch",
                "--console-pty",
                "--terminate-running-process",
                device,
                application,
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("Failed to launch application");

        let output = ChildLines::new(
            process
                .stdout
                .take()
                .expect("Expected stdout to be available on child process"),
        );

        // Wait for child process to launch or fail
        std::thread::sleep(Duration::from_secs(3));
        match process.try_wait() {
            Ok(None) => {}
            Ok(Some(exit_status)) => {
                if boot_device && exit_status.code() == Some(149) {
                    log::info!("device is shutdown, booting...");
                    Self::boot_device(device)?;
                    return Self::launch_application(device, application, false);
                }

                let mut error_message = String::new();
                process
                    .stderr
                    .map(|mut stderr| stderr.read_to_string(&mut error_message));
                panic!("Failed to launch application ({}): {}", exit_status, error_message)
            }
            Err(error) => {
                panic!("Failed to launch application: {}", error)
            }
        }

        // Waiting for confirmation that the application has launched.
        let line = output
            .wait_for("Ready", READY_TIMEOUT)
            .context("waiting for the iOS app's ready signal")?;

        log::info!("application launched: {}", line);
        Ok((process, output))
    }

    fn execute(&self, action: String) -> Result<String> {
        log::info!("interop://{}", action);

        let simctl = Command::new("xcrun")
            .args([
                "simctl",
                "openurl",
                &self.device,
                format!("interop://{}", action).as_str(),
            ])
            .output()
            .context("running simctl to send an action to the iOS app")?;
        // If the URL never reached the app, there's no reply to wait for.
        anyhow::ensure!(
            simctl.status.success(),
            "simctl failed to send an action to the iOS app ({}): {}",
            simctl.status,
            String::from_utf8_lossy(&simctl.stderr).trim()
        );

        let result = self
            .output
            .next_line(ACTION_TIMEOUT)
            .context("waiting for the iOS app to answer an action")?;

        log::info!("{}", result);

        let result: InteropResult = serde_json::from_str(result.trim())?;

        match result {
            InteropResult::Success { value } => Ok(value),
            InteropResult::Failure { message } => Err(SimulatorDriverError { msg: message }.into()),
        }
    }
}

impl Drop for SimulatorDriver {
    fn drop(&mut self) {
        self.process.kill().expect("expected child process to be killed")
    }
}

#[derive(Debug)]
pub(crate) struct CoreCryptoIosClient {
    driver: SimulatorDriver,
    client_id: ClientId,
    #[cfg(feature = "proteus")]
    prekey_last_id: Cell<u16>,
}

impl CoreCryptoIosClient {
    pub(crate) fn new() -> Result<Self> {
        let user_id = uuid::Uuid::new_v4();
        let user_id_base64 = general_purpose::STANDARD.encode(user_id.as_hyphenated().to_string());
        let device_id = rand::random::<u64>();
        let client_id = ClientId::new(user_id, device_id, "wire.com");
        let cipher_suite = CIPHERSUITE_IN_USE as u16;
        let device = std::env::var("INTEROP_SIMULATOR_DEVICE").unwrap_or("booted".into());

        let driver = SimulatorDriver::new(device, "com.wire.InteropClient".into());
        log::info!("initialising core crypto with cipher suite {}", cipher_suite);
        driver.execute(format!(
            "init-mls?client={}&deviceId={device_id:x}&cipherSuite={}",
            user_id_base64, cipher_suite
        ))?;

        Ok(Self {
            driver,
            client_id,
            #[cfg(feature = "proteus")]
            prekey_last_id: Cell::new(0),
        })
    }
}

impl EmulatedClient for CoreCryptoIosClient {
    fn client_name(&self) -> &str {
        "CoreCrypto::ios"
    }

    fn client_type(&self) -> EmulatedClientType {
        EmulatedClientType::AppleiOS
    }

    fn client_id(&self) -> &ClientId {
        &self.client_id
    }

    fn client_protocol(&self) -> EmulatedClientProtocol {
        EmulatedClientProtocol::MLS | EmulatedClientProtocol::PROTEUS
    }
}

#[async_trait::async_trait(?Send)]
impl EmulatedMlsClient for CoreCryptoIosClient {
    async fn add_credential(&self, cipher_suite: MlsCiphersuite) -> Result<()> {
        let cipher_suite = cipher_suite as u16;
        self.driver
            .execute(format!("add-credential?cipherSuite={cipher_suite}"))?;
        Ok(())
    }

    async fn get_keypackage(&self, cipher_suite: MlsCiphersuite) -> Result<Vec<u8>> {
        let cipher_suite = cipher_suite as u16;
        let start = std::time::Instant::now();
        let kp_base64 = self
            .driver
            .execute(format!("get-key-package?cipherSuite={}", cipher_suite))?;
        let kp_raw = general_purpose::STANDARD.decode(kp_base64)?;
        let init_key = super::hex_init_key(&kp_raw)?;

        log::info!(
            "KP Init Key [took {}ms]: Client {} [{}] - {}",
            start.elapsed().as_millis(),
            self.client_name(),
            hex::encode(&self.client_id),
            init_key,
        );

        Ok(kp_raw)
    }

    async fn process_welcome(&self, welcome: &[u8]) -> Result<Vec<u8>> {
        let welcome_path = std::env::temp_dir().join(format!("welcome-{}", uuid::Uuid::new_v4().as_hyphenated()));
        fs::write(&welcome_path, welcome)?;
        let conversation_id_base64 = self.driver.execute(format!(
            "process-welcome?welcome_path={}",
            welcome_path.to_str().unwrap()
        ))?;
        let conversation_id = general_purpose::STANDARD.decode(conversation_id_base64)?;

        Ok(conversation_id)
    }

    async fn encrypt_message(&self, conversation_id: &[u8], message: &[u8]) -> Result<Vec<u8>> {
        let cid_base64 = general_purpose::STANDARD.encode(conversation_id);
        let message_base64 = general_purpose::STANDARD.encode(message);
        let encrypted_message_base64 = self
            .driver
            .execute(format!("encrypt-message?cid={}&message={}", cid_base64, message_base64))?;
        let encrypted_message = general_purpose::STANDARD.decode(encrypted_message_base64)?;

        Ok(encrypted_message)
    }

    async fn encrypt_targeted_message(
        &self,
        conversation_id: &[u8],
        recipient: &ClientId,
        policy: TargetedMessagePolicy,
        message: &[u8],
    ) -> Result<Vec<u8>> {
        let cid_base64 = general_purpose::STANDARD.encode(conversation_id);
        let recipient_base64 = general_purpose::STANDARD.encode(recipient.as_slice());
        let policy = match policy {
            TargetedMessagePolicy::Transient => "transient",
            TargetedMessagePolicy::Persisted => "persisted",
        };
        let message_base64 = general_purpose::STANDARD.encode(message);
        let encrypted_message_base64 = self
            .driver
            .execute(format!(
                "encrypt-targeted-message?cid={cid_base64}&recipient={recipient_base64}&policy={policy}&message={message_base64}"
            ))?;

        general_purpose::STANDARD
            .decode(encrypted_message_base64)
            .map_err(Into::into)
    }

    async fn encrypt_transient_message(&self, conversation_id: &[u8], message: &[u8]) -> Result<Vec<u8>> {
        let cid_base64 = general_purpose::STANDARD.encode(conversation_id);
        let message_base64 = general_purpose::STANDARD.encode(message);
        let encrypted_message_base64 = self.driver.execute(format!(
            "encrypt-transient-message?cid={cid_base64}&message={message_base64}"
        ))?;

        general_purpose::STANDARD
            .decode(encrypted_message_base64)
            .map_err(Into::into)
    }

    async fn decrypt_message(&self, conversation_id: &[u8], message: &[u8]) -> Result<Option<Vec<u8>>> {
        let cid_base64 = general_purpose::STANDARD.encode(conversation_id);
        let message_base64 = general_purpose::STANDARD.encode(message);
        let result = self
            .driver
            .execute(format!("decrypt-message?cid={}&message={}", cid_base64, message_base64))?;

        if result == "decrypted protocol message" {
            Ok(None)
        } else {
            let decrypted_message = general_purpose::STANDARD.decode(result)?;
            Ok(Some(decrypted_message))
        }
    }
}

#[cfg(feature = "proteus")]
#[async_trait::async_trait(?Send)]
impl crate::clients::EmulatedProteusClient for CoreCryptoIosClient {
    async fn init(&mut self) -> Result<()> {
        self.driver.execute("init-proteus".into())?;
        Ok(())
    }

    async fn get_prekey(&self) -> Result<Vec<u8>> {
        let prekey_last_id = self.prekey_last_id.get() + 1;
        self.prekey_last_id.replace(prekey_last_id);

        let prekey_base64 = self.driver.execute(format!("get-prekey?id={}", prekey_last_id))?;
        let prekey = general_purpose::STANDARD.decode(prekey_base64)?;

        Ok(prekey)
    }

    async fn session_from_prekey(&self, session_id: &str, prekey: &[u8]) -> Result<()> {
        let prekey_base64 = general_purpose::STANDARD.encode(prekey);
        self.driver.execute(format!(
            "session-from-prekey?session_id={}&prekey={}",
            session_id, prekey_base64
        ))?;

        Ok(())
    }

    async fn session_from_message(&self, session_id: &str, message: &[u8]) -> Result<Vec<u8>> {
        let message_base64 = general_purpose::STANDARD.encode(message);
        let decrypted_message_base64 = self.driver.execute(format!(
            "session-from-message?session_id={}&message={}",
            session_id, message_base64
        ))?;
        let decrypted_message = general_purpose::STANDARD.decode(decrypted_message_base64)?;

        Ok(decrypted_message)
    }
    async fn encrypt(&self, session_id: &str, plaintext: &[u8]) -> Result<Vec<u8>> {
        let plaintext_base64 = general_purpose::STANDARD.encode(plaintext);
        let encrypted_message_base64 = self.driver.execute(format!(
            "encrypt-proteus?session_id={}&message={}",
            session_id, plaintext_base64
        ))?;
        let encrypted_message = general_purpose::STANDARD.decode(encrypted_message_base64)?;

        Ok(encrypted_message)
    }

    async fn decrypt(&self, session_id: &str, ciphertext: &[u8]) -> Result<Vec<u8>> {
        let ciphertext_base64 = general_purpose::STANDARD.encode(ciphertext);
        let decrypted_message_base64 = self.driver.execute(format!(
            "decrypt-proteus?session_id={}&message={}",
            session_id, ciphertext_base64
        ))?;
        let decrypted_message = general_purpose::STANDARD.decode(decrypted_message_base64)?;

        Ok(decrypted_message)
    }

    async fn fingerprint(&self) -> Result<String> {
        let fingerprint = self.driver.execute("get-fingerprint".into())?;

        Ok(fingerprint)
    }
}
