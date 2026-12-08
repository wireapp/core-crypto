use std::sync::Arc;

use core_crypto_keystore::Database;
use serde_json::{Value, json};

use super::*;
use crate::{
    acme::{AcmeChallenge, AcmeOrder},
    pki_env::hooks::{PkiEnvironmentHooks, PkiEnvironmentHooksError},
    validation::government_id::GovernmentIdPolicy,
};

type HookResult<T> = std::result::Result<T, PkiEnvironmentHooksError>;

#[derive(Debug)]
struct EnrollmentHooks {
    location: Option<&'static str>,
}

impl EnrollmentHooks {
    fn order() -> Value {
        let mut order = serde_json::to_value(AcmeOrder::default()).unwrap();
        order["status"] = json!("pending");
        order["finalize"] = json!("https://acme.example/finalize/42");
        order["authorizations"] = json!(["https://acme.example/auth/device", "https://acme.example/auth/user"]);
        order
    }

    fn challenge(device: bool, accepted: bool) -> Value {
        let mut challenge = serde_json::to_value(if device {
            AcmeChallenge::new_device()
        } else {
            AcmeChallenge::new_user()
        })
        .unwrap();
        challenge["url"] = if device {
            json!("https://acme.example/challenge/device")
        } else {
            json!("https://acme.example/challenge/user")
        };
        challenge["status"] = if accepted { json!("valid") } else { json!("pending") };
        challenge
    }
}

#[async_trait::async_trait]
impl PkiEnvironmentHooks for EnrollmentHooks {
    async fn http_request(
        &self,
        _: HttpMethod,
        url: String,
        _: Vec<HttpHeader>,
        _: Vec<u8>,
    ) -> HookResult<HttpResponse> {
        let mut headers = vec![HttpHeader {
            name: "replay-nonce".into(),
            value: "next-nonce".into(),
        }];
        let path = url.strip_prefix("https://acme.example").unwrap();
        let body = match path {
            "/directory" => json!({
                "newNonce": "https://acme.example/nonce",
                "newAccount": "https://acme.example/account",
                "newOrder": "https://acme.example/order",
                "revokeCert": "https://acme.example/revoke",
            }),
            "/nonce" => Value::Null,
            "/account" => json!({"orders": "https://acme.example/acct/1/orders", "status": "valid"}),
            "/order" => {
                if let Some(location) = self.location {
                    headers.push(HttpHeader {
                        name: "location".into(),
                        value: location.into(),
                    });
                }
                Self::order()
            }
            "/auth/device" | "/auth/user" => {
                let device = path == "/auth/device";
                json!({
                    "identifier": Self::order()["identifiers"][usize::from(device)],
                    "expires": null,
                    "status": "pending",
                    "challenges": [Self::challenge(device, false)]
                })
            }
            "/challenge/device" => Self::challenge(true, true),
            _ => panic!("unexpected ACME path {path}"),
        };
        Ok(HttpResponse {
            status: 200,
            headers,
            body: serde_json::to_vec(&body).unwrap(),
        })
    }

    async fn authenticate_government_id(&self, context: GovernmentIdEnrollment, _: Vec<u8>) -> HookResult<String> {
        assert_eq!(context.order_url.as_str(), "https://acme.example/order/42");
        assert_eq!(context.challenge_url.as_str(), "https://acme.example/challenge/user");
        assert_eq!(context.mls_spki_sha256.len(), 43);
        Err(PkiEnvironmentHooksError {
            reason: "wallet declined".into(),
        })
    }

    async fn authenticate(&self, _: String, _: String, _: String, _: Vec<u8>) -> HookResult<String> {
        unreachable!("opt-in uses the government ID hook")
    }

    async fn get_backend_nonce(&self) -> HookResult<String> {
        Ok("backend-nonce".into())
    }

    async fn fetch_backend_access_token(&self, _: String) -> HookResult<String> {
        Ok("device-token".into())
    }
}

async fn acquisition(location: Option<&'static str>) -> X509CredentialAcquisition {
    let env = PkiEnvironment::new(
        Arc::new(EnrollmentHooks { location }),
        Database::open_in_memory().unwrap(),
    )
    .await
    .unwrap();
    let config = X509CredentialConfiguration {
        acme_directory_url: "https://acme.example/directory".into(),
        cipher_suite: Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519,
        client_id: ClientId::try_new(uuid::Uuid::new_v4().to_string(), 1, "wire.example").unwrap(),
        display_name: "Alice Demo".into(),
        handle: "alice".into(),
        domain: "wire.example".into(),
        team: Some("team".into()),
        validity_period: std::time::Duration::from_secs(60),
    };
    X509CredentialAcquisition::try_new(Arc::new(env), config)
        .unwrap()
        .with_government_id()
}

#[tokio::test]
async fn opt_in_uses_the_canonical_order_url_and_stops_on_wallet_decline() {
    let state = acquisition(Some("/order/42"))
        .await
        .complete_dpop_challenge()
        .await
        .unwrap();
    let policy = GovernmentIdPolicy {
        marker_oid: "1.2.3.4".parse().unwrap(),
        domain: "wire.example".into(),
        issuer_spki_sha256: [0; 32],
        max_check_age_seconds: 600,
        max_crl_age_seconds: 600,
    };
    assert!(matches!(
        state.complete_oidc_challenge_with_policy(Some(&policy)).await,
        Err(AcquisitionError::HookFailed(error)) if error.reason == "wallet declined"
    ));
}

#[tokio::test]
async fn opt_in_requires_the_order_location() {
    assert!(matches!(
        acquisition(None).await.complete_dpop_challenge().await,
        Err(AcquisitionError::MissingHeader("location"))
    ));
}
