use obfuscate::Obfuscated;
use rusty_jwt_tools::prelude::{Dpop, Handle, Htm, RustyJwtTools};
use url::Url;

use super::{Result, X509CredentialAcquisition, get_header, states};
use crate::{
    acme,
    acme::{AcmeAccount, AcmeChallenge, AcmeChallengeType, AcmeOrder},
    pki_env::hooks::HttpMethod,
};

impl X509CredentialAcquisition<states::Initialized> {
    async fn get_challenge(
        &self,
        url: &url::Url,
        acme_account: &AcmeAccount,
        nonce: String,
    ) -> Result<(String, AcmeChallenge)> {
        let authz_request = acme::new_authz_request(url, acme_account, self.sign_alg, &self.acme_kp, nonce.clone())?;
        let (nonce, response) = self.acme_request(url, &authz_request).await?;
        let authorization = acme::new_authz_response(response)?;
        let [challenge] = authorization.challenges;
        log::debug!(
            "acquisition({:?}): got ACME challenge {:?}",
            Obfuscated::from(&self.sign_kp),
            challenge.typ
        );
        Ok((nonce, challenge))
    }

    async fn get_challenges(
        &self,
        acme_account: &AcmeAccount,
        order: &AcmeOrder,
        nonce: String,
    ) -> Result<(String, AcmeChallenge, AcmeChallenge)> {
        // ACME authorization objects specify challenges we must do in order to get a
        // certificate. We expect exactly two authorization objects, one for the "wireapp-user"
        // identifier and one for the "wireapp-device" identifier. Each authorization must
        // specify exactly one challenge.
        //
        // See [RFC 8555 Section 7.5](https://www.rfc-editor.org/rfc/rfc8555.html#section-7.5).
        let (nonce, challenge1) = self
            .get_challenge(&order.authorizations[0], acme_account, nonce)
            .await?;
        let (nonce, challenge2) = self
            .get_challenge(&order.authorizations[1], acme_account, nonce)
            .await?;

        // To make things easier for our caller, we return challenges in the fixed order
        // (wire-dpop-01, wire-oidc-01). We cannot rely on ACME giving us challenges in a specific
        // order.
        use AcmeChallengeType::*;
        match (challenge1.typ, challenge2.typ) {
            (WireDpop01, WireOidc01) => Ok((nonce, challenge1, challenge2)),
            (WireOidc01, WireDpop01) => Ok((nonce, challenge2, challenge1)),
            _ => Err(acme::Error::from(crate::acme::AcmeAuthzError::InvalidChallengeType).into()),
        }
    }

    /// Complete the DPoP challenge.
    pub async fn complete_dpop_challenge(self) -> Result<X509CredentialAcquisition<states::DpopChallengeCompleted>> {
        let hooks = self.pki_env.hooks();

        // Get the ACME server directory via `GET /acme/{provisioner-name}/directory`.
        //
        // See [RFC 8555 Section 7.1.1](https://www.rfc-editor.org/rfc/rfc8555.html#section-7.1.1)
        let url: Url = self
            .config
            .acme_directory_url
            .parse()
            .expect("valid ACME directory URL");

        let resp = hooks
            .http_request(HttpMethod::Get, url.to_string(), vec![], vec![])
            .await?;
        log::debug!(
            "acquisition({:?}): got ACME server directory: {:?}",
            Obfuscated::from(&self.sign_kp),
            str::from_utf8(&resp.body),
        );
        let body = resp.json()?;
        let directory = acme::acme_directory_response(body)?;

        let url = directory.new_nonce.to_string();
        let resp = hooks.http_request(HttpMethod::Head, url, vec![], vec![]).await?;
        let nonce = get_header(&resp, "replay-nonce")?;
        log::debug!(
            "acquisition({:?}): got the initial nonce",
            Obfuscated::from(&self.sign_kp),
        );

        // Create a new ACME account.
        //
        // See [RFC 8555 Section 7.3](https://www.rfc-editor.org/rfc/rfc8555.html#section-7.3).
        let account_request = acme::new_account_request(&directory, self.sign_alg, &self.acme_kp, nonce)?;
        let (nonce, response) = self.acme_request(&directory.new_account, &account_request).await?;
        let acme_account = acme::new_account_response(response)?;
        log::debug!(
            "acquisition({:?}): created a new ACME account",
            Obfuscated::from(&self.sign_kp),
        );

        // Create a new ACME order.
        //
        // See [RFC 8555 Section 7.4](https://www.rfc-editor.org/rfc/rfc8555.html#section-7.4).
        let order_request = acme::new_order_request(
            &self.config.display_name,
            self.config.client_id.clone(),
            &self.config.handle.clone().into(),
            self.config.validity_period,
            &directory,
            &acme_account,
            self.sign_alg,
            &self.acme_kp,
            nonce,
        )?;
        let response = self.post_acme(&directory.new_order, &order_request).await?;
        let nonce = get_header(&response, "replay-nonce")?;
        let government_id_order_url = self
            .government_id
            .then(|| -> Result<_> { Ok(directory.new_order.join(&get_header(&response, "location")?)?) })
            .transpose()?;
        let order = acme::new_order_response(response.json()?)?;
        log::debug!(
            "acquisition({:?}): created a new ACME order",
            Obfuscated::from(&self.sign_kp),
        );

        let (nonce, dpop_challenge, oidc_challenge) = self.get_challenges(&acme_account, &order, nonce).await?;

        // Generate a new client DPoP JWT token. It demonstrates proof of possession of nonces from
        // the Wire server and the ACME server), and will be verified by the ACME server when
        // verifying the challenge.
        let backend_nonce = hooks.get_backend_nonce().await?;
        log::debug!(
            "acquisition({:?}): got the Wire server nonce",
            Obfuscated::from(&self.sign_kp),
        );

        let audience = dpop_challenge.url.clone();
        let client_id = &self.config.client_id;
        let handle = Handle::from(self.config.handle.clone()).try_to_qualified(&client_id.domain)?;
        let dpop = Dpop {
            htm: Htm::Post,
            htu: dpop_challenge.target.clone().into(),
            challenge: dpop_challenge.token.clone().into(),
            handle,
            team: self.config.team.clone().into(),
            display_name: self.config.display_name.clone(),
            extra_claims: None,
        };
        let token = RustyJwtTools::generate_dpop_token(
            dpop,
            client_id,
            backend_nonce.into(),
            audience,
            std::time::Duration::from_mins(5),
            self.sign_alg,
            &self.acme_kp,
        )?;

        // Send the DPoP token to Wire server and get back an access token.
        let access_token = hooks.fetch_backend_access_token(token).await?;
        log::debug!(
            "acquisition({:?}): got the Wire server access token",
            Obfuscated::from(&self.sign_kp),
        );

        // Complete the DPoP challenge.
        //
        // See [RFC 8555 Section 7.5.1](https://www.rfc-editor.org/rfc/rfc8555.html#section-7.5.1).
        let dpop_challenge_request = acme::dpop_chall_request(
            access_token,
            dpop_challenge.clone(),
            &acme_account,
            self.sign_alg,
            &self.acme_kp,
            nonce,
        )?;
        let (nonce, response) = self.acme_request(&dpop_challenge.url, &dpop_challenge_request).await?;
        let _ = acme::new_chall_response(response)?;
        log::info!(
            "acquisition({:?}): DPoP challenge completed",
            Obfuscated::from(&self.sign_kp),
        );

        Ok(X509CredentialAcquisition::<states::DpopChallengeCompleted> {
            pki_env: self.pki_env,
            config: self.config,
            sign_alg: self.sign_alg,
            sign_kp: self.sign_kp,
            acme_kp: self.acme_kp,
            acme_jwk: self.acme_jwk,
            government_id: self.government_id,
            data: states::DpopChallengeCompleted {
                nonce,
                acme_account,
                order,
                oidc_challenge,
                government_id_order_url,
            },
        })
    }
}
