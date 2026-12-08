use base64::Engine as _;
use obfuscate::Obfuscated;
use rusty_jwt_tools::{jsonwebtoken::jwk::ThumbprintHash, prelude::Pem};
use x509_cert::Certificate;

use super::{
    GovernmentIdEnrollment, Result, X509CredentialAcquisition,
    error::{CertificateError, Error},
    states,
};
use crate::{
    acme,
    pki_env::hooks::{HttpHeader, HttpMethod},
};

impl X509CredentialAcquisition<states::DpopChallengeCompleted> {
    /// Complete the OIDC challenge and get the certificate chain.
    ///
    /// Returns (signing keypair in PEM format, certificate chain).
    /// The first certificate in the chain is the end-entity certificate,
    /// i.e. the one certifying the public portion of the signing keypair.
    pub async fn complete_oidc_challenge(self) -> Result<(Pem, Vec<Certificate>)> {
        self.complete_oidc_challenge_with_policy(None).await
    }

    /// Finalize enrollment with the trusted government ID policy for this order.
    ///
    /// The caller supplies the policy again on resume from trusted configuration.
    pub async fn complete_oidc_challenge_with_policy(
        self,
        policy: Option<&crate::validation::government_id::GovernmentIdPolicy>,
    ) -> Result<(Pem, Vec<Certificate>)> {
        if self.government_id && policy.is_none() {
            return Err(CertificateError::GovernmentIdPolicyRequired.into());
        }
        let hooks = self.pki_env.hooks();

        // Complete the OIDC challenge.
        let oidc_challenge_token = &self.data.oidc_challenge.token;
        // RFC 8555 section 8.1 mandates SHA-256 for the key authorization thumbprint.
        let thumbprint = self.acme_jwk.thumbprint(ThumbprintHash::SHA256)?;
        let key_auth = format!("{oidc_challenge_token}.{thumbprint}");
        let snapshot = serde_json::to_vec(&self)?;

        let url = &self.data.oidc_challenge.url;
        let target = self.data.oidc_challenge.target.to_string();
        let id_token = if self.government_id {
            let order_url = self
                .data
                .government_id_order_url
                .clone()
                .ok_or(Error::MissingHeader("location"))?;
            let enrollment = GovernmentIdEnrollment {
                provider: target,
                order_url,
                challenge_url: url.clone(),
                key_authorization: key_auth,
                client_id: self.config.client_id.clone(),
                mls_spki_sha256: mls_spki_sha256(self.sign_alg, &self.sign_kp)?,
            };
            hooks.authenticate_government_id(enrollment, snapshot).await?
        } else {
            hooks.authenticate(target, key_auth, url.to_string(), snapshot).await?
        };
        log::debug!(
            "acquisition({:?}): got the ID token from the OIDC server",
            Obfuscated::from(&self.sign_kp),
        );

        let oidc_challenge_request = acme::oidc_chall_request(
            id_token,
            &self.data.oidc_challenge,
            &self.data.acme_account,
            self.sign_alg,
            &self.acme_kp,
            self.data.nonce.clone(),
        )?;
        let (nonce, response) = self.acme_request(url, &oidc_challenge_request).await?;
        let _ = acme::new_chall_response(response)?;
        log::info!(
            "acquisition({:?}): OIDC challenge completed",
            Obfuscated::from(&self.sign_kp),
        );

        // Finalize the order. This generates a CSR (Certificate Signing Request) and
        // sends it to the ACME server.
        let finalize_request = acme::finalize_req(
            &self.data.order,
            &self.data.acme_account,
            self.sign_alg,
            &self.acme_kp,
            &self.sign_kp,
            nonce,
        )?;
        let (nonce, response) = self.acme_request(&self.data.order.finalize, &finalize_request).await?;
        let finalize = acme::finalize_response(response)?;
        log::debug!(
            "acquisition({:?}): ACME order finalized",
            Obfuscated::from(&self.sign_kp),
        );

        // Get the certificate chain.
        //
        // See [RFC 8555 Section 7.4.2](https://www.rfc-editor.org/rfc/rfc8555.html#section-7.4.2).
        let certificate_request =
            acme::certificate_req(&finalize, &self.data.acme_account, self.sign_alg, &self.acme_kp, nonce)?;
        let headers = vec![HttpHeader {
            name: "content-type".into(),
            value: "application/jose+json".into(),
        }];
        let body = serde_json::to_string(&certificate_request)?.into();
        let response = hooks
            .http_request(HttpMethod::Post, finalize.certificate.to_string(), headers, body)
            .await?;
        let response = String::from_utf8(response.body).map_err(|e| acme::Error::from(e.utf8_error()))?;
        let certificates = acme::certificate_response(response, &self.data.order)?;
        log::debug!(
            "acquisition({:?}): got the certificate",
            Obfuscated::from(&self.sign_kp),
        );

        self.verify_cert_chain(&certificates).await?;
        self.verify_government_id_intent(&certificates, policy).await?;
        log::info!(
            "acquisition({:?}): certificate verified successfully",
            Obfuscated::from(&self.sign_kp),
        );

        Ok((self.sign_kp, certificates))
    }
}

pub(crate) fn mls_spki_sha256(algorithm: rusty_jwt_tools::prelude::JwsAlgorithm, key: &Pem) -> Result<String> {
    let public_key =
        crate::utils::public_key_bytes(algorithm, key).map_err(|_| CertificateError::InvalidSigningKeypair)?;
    let spki = spki::SubjectPublicKeyInfoOwned {
        algorithm: crate::utils::jws_alg_to_x509_identifier(algorithm),
        subject_public_key: der::asn1::BitString::from_bytes(&public_key).map_err(CertificateError::from)?,
    };
    Ok(base64::prelude::BASE64_URL_SAFE_NO_PAD.encode(spki.fingerprint_bytes()?))
}
