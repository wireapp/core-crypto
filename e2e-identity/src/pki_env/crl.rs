use std::collections::HashMap;

use core_crypto_keystore::{Transaction, entities::X509Crl, traits::EntityDatabaseMutation as _};
use futures_util::stream::StreamExt as _;

use super::{Error, Result};
use crate::pki_env::{PkiEnvironment, hooks::HttpMethod};

impl PkiEnvironment {
    async fn fetch_crl(&self, uri: &str) -> Option<Vec<u8>> {
        match self
            .hooks
            .http_request(HttpMethod::Get, uri.to_owned(), vec![], vec![])
            .await
        {
            Ok(response) if (200..300).contains(&response.status) => Some(response.body),
            Ok(response) => {
                log::error!(uri, "http_status" = response.status; "could not fetch CRL");
                None
            }
            Err(e) => {
                log::error!(uri, e:err; "could not fetch CRL");
                None
            }
        }
    }

    /// Fetch certificate revocation lists (CRLs) from the given URIs.
    ///
    /// Return a map from the URLs to a DER-encoded CRL. HTTP requests are issued
    /// concurrently, up to CONCURRENCY at a time. If a successful response
    /// cannot be obtained from a specific CRL issuing distribution point, the error
    /// is logged but is not propagated to the caller so that the rest of the distribution
    /// points can be processed.
    pub async fn fetch_crls<const CONCURRENCY: usize>(
        &self,
        uris: impl Iterator<Item = String>,
    ) -> HashMap<String, Vec<u8>> {
        futures_util::stream::iter(uris)
            .map(|uri| async move {
                let crl = self.fetch_crl(&uri).await;
                (uri, crl)
            })
            .buffer_unordered(CONCURRENCY)
            .filter_map(|(uri, crl)| async { crl.map(|bytes| (uri, bytes)) })
            .collect()
            .await
    }

    /// Validate the CRL (trust anchors must be configured prior to this) and
    /// save it to the database.
    pub async fn save_crl(&self, tx: &Transaction, crl_dp: &str, crl_der: &[u8]) -> Result<()> {
        let guard = self.env.lock().await;

        let crl = crate::validation::validate_crl(&guard, crl_der)?;
        guard.add_crl(crl_der, &crl, crl_dp).map_err(Error::Certval)?;

        let crl_data = X509Crl {
            content: crl_der.to_owned(),
            distribution_point: crl_dp.to_owned(),
        };

        crl_data.save(tx).map_err(Into::into)
    }
}
