use certval::{
    CertificationPathResults, CertificationPathSettings, EXTS_OF_INTEREST, ExtensionProcessing as _, PDVCertificate,
    PathValidationStatus, SubjectNameAndKey as _, TimeOfInterest, check_revocation_local, validate_path_rfc5280,
};
use const_oid::ObjectIdentifier;
use der::Decode as _;
use x509_cert::{Certificate, anchor::TrustAnchorChoice, crl::CertificateList};

use crate::government_id::{MarkerError, read_marker};

/// Trusted client configuration for one domain and issuing key.
#[derive(Debug, Clone)]
pub struct GovernmentIdPolicy {
    pub marker_oid: ObjectIdentifier,
    pub domain: String,
    pub issuer_spki_sha256: [u8; 32],
    pub max_check_age_seconds: u64,
    pub max_crl_age_seconds: u64,
}

/// Evidence unavailable or invalid for the government ID check.
#[derive(Debug, thiserror::Error)]
pub enum GovernmentIdError {
    #[error(transparent)]
    Marker(#[from] MarkerError),
    #[error("the government ID check is outside its display window")]
    OutsideWindow,
    #[error("the government ID policy does not cover this domain")]
    Domain,
    #[error("no valid certificate path with the authorized issuer")]
    Path,
    #[error("fresh revocation evidence is unavailable or the path is revoked")]
    Revocation,
    #[error("could not load or validate the PKI material")]
    Pki,
}

/// Return the earliest recheck deadline for the certificate, if it carries a recognized marker.
pub(crate) fn evaluate(
    local: &certval::PkiEnvironment,
    chain: &[Certificate],
    domain: &str,
    policy: &GovernmentIdPolicy,
    now: u64,
) -> Result<Option<u64>, GovernmentIdError> {
    use GovernmentIdError as Error;

    let (leaf, supplied_intermediates) = chain.split_first().ok_or(Error::Path)?;
    let Some(marker) = read_marker(leaf, policy.marker_oid)? else {
        return Ok(None);
    };
    if domain != policy.domain {
        return Err(Error::Domain);
    }
    let marker_deadline = marker
        .valid_until
        .min(marker.checked_at.saturating_add(policy.max_check_age_seconds));
    if now < marker.checked_at || now >= marker_deadline {
        return Err(Error::OutsideWindow);
    }

    let anchors = local
        .get_trust_anchors()
        .iter()
        .map(|anchor| Certificate::from_der(anchor.as_bytes()).map(TrustAnchorChoice::Certificate))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| Error::Pki)?;
    let mut intermediates = supplied_intermediates.to_vec();
    for cert in local.get_intermediates().map_err(|_| Error::Pki)? {
        let cert = Certificate::from_der(cert.as_bytes()).map_err(|_| Error::Pki)?;
        if !intermediates.contains(&cert) {
            intermediates.push(cert);
        }
    }
    let crls = local
        .get_all_crls()
        .map_err(|_| Error::Pki)?
        .iter()
        .map(|crl| CertificateList::from_der(crl))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| Error::Pki)?;
    let toi = TimeOfInterest::from_unix_secs(now).map_err(|_| Error::Pki)?;
    let mut env = super::prepare_environment_at(&anchors, &intermediates, &crls, toi).map_err(|_| Error::Pki)?;
    // The badge needs the CRL actually used for each certificate so it can schedule a recheck.
    env.clear_revocation_cache();

    let mut settings = CertificationPathSettings::new();
    settings.set_time_of_interest(toi);
    settings.set_require_ta_store(true);
    settings.set_forbid_self_signed_ee(true);
    settings.set_check_revocation_status(true);
    settings.set_check_crls(true);
    settings.set_revocation_max_age(std::time::Duration::from_secs(policy.max_crl_age_seconds));

    let mut target = PDVCertificate::try_from(leaf.clone()).map_err(|_| Error::Path)?;
    target.parse_extensions(EXTS_OF_INTEREST);
    let mut paths = Vec::new();
    env.get_paths_for_target(&target, &mut paths, 0, toi)
        .map_err(|_| Error::Path)?;

    let mut failure = Error::Path;
    for path in paths {
        let signer = path
            .intermediates
            .last()
            .map_or_else(|| path.trust_anchor.decoded().spki(), |issuer| issuer.decoded().spki());
        if signer.fingerprint_bytes().map_err(|_| Error::Pki)? != policy.issuer_spki_sha256 {
            continue;
        }
        let mut results = CertificationPathResults::new();
        if validate_path_rfc5280(&env, &settings, &path, &mut results).is_err()
            || results.get_validation_status() != Some(PathValidationStatus::Valid)
        {
            continue;
        }
        failure = Error::Revocation;
        if check_revocation_local(&env, &settings, &path, &mut results).is_err() {
            continue;
        }
        let Some(crls) = results.get_crl() else {
            continue;
        };
        if crls.len() != path.intermediates.len() + 1 || crls.iter().any(Vec::is_empty) {
            continue;
        }
        let crl_deadline = crls
            .iter()
            .flatten()
            .map(|crl| {
                let freshness = crl.this_update.saturating_add(policy.max_crl_age_seconds);
                crl.next_update.map_or(now, |next| next.min(freshness))
            })
            .min()
            .ok_or(Error::Revocation)?;
        let mut deadline = path
            .intermediates
            .iter()
            .chain(std::iter::once(&path.target))
            .map(|cert| {
                cert.decoded()
                    .tbs_certificate()
                    .validity()
                    .not_after
                    .to_unix_duration()
                    .as_secs()
            })
            .fold(marker_deadline.min(crl_deadline), u64::min);
        if let Some(anchor) = certval::get_certificate_from_trust_anchor(path.trust_anchor.decoded()) {
            deadline = deadline.min(
                anchor
                    .tbs_certificate()
                    .validity()
                    .not_after
                    .to_unix_duration()
                    .as_secs(),
            );
        }
        if now < deadline {
            return Ok(Some(deadline));
        }
    }
    Err(failure)
}

#[cfg(test)]
mod tests {
    use der::DecodePem as _;
    use rstest::{fixture, rstest};

    use super::*;

    type Crl = CertificateList<x509_cert::certificate::Raw>;

    struct Fixture {
        root: Certificate,
        chain: [Certificate; 2],
        root_crl: Crl,
        issuer_crl: Crl,
        policy: GovernmentIdPolicy,
        now: u64,
        deadline: u64,
    }

    impl Fixture {
        fn environment(&self, crls: &[Crl]) -> certval::PkiEnvironment {
            let anchors = [TrustAnchorChoice::Certificate(self.root.clone())];
            super::super::prepare_environment(&anchors, &[], crls).unwrap()
        }

        fn fresh_environment(&self) -> certval::PkiEnvironment {
            self.environment(&[self.root_crl.clone(), self.issuer_crl.clone()])
        }
    }

    #[fixture]
    fn pki() -> Fixture {
        let root = Certificate::from_pem(include_str!("../../tests/fixtures/government-id/root.pem")).unwrap();
        let issuer = Certificate::from_pem(include_str!("../../tests/fixtures/government-id/issuer.pem")).unwrap();
        let leaf = Certificate::from_pem(include_str!("../../tests/fixtures/government-id/leaf.pem")).unwrap();
        let root_crl = Crl::from_pem(include_str!("../../tests/fixtures/government-id/root.crl.pem")).unwrap();
        let issuer_crl = Crl::from_pem(include_str!("../../tests/fixtures/government-id/issuer.crl.pem")).unwrap();
        let root_updated_at = certval::get_crl_info(&root_crl).unwrap().this_update;
        let issuer_updated_at = certval::get_crl_info(&issuer_crl).unwrap().this_update;
        let policy = GovernmentIdPolicy {
            marker_oid: ObjectIdentifier::new_unwrap("1.2.3.4"),
            domain: "wire.example".into(),
            issuer_spki_sha256: issuer
                .tbs_certificate()
                .subject_public_key_info()
                .fingerprint_bytes()
                .unwrap(),
            max_check_age_seconds: 100_000_000,
            max_crl_age_seconds: 600,
        };
        let now = root_updated_at.max(issuer_updated_at) + 60;
        let deadline = root_updated_at.min(issuer_updated_at) + policy.max_crl_age_seconds;
        Fixture {
            root,
            chain: [leaf, issuer],
            root_crl,
            issuer_crl,
            policy,
            now,
            deadline,
        }
    }

    #[rstest]
    fn fresh_crls_set_the_recheck_deadline(pki: Fixture) {
        assert_eq!(
            evaluate(
                &pki.fresh_environment(),
                &pki.chain,
                "wire.example",
                &pki.policy,
                pki.now
            )
            .unwrap(),
            Some(pki.deadline)
        );
    }

    #[rstest]
    fn crls_are_stale_at_the_recheck_deadline(pki: Fixture) {
        assert!(matches!(
            evaluate(
                &pki.fresh_environment(),
                &pki.chain,
                "wire.example",
                &pki.policy,
                pki.deadline
            ),
            Err(GovernmentIdError::Revocation)
        ));
    }

    #[rstest]
    fn rejects_a_domain_outside_the_policy(pki: Fixture) {
        assert!(matches!(
            evaluate(
                &pki.fresh_environment(),
                &pki.chain,
                "different.example",
                &pki.policy,
                pki.now
            ),
            Err(GovernmentIdError::Domain)
        ));
    }

    #[rstest]
    fn rejects_a_path_when_only_the_root_key_is_authorized(pki: Fixture) {
        let mut pki = pki;
        pki.policy.issuer_spki_sha256 = pki
            .root
            .tbs_certificate()
            .subject_public_key_info()
            .fingerprint_bytes()
            .unwrap();
        assert!(matches!(
            evaluate(
                &pki.fresh_environment(),
                &pki.chain,
                "wire.example",
                &pki.policy,
                pki.now
            ),
            Err(GovernmentIdError::Path)
        ));
    }

    #[rstest]
    #[case::missing_intermediate_crl(None, include_str!("../../tests/fixtures/government-id/issuer.crl.pem"))]
    #[case::revoked_leaf(Some(include_str!("../../tests/fixtures/government-id/root.crl.pem")), include_str!("../../tests/fixtures/government-id/revoked.crl.pem"))]
    #[case::revoked_intermediate(Some(include_str!("../../tests/fixtures/government-id/revoked-issuer.crl.pem")), include_str!("../../tests/fixtures/government-id/issuer.crl.pem"))]
    fn rejects_insufficient_revocation_evidence(
        pki: Fixture,
        #[case] root_crl: Option<&str>,
        #[case] issuer_crl: &str,
    ) {
        let crls: Vec<_> = root_crl
            .into_iter()
            .chain([issuer_crl])
            .map(|pem| Crl::from_pem(pem).unwrap())
            .collect();
        assert!(matches!(
            evaluate(
                &pki.environment(&crls),
                &pki.chain,
                "wire.example",
                &pki.policy,
                pki.now
            ),
            Err(GovernmentIdError::Revocation)
        ));
    }
}
