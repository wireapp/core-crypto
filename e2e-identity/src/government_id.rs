//! Certificate evidence for the government ID check.

use const_oid::ObjectIdentifier;
use der::{AnyRef, Decode as _, Reader as _, asn1::GeneralizedTime};
use x509_cert::{Certificate, ext::Extension};

/// The time window asserted by the issuing CA, in Unix seconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GovernmentIdCheck {
    pub checked_at: u64,
    pub valid_until: u64,
}

/// An extension with the configured policy OID could not be decoded.
#[derive(Debug, thiserror::Error)]
pub enum MarkerError {
    #[error("duplicate government ID extension")]
    Duplicate,
    #[error("government ID extension must be non-critical")]
    Critical,
    #[error("malformed government ID extension")]
    Der(#[from] der::Error),
    #[error("government ID extension has an empty or reversed interval")]
    InvalidInterval,
}

/// Read the non-critical government ID extension for the configured v1 policy.
pub fn read_marker(cert: &Certificate, policy_oid: ObjectIdentifier) -> Result<Option<GovernmentIdCheck>, MarkerError> {
    read_extensions(
        cert.tbs_certificate().extensions().map_or(&[], Vec::as_slice),
        policy_oid,
    )
}

fn read_extensions(
    extensions: &[Extension],
    policy_oid: ObjectIdentifier,
) -> Result<Option<GovernmentIdCheck>, MarkerError> {
    let mut matching = extensions.iter().filter(|extension| extension.extn_id == policy_oid);
    let Some(extension) = matching.next() else {
        return Ok(None);
    };
    if matching.next().is_some() {
        return Err(MarkerError::Duplicate);
    }
    if extension.critical {
        return Err(MarkerError::Critical);
    }
    let (checked_at, valid_until) = AnyRef::from_der(extension.extn_value.as_bytes())?.sequence(|reader| {
        let start = reader.decode::<GeneralizedTime>()?.to_unix_duration().as_secs();
        let end = reader.decode::<GeneralizedTime>()?.to_unix_duration().as_secs();
        Ok::<_, der::Error>((start, end))
    })?;
    if checked_at >= valid_until {
        return Err(MarkerError::InvalidInterval);
    }
    Ok(Some(GovernmentIdCheck {
        checked_at,
        valid_until,
    }))
}

#[cfg(test)]
mod tests {
    use der::asn1::OctetString;

    use super::*;

    const POLICY: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.3.4");
    const WINDOW: &[u8] = b"\x30\x22\x18\x0f20261208000000Z\x18\x0f20261208000100Z";

    fn extension(bytes: &[u8]) -> Extension {
        Extension {
            extn_id: POLICY,
            critical: false,
            extn_value: OctetString::new(bytes).unwrap(),
        }
    }

    #[test]
    fn reads_only_the_configured_extension() {
        let mut unrelated = extension(b"unrelated");
        unrelated.extn_id = ObjectIdentifier::new_unwrap("1.2.3.5");
        assert_eq!(read_extensions(&[unrelated.clone()], POLICY).unwrap(), None);
        let marker = read_extensions(&[unrelated, extension(WINDOW)], POLICY)
            .unwrap()
            .unwrap();
        assert_eq!(marker.checked_at, 1_796_688_000);
        assert_eq!(marker.valid_until - marker.checked_at, 60);
    }

    #[test]
    fn rejects_invalid_markers() {
        let valid = extension(WINDOW);
        assert!(matches!(
            read_extensions(&[valid.clone(), valid], POLICY),
            Err(MarkerError::Duplicate)
        ));
        let mut critical = extension(WINDOW);
        critical.critical = true;
        assert!(matches!(
            read_extensions(&[critical], POLICY),
            Err(MarkerError::Critical)
        ));
        for malformed in [
            b"".as_slice(),
            &WINDOW[..WINDOW.len() - 1],
            &[WINDOW, b"\x05\x00"].concat(),
        ] {
            assert!(matches!(
                read_extensions(&[extension(malformed)], POLICY),
                Err(MarkerError::Der(_))
            ));
        }
        let empty = b"\x30\x22\x18\x0f20261208000000Z\x18\x0f20261208000000Z";
        assert!(matches!(
            read_extensions(&[extension(empty)], POLICY),
            Err(MarkerError::InvalidInterval)
        ));
    }
}
