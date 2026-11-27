use std::{
    borrow::{Borrow, Cow},
    fmt,
    ops::Deref,
};

use uuid::Uuid;
use wire_e2e_identity::E2eiClientId;

use super::error::{Error, Result};
use crate::HISTORY_CLIENT_ID_PREFIX;

/// A Client identifier
///
/// A unique identifier for clients. A client is an identifier for each App a user is using, such as desktop,
/// mobile, etc. Users can have multiple clients.
/// More information [here](https://messaginglayersecurity.rocks/mls-architecture/draft-ietf-mls-architecture.html#name-group-members-and-clients)
#[derive(
    core_crypto_macros::Debug, Clone, Eq, PartialOrd, Ord, Hash, derive_more::Into, serde::Serialize, serde::Deserialize,
)]
#[sensitive]
pub struct ClientId(Vec<u8>);

pub struct DeserializedClientId {
    pub user_id: Uuid,
    pub device_id: u64,
    pub domain: String,
}

impl ClientId {
    /// user-id & device-id separator
    pub const DELIMITER: &'static str = ":";
    /// seperator between a user's device and domain
    pub const DOMAIN_SEPERATOR: &'static str = "@";
    /// Encode a device id the way it appears within a client id: unpadded lowercase hex.
    ///
    /// This is the single definition of that encoding, so that anything rendering a device id as
    /// part of a client id reproduces the bytes of the [`ClientId`] it came from.
    ///
    /// It must stay unpadded. `rusty_jwt_tools` uses the same encoding for the `wireapp://` SAN of
    /// an E2EI certificate, and that URI is what `e2e-identity` sends to the ACME server, so the
    /// certificates already issued in the field carry this form. For an X509 credential the client
    /// id *is* the certificate's identity, so widening it here would put us out of step with them.
    //
    // Parsing is more lenient than this: [`Self::new_from_bytes`] accepts a zero-padded device id,
    // since other implementations may produce one.
    pub fn encode_device_id(device_id: u64) -> String {
        format!("{device_id:x}")
    }

    /// Create a new client ID.
    pub fn new(user_id: Uuid, device_id: u64, domain: &str) -> Self {
        let string = format!(
            "{user_id}{delimiter}{device_id}{seperator}{domain}",
            user_id = user_id.hyphenated(),
            delimiter = Self::DELIMITER,
            device_id = Self::encode_device_id(device_id),
            seperator = Self::DOMAIN_SEPERATOR
        );
        let bytes = string.into_bytes();
        #[cfg(debug_assertions)]
        Self::try_parse_bytes(&bytes).expect("client id format string is correct");
        Self(bytes)
    }

    /// In some cases, we still have a base64-encoded user id, e.g., certificates.
    pub(crate) fn try_from_str_with_base64_user_id(str_with_base64_user_id: &str) -> Result<Self> {
        E2eiClientId::try_from_qualified(str_with_base64_user_id)
            .map(ClientId::from_e2ei_client_id)
            .map_err(|_| Error::InvalidQualifiedClientId)
    }

    /// Parse the `wireapp://` URI in the subject alternative name of an E2EI certificate.
    ///
    /// The URI has the form `wireapp://{base64 user id}!{hex device id}@{domain}`, where the `!` may be
    /// percent-encoded. The device id is re-encoded, so a zero-padded one in the URI loses its padding.
    pub(crate) fn try_from_wire_uri(uri: &str) -> Result<Self> {
        E2eiClientId::try_from_uri(uri)
            .map(ClientId::from_e2ei_client_id)
            .map_err(|_| Error::InvalidQualifiedClientId)
    }

    fn from_e2ei_client_id(e2ei_client_id: E2eiClientId) -> Self {
        Self::new(e2ei_client_id.user_id, e2ei_client_id.device_id, &e2ei_client_id.domain)
    }

    pub(crate) fn new_ephemeral() -> Self {
        let user_id = Uuid::new_v4().hyphenated().to_string();
        let bytes = format!("{HISTORY_CLIENT_ID_PREFIX}{}{user_id}", Self::DELIMITER).into_bytes();
        Self(bytes)
    }

    /// Deserialize the client ID into its parts
    ///
    /// Fails for history client ids, as they don't have the `<user-id:device-id@domain>` format.
    pub fn deserialize(&self) -> Result<DeserializedClientId> {
        let (user_id, device_id, domain) = Self::try_parse_bytes(&self.0)?;
        let deserialized = DeserializedClientId {
            user_id,
            device_id,
            domain,
        };
        Ok(deserialized)
    }

    pub(crate) fn new_from_bytes(bytes: Vec<u8>) -> Result<Self> {
        Self::try_parse_bytes(&bytes)?;
        Ok(Self(bytes))
    }

    /// Deconstruct the format string created during intialization
    fn try_parse_bytes(bytes: &[u8]) -> Result<(Uuid, u64, String)> {
        let client_id = std::str::from_utf8(bytes).map_err(|_| Error::InvalidQualifiedClientId)?;
        let (user_id, rest) = client_id
            .split_once(Self::DELIMITER)
            .ok_or(Error::InvalidQualifiedClientId)?;
        let user_id = Self::parse_user_id(user_id)?;
        let (device_id, domain) = rest
            .split_once(Self::DOMAIN_SEPERATOR)
            .ok_or(Error::InvalidQualifiedClientId)?;
        let device_id = Self::parse_device_id(device_id)?;
        Ok((user_id, device_id, domain.to_owned()))
    }

    /// Parse the user id, assuming string representation of a UUIDv4.
    fn parse_user_id(user_id: &str) -> Result<Uuid> {
        Uuid::try_parse(user_id).map_err(|_| Error::InvalidQualifiedClientId)
    }

    fn parse_device_id(device_id: &str) -> Result<u64> {
        u64::from_str_radix(device_id, 16).map_err(|_| Error::InvalidQualifiedClientId)
    }

    #[cfg(test)]
    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Parse this into the representation required by the e2ei crate.
    ///
    /// Fails for history client ids, as they don't have the `<user-id:device-id@domain>` format.
    pub fn as_e2ei_client_id(&self) -> Result<E2eiClientId> {
        let (user_id, device_id, domain) = Self::try_parse_bytes(&self.0)?;
        let e2ei_client_id =
            E2eiClientId::try_new(user_id.to_string(), device_id, &domain).expect("parsing just succeeded");
        Ok(e2ei_client_id)
    }

    pub(crate) fn into_inner(self) -> Vec<u8> {
        self.0
    }
}

impl TryFrom<&[u8]> for ClientId {
    type Error = Error;

    fn try_from(value: &[u8]) -> Result<Self> {
        Self::try_parse_bytes(value)?;
        Ok(Self(value.into()))
    }
}

impl Deref for ClientId {
    type Target = ClientIdRef;

    fn deref(&self) -> &Self::Target {
        ClientIdRef::new(&self.0)
    }
}

impl AsRef<[u8]> for ClientId {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl AsRef<ClientIdRef> for ClientId {
    fn as_ref(&self) -> &ClientIdRef {
        ClientIdRef::new(&self.0)
    }
}

impl std::fmt::Display for ClientId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", hex::encode(self.0.as_slice()))
    }
}

impl<T> PartialEq<T> for ClientId
where
    ClientIdRef: PartialEq<T>,
{
    fn eq(&self, other: &T) -> bool {
        (**self).eq(other)
    }
}

// Needed for proteus tests
#[cfg(test)]
impl From<&str> for ClientId {
    fn from(value: &str) -> Self {
        Self(value.as_bytes().into())
    }
}

/// Reference to a [`ClientId`].
///
/// This type is `!Sized` and is only ever seen as a reference, like `str` or `[u8]`.
//
// pattern from https://stackoverflow.com/a/64990850
#[repr(transparent)]
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash, derive_more::Deref)]
pub struct ClientIdRef([u8]);

impl ClientIdRef {
    /// Creates a `ClientId` Ref, needed to implement `Borrow<ClientIdRef>` for `T`
    pub fn new<Bytes>(bytes: &Bytes) -> &ClientIdRef
    where
        Bytes: AsRef<[u8]> + ?Sized,
    {
        // safety: because of `repr(transparent)` we know that `ClientIdRef` has a memory layout
        // identical to `[u8]`, so we can perform this cast
        unsafe { &*(bytes.as_ref() as *const [u8] as *const ClientIdRef) }
    }

    /// View this reference as a byte slice
    pub fn as_slice(&self) -> &[u8] {
        self.as_ref()
    }
}

impl<'a> From<&'a [u8]> for &'a ClientIdRef {
    fn from(value: &'a [u8]) -> Self {
        ClientIdRef::new(value)
    }
}

impl<'a> From<&'a Vec<u8>> for &'a ClientIdRef {
    fn from(value: &'a Vec<u8>) -> Self {
        ClientIdRef::new(value.as_slice())
    }
}

impl Borrow<ClientIdRef> for ClientId {
    fn borrow(&self) -> &ClientIdRef {
        ClientIdRef::new(&self.0)
    }
}

impl Borrow<ClientIdRef> for &'_ ClientId {
    fn borrow(&self) -> &ClientIdRef {
        ClientIdRef::new(&*self.0)
    }
}

impl ToOwned for ClientIdRef {
    type Owned = ClientId;

    fn to_owned(&self) -> Self::Owned {
        ClientId(self.0.to_owned())
    }
}

impl AsRef<[u8]> for ClientIdRef {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl<'a> From<&'a ClientIdRef> for Cow<'a, [u8]> {
    fn from(value: &'a ClientIdRef) -> Self {
        Cow::Borrowed(value.as_ref())
    }
}

impl PartialEq<ClientId> for ClientIdRef {
    fn eq(&self, other: &ClientId) -> bool {
        &self.0 == other.as_slice()
    }
}

impl PartialEq<[u8]> for ClientIdRef {
    fn eq(&self, other: &[u8]) -> bool {
        &self.0 == other
    }
}

impl PartialEq<&'_ [u8]> for ClientIdRef {
    fn eq(&self, other: &&'_ [u8]) -> bool {
        &self.0 == *other
    }
}

impl std::fmt::Display for ClientIdRef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", hex::encode(&self.0))
    }
}

macro_rules! impl_eq {
    ($( $t:ty => |$self:ident, $other:ident| $impl:expr ; )+) => {
        $(
            impl PartialEq<$t> for ClientIdRef {
                fn eq(&self, other: &$t) -> bool {
                    let $self = self;
                    let $other = other;
                    $impl
                }
            }

            impl PartialEq<ClientIdRef> for $t {
                fn eq(&self, other: &ClientIdRef) -> bool {
                    other.eq(self)
                }
            }

            impl PartialEq<$t> for &'_ ClientIdRef {
                fn eq(&self, other: &$t) -> bool {
                    let $self = self;
                    let $other = other;
                    $impl
                }
            }

            impl PartialEq<&'_ ClientIdRef> for $t {
                fn eq(&self, other: &&'_ ClientIdRef) -> bool {
                    other.eq(self)
                }
            }
        )+
    };
}

impl_eq!(
    Vec<u8> => |me, other| me.0.eq(other.as_slice());
    Cow<'_, ClientIdRef> => |me, other| me.eq(&other.as_slice());
);

// we can't use `core_crypto_macros::Debug` to generate this because `ClientIdRef: !Sized`,
// and the `log` crate maintainers did not explicitly opt-in to allowing `!Sized` in their
// `Value::from_debug` impl, even though it might make sense to.
//
// this has the consequence that we can't natively log a `ClientIdRef` as a value;
// if we want to, we have to do `id_ref.to_owned()`. Which might be ok.
impl fmt::Debug for ClientIdRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("ClientIdRef")
            .field(&obfuscate::Obfuscated::from(&self.0))
            .finish()
    }
}

#[cfg(test)]
impl ClientId {
    pub(crate) fn as_user_id(&self) -> Uuid {
        self.deserialize().unwrap().user_id
    }

    pub(crate) fn with_user(&self) -> (ClientId, Uuid) {
        (self.clone(), self.as_user_id())
    }
}

#[cfg(test)]
mod tests {
    use rstest::rstest;
    use uuid::Uuid;

    use super::ClientId;

    const USER_ID: Uuid = Uuid::from_u128(0x0195_7b1e_4f00_7c9b_8a3d_2e11_9c44_0d7f);
    const DOMAIN: &str = "wire.com";

    /// The device id inside a client id is unpadded lowercase hex.
    ///
    /// This has to stay in step with `rusty_jwt_tools`' `hex_encoded_device_id`, which is what
    /// encodes the device id into the `wireapp://` SAN of an E2EI certificate (see
    /// `e2e-identity`'s ACME identifier, which sends `to_uri()` to the ACME server). For an X509
    /// credential the client id *is* the certificate's identity, so padding here would put us out
    /// of step with every certificate already issued.
    #[rstest]
    #[case::zero(0x0, "0")]
    #[case::single_digit(0xf, "f")]
    #[case::full_width(0x8e64_2443_0d3b_28be, "8e6424430d3b28be")]
    #[case::max(u64::MAX, "ffffffffffffffff")]
    fn device_id_is_encoded_as_unpadded_hex(#[case] device_id: u64, #[case] expected: &str) {
        assert_eq!(ClientId::encode_device_id(device_id), expected);

        let client_id = ClientId::new(USER_ID, device_id, DOMAIN);
        assert_eq!(
            std::str::from_utf8(client_id.as_bytes()).unwrap(),
            format!("{}:{expected}@{DOMAIN}", USER_ID.hyphenated()),
        );
    }

    /// Whatever we render a client id as has to parse back to the same field values.
    #[rstest]
    #[case::zero(0x0)]
    #[case::single_digit(0xf)]
    #[case::two_digits(0x00ff)]
    #[case::full_width(0x8e64_2443_0d3b_28be)]
    #[case::max(u64::MAX)]
    fn client_id_round_trips_through_its_own_encoding(#[case] device_id: u64) {
        let client_id = ClientId::new(USER_ID, device_id, DOMAIN);
        let deserialized = client_id.deserialize().unwrap();

        assert_eq!(deserialized.user_id, USER_ID);
        assert_eq!(deserialized.device_id, device_id);
        assert_eq!(deserialized.domain, DOMAIN);
    }

    /// Parsing is lenient about padding even though we never produce it, so a zero-padded id from
    /// another implementation still resolves to the right device id. Note that it does not produce
    /// a byte-equal `ClientId`, because parsing preserves the input bytes.
    #[test]
    fn a_padded_device_id_still_parses() {
        let padded = format!("{}:000000000000000f@{DOMAIN}", USER_ID.hyphenated());
        let client_id =
            ClientId::new_from_bytes(padded.clone().into_bytes()).expect("a padded device id must still parse");

        assert_eq!(std::str::from_utf8(client_id.as_bytes()).unwrap(), padded);
        assert_eq!(client_id.deserialize().unwrap().device_id, 0xf);
        assert_ne!(client_id, ClientId::new(USER_ID, 0xf, DOMAIN));
    }

    #[rstest]
    #[case::qualified_client_id(
        "wireapp://ZHpLZLZMROeMWp4sJlL2XA!dee090f1ed94e4c8@wire.com",
        Some("647a4b64-b64c-44e7-8c5a-9e2c2652f65c:dee090f1ed94e4c8@wire.com")
    )]
    #[case::percent_decoded_before_splitting(
        "wireapp://ZHpLZLZMROeMWp4sJlL2XA%21dee090f1ed94e4c8@wire.com",
        Some("647a4b64-b64c-44e7-8c5a-9e2c2652f65c:dee090f1ed94e4c8@wire.com")
    )]
    #[case::padded_device_id_becomes_unpadded(
        "wireapp://ZHpLZLZMROeMWp4sJlL2XA!00000000000000ff@wire.com",
        Some("647a4b64-b64c-44e7-8c5a-9e2c2652f65c:ff@wire.com")
    )]
    #[case::another_scheme("https://ZHpLZLZMROeMWp4sJlL2XA!dee090f1ed94e4c8@wire.com", None)]
    #[case::device_id_not_hex("wireapp://ZHpLZLZMROeMWp4sJlL2XA!not-hex@wire.com", None)]
    #[case::handle_uri("wireapp://%40alice_wire@wire.com", None)]
    fn wire_uri_maps_to_the_expected_client_id(#[case] uri: &str, #[case] expected: Option<&str>) {
        let client_id = ClientId::try_from_wire_uri(uri).ok();
        assert_eq!(
            client_id.as_ref().map(|id| std::str::from_utf8(id.as_bytes()).unwrap()),
            expected
        );
    }
}
