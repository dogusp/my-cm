//! The arguments of `org.freedesktop.Application` calls, decoded with their limits checked as
//! they are read.
//!
//! Any program of the user can call the running instance. zbus reads a whole message (up to the
//! 128 MiB the D-Bus specification allows) before the interface sees it; that much cannot be
//! avoided. What these types avoid is turning it into far more: a plain `Vec<String>` or
//! `a{sv}` of millions of tiny entries would take several times the message's size. Here every
//! string is measured before it is copied, arrays stop at their limit, and values the instance
//! has no use for are skipped without being built.

use std::fmt;

use serde::de::{self, DeserializeSeed, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};
use zbus::{OwnedVariant, Signature, Type};

use crate::instance::{
    MAX_ACTION_NAME_LEN, MAX_URI_LEN, MAX_URIS, PlatformData, UntrustedLink, valid_token,
};

/// The most entries of the platform data that are read.
pub(crate) const MAX_PLATFORM_DATA_ENTRIES: usize = 64;
/// The longest key of the platform data, in bytes.
pub(crate) const MAX_PLATFORM_KEY_LEN: usize = 256;
/// The longest signature of a variant (the D-Bus limit).
const MAX_SIGNATURE_LEN: usize = 255;

/// The key of the XDG activation token (Wayland) in the platform data.
pub(crate) const ACTIVATION_TOKEN_KEY: &str = "activation-token";
/// The key of the X11 startup notification ID in the platform data.
pub(crate) const STARTUP_ID_KEY: &str = "desktop-startup-id";

/// A string of at most `max` bytes, measured before it is copied.
pub(crate) struct BoundedStr {
    pub(crate) max: usize,
    pub(crate) what: &'static str,
}

impl<'de> DeserializeSeed<'de> for BoundedStr {
    type Value = String;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<String, D::Error> {
        deserializer.deserialize_str(self)
    }
}

impl Visitor<'_> for BoundedStr {
    type Value = String;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} of at most {} bytes", self.what, self.max)
    }

    fn visit_str<E: de::Error>(self, value: &str) -> Result<String, E> {
        if value.len() > self.max {
            return Err(E::custom(format!(
                "{} is longer than {} bytes",
                self.what, self.max
            )));
        }
        Ok(value.to_owned())
    }
}

/// The links of `Open` (`as`).
pub(crate) struct WireLinks(pub(crate) Vec<UntrustedLink>);

impl Type for WireLinks {
    const SIGNATURE: &'static Signature = <Vec<String> as Type>::SIGNATURE;
}

impl<'de> Deserialize<'de> for WireLinks {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_seq(LinksVisitor)
    }
}

struct LinksVisitor;

impl<'de> Visitor<'de> for LinksVisitor {
    type Value = WireLinks;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "at most {MAX_URIS} links")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<WireLinks, A::Error> {
        // No capacity from the size hint: it comes from the caller.
        let mut links = Vec::new();
        while let Some(link) = seq.next_element_seed(BoundedStr {
            max: MAX_URI_LEN,
            what: "a link",
        })? {
            if links.len() == MAX_URIS {
                return Err(de::Error::custom(format!("more than {MAX_URIS} links")));
            }
            links.push(UntrustedLink::new(link).map_err(de::Error::custom)?);
        }
        Ok(WireLinks(links))
    }
}

/// The action name of `ActivateAction` (`s`).
pub(crate) struct WireActionName(pub(crate) String);

impl Type for WireActionName {
    const SIGNATURE: &'static Signature = <String as Type>::SIGNATURE;
}

impl<'de> Deserialize<'de> for WireActionName {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        BoundedStr {
            max: MAX_ACTION_NAME_LEN,
            what: "an action name",
        }
        .deserialize(deserializer)
        .map(WireActionName)
    }
}

/// The parameter of `ActivateAction` (`av`), skipped: my-cm's actions take none. More than the
/// one parameter the interface allows is refused.
pub(crate) struct WireIgnoredParameter;

impl Type for WireIgnoredParameter {
    const SIGNATURE: &'static Signature = <Vec<OwnedVariant> as Type>::SIGNATURE;
}

impl<'de> Deserialize<'de> for WireIgnoredParameter {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_seq(IgnoredParameterVisitor)
    }
}

struct IgnoredParameterVisitor;

impl<'de> Visitor<'de> for IgnoredParameterVisitor {
    type Value = WireIgnoredParameter;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("at most one action parameter")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<WireIgnoredParameter, A::Error> {
        let mut count = 0_usize;
        while seq.next_element::<IgnoredAny>()?.is_some() {
            count += 1;
            if count > 1 {
                return Err(de::Error::custom("an action takes at most one parameter"));
            }
        }
        Ok(WireIgnoredParameter)
    }
}

/// The platform data (`a{sv}`): only the two tokens are read, as strings that pass
/// [`valid_token`]; everything else is skipped.
pub(crate) struct WirePlatformData(pub(crate) PlatformData);

impl Type for WirePlatformData {
    const SIGNATURE: &'static Signature =
        <std::collections::HashMap<String, OwnedVariant> as Type>::SIGNATURE;
}

impl<'de> Deserialize<'de> for WirePlatformData {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_map(PlatformDataVisitor)
    }
}

struct PlatformDataVisitor;

impl<'de> Visitor<'de> for PlatformDataVisitor {
    type Value = WirePlatformData;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "platform data of at most {MAX_PLATFORM_DATA_ENTRIES} entries"
        )
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<WirePlatformData, A::Error> {
        let mut data = PlatformData::default();
        let mut entries = 0_usize;
        while let Some(key) = map.next_key_seed(BoundedStr {
            max: MAX_PLATFORM_KEY_LEN,
            what: "a platform data key",
        })? {
            entries += 1;
            if entries > MAX_PLATFORM_DATA_ENTRIES {
                return Err(de::Error::custom(format!(
                    "more than {MAX_PLATFORM_DATA_ENTRIES} platform data entries"
                )));
            }
            match key.as_str() {
                ACTIVATION_TOKEN_KEY => {
                    data.activation_token = map.next_value_seed(TokenVariant)?
                }
                STARTUP_ID_KEY => data.startup_id = map.next_value_seed(TokenVariant)?,
                _ => {
                    map.next_value::<IgnoredAny>()?;
                }
            }
        }
        Ok(WirePlatformData(data))
    }
}

/// A variant that holds a token: `Some` for a string that is a valid token, `None` for any other
/// string or type, which is skipped without being built.
struct TokenVariant;

impl<'de> DeserializeSeed<'de> for TokenVariant {
    type Value = Option<String>;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        // A variant reads as its signature, then its value.
        deserializer.deserialize_seq(self)
    }
}

impl<'de> Visitor<'de> for TokenVariant {
    type Value = Option<String>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a variant")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Option<String>, A::Error> {
        let signature = seq
            .next_element_seed(BoundedStr {
                max: MAX_SIGNATURE_LEN,
                what: "a signature",
            })?
            .ok_or_else(|| de::Error::custom("a variant without its signature"))?;
        if signature == "s" {
            Ok(seq.next_element_seed(Token)?.flatten())
        } else {
            seq.next_element::<IgnoredAny>()?;
            Ok(None)
        }
    }
}

/// A string that is a valid token, or `None` (never copied when it is not).
struct Token;

impl<'de> DeserializeSeed<'de> for Token {
    type Value = Option<String>;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_str(self)
    }
}

impl Visitor<'_> for Token {
    type Value = Option<String>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a token")
    }

    fn visit_str<E: de::Error>(self, value: &str) -> Result<Option<String>, E> {
        Ok(valid_token(value).then(|| value.to_owned()))
    }
}

/// The longest namespace or key of a portal setting that is read, in bytes.
const MAX_SETTING_NAME_LEN: usize = 256;

/// A `SettingChanged` signal of the Settings portal (`ssv`): the value only as a number, the
/// only type the appearance keys have; any other value is skipped without being built.
pub(crate) struct WireSetting {
    pub(crate) namespace: String,
    pub(crate) key: String,
    pub(crate) value: Option<u32>,
}

impl Type for WireSetting {
    const SIGNATURE: &'static Signature = <(String, String, OwnedVariant) as Type>::SIGNATURE;
}

impl<'de> Deserialize<'de> for WireSetting {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_tuple(3, SettingVisitor)
    }
}

struct SettingVisitor;

impl<'de> Visitor<'de> for SettingVisitor {
    type Value = WireSetting;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a namespace, a key and a value")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<WireSetting, A::Error> {
        let name = || BoundedStr {
            max: MAX_SETTING_NAME_LEN,
            what: "a setting name",
        };
        let missing = || de::Error::custom("a setting without its namespace, key or value");
        let namespace = seq.next_element_seed(name())?.ok_or_else(missing)?;
        let key = seq.next_element_seed(name())?.ok_or_else(missing)?;
        let value = seq.next_element_seed(UintVariant)?.ok_or_else(missing)?;
        Ok(WireSetting {
            namespace,
            key,
            value,
        })
    }
}

/// A variant holding a `u`, through any layers of variant: the portal's deprecated `Read`
/// answers with two, `ReadOne` and the signal with one. `None` for any other type, skipped
/// without being built.
pub(crate) struct WireUint(pub(crate) Option<u32>);

impl Type for WireUint {
    const SIGNATURE: &'static Signature = <OwnedVariant as Type>::SIGNATURE;
}

impl<'de> Deserialize<'de> for WireUint {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        UintVariant.deserialize(deserializer).map(WireUint)
    }
}

struct UintVariant;

impl<'de> DeserializeSeed<'de> for UintVariant {
    type Value = Option<u32>;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_seq(self)
    }
}

impl<'de> Visitor<'de> for UintVariant {
    type Value = Option<u32>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a variant")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Option<u32>, A::Error> {
        let signature = seq
            .next_element_seed(BoundedStr {
                max: MAX_SIGNATURE_LEN,
                what: "a signature",
            })?
            .ok_or_else(|| de::Error::custom("a variant without its signature"))?;
        match signature.as_str() {
            "u" => Ok(seq.next_element::<u32>()?),
            // Nesting is bounded by D-Bus (at most 64 variants deep).
            "v" => Ok(seq.next_element_seed(UintVariant)?.flatten()),
            _ => {
                seq.next_element::<IgnoredAny>()?;
                Ok(None)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use zbus::Variant;
    use zbus::wire::Endian;
    use zbus::wire::serialized::Context;

    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn decode<T>(value: &(impl serde::Serialize + zbus::DynamicType)) -> zbus::Result<T>
    where
        T: for<'de> Deserialize<'de> + Type,
    {
        let ctxt = Context::new(Endian::Little, 0);
        let data = zbus::wire::to_bytes(ctxt, value)?;
        Ok(data.deserialize_for_signature::<_, T>(T::SIGNATURE)?.0)
    }

    #[test]
    fn links_are_bounded_while_they_are_read() -> TestResult {
        let links = decode::<WireLinks>(&vec!["ssh://example.org", "vnc://h:5901"])?;
        assert_eq!(links.0.len(), 2);
        assert!(decode::<WireLinks>(&vec!["ssh://h"; MAX_URIS + 1]).is_err());
        assert!(decode::<WireLinks>(&vec!["x".repeat(MAX_URI_LEN + 1)]).is_err());
        assert!(decode::<WireLinks>(&vec!["ssh://a b"]).is_err());
        assert!(decode::<WireLinks>(&vec!["ssh://\u{202e}moc.live"]).is_err());
        // Millions of empty strings stop at the first one: an empty link is not a link.
        assert!(decode::<WireLinks>(&vec![""; 100_000]).is_err());
        Ok(())
    }

    #[test]
    fn platform_data_reads_only_valid_string_tokens() -> TestResult {
        let mut data: HashMap<&str, Variant<'_>> = HashMap::new();
        data.insert(ACTIVATION_TOKEN_KEY, Variant::from("token-1"));
        data.insert(STARTUP_ID_KEY, Variant::from(7_u32));
        data.insert(
            "cwd",
            Variant::from(zbus::wire::Array::from(vec![0_u8; 4096])),
        );
        let parsed = decode::<WirePlatformData>(&data)?.0;
        assert_eq!(parsed.activation_token.as_deref(), Some("token-1"));
        assert_eq!(parsed.startup_id, None);

        data.insert(STARTUP_ID_KEY, Variant::from("bad token"));
        data.insert(ACTIVATION_TOKEN_KEY, Variant::from("t\u{200b}"));
        let parsed = decode::<WirePlatformData>(&data)?.0;
        assert_eq!(parsed, PlatformData::default());

        // A huge value under a token key is skipped, not built.
        let mut huge: HashMap<&str, Variant<'_>> = HashMap::new();
        huge.insert(
            ACTIVATION_TOKEN_KEY,
            Variant::from(zbus::wire::Array::from(vec![1_u32; 1 << 20])),
        );
        assert_eq!(
            decode::<WirePlatformData>(&huge)?.0,
            PlatformData::default()
        );
        Ok(())
    }

    #[test]
    fn platform_data_entries_and_keys_are_bounded() -> TestResult {
        let many: HashMap<String, Variant<'_>> = (0..=MAX_PLATFORM_DATA_ENTRIES)
            .map(|i| (format!("key-{i}"), Variant::from(1_u32)))
            .collect();
        assert!(decode::<WirePlatformData>(&many).is_err());
        let mut long: HashMap<String, Variant<'_>> = HashMap::new();
        long.insert("k".repeat(MAX_PLATFORM_KEY_LEN + 1), Variant::from(1_u32));
        assert!(decode::<WirePlatformData>(&long).is_err());
        Ok(())
    }

    #[test]
    fn action_names_and_parameters_are_bounded() -> TestResult {
        assert_eq!(
            decode::<WireActionName>(&"quick-connect")?.0,
            "quick-connect"
        );
        assert!(decode::<WireActionName>(&"a".repeat(MAX_ACTION_NAME_LEN + 1)).is_err());
        decode::<WireIgnoredParameter>(&Vec::<Variant<'_>>::new())?;
        decode::<WireIgnoredParameter>(&vec![Variant::from("work")])?;
        assert!(
            decode::<WireIgnoredParameter>(&vec![Variant::from(1_u32), Variant::from(2_u32)])
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn settings_read_numbers_through_any_layers_of_variant() -> TestResult {
        assert_eq!(decode::<WireUint>(&Variant::from(2_u32))?.0, Some(2));
        let twice = Variant::Variant(Box::new(Variant::from(1_u32)));
        assert_eq!(decode::<WireUint>(&twice)?.0, Some(1));
        assert_eq!(decode::<WireUint>(&Variant::from("dark"))?.0, None);
        assert_eq!(decode::<WireUint>(&Variant::from(1_i32))?.0, None);
        let big = Variant::from(zbus::wire::Array::from(vec![1_u32; 1 << 20]));
        assert_eq!(decode::<WireUint>(&big)?.0, None);

        let setting = decode::<WireSetting>(&(
            "org.freedesktop.appearance",
            "color-scheme",
            Variant::from(1_u32),
        ))?;
        assert_eq!(setting.namespace, "org.freedesktop.appearance");
        assert_eq!(setting.key, "color-scheme");
        assert_eq!(setting.value, Some(1));
        assert!(
            decode::<WireSetting>(&(
                "x".repeat(MAX_SETTING_NAME_LEN + 1),
                "k",
                Variant::from(1_u32)
            ))
            .is_err()
        );
        Ok(())
    }
}
