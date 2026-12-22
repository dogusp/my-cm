//! Hashed host names in known_hosts (`HashKnownHosts`, `ssh-keygen -H`): `|1|<salt>|<hash>`,
//! where `<hash>` is HMAC-SHA1 keyed with the 20-byte salt over the host name, both in Base64
//! (OpenSSH `hostfile.c`: `extract_salt`, `host_hash`, `match_maybe_hashed`).

use base64ct::{Base64, Encoding};
use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;

/// The prefix of a hashed name (`HASH_MAGIC`).
pub(crate) const MAGIC: &[u8] = b"|1|";
/// SHA-1's output size: the salt and the hash are both this long.
const SHA1_LEN: usize = 20;
/// OpenSSH refuses an encoded salt longer than this (`extract_salt`).
const MAX_ENCODED_SALT: usize = 1024;

/// A hashed name field could not be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct BadHash;

/// Whether `host` matches the hashed field `field` (which starts with `|`).
///
/// Like OpenSSH, the field matches only if it equals, byte for byte, the canonical encoding of
/// the salt and the HMAC computed now; a field that cannot be read is an error, and the line is
/// skipped as damaged.
pub(crate) fn matches(host: &str, field: &[u8]) -> Result<bool, BadHash> {
    let rest = field.strip_prefix(MAGIC).ok_or(BadHash)?;
    let delimiter = rest.iter().position(|&b| b == b'|').ok_or(BadHash)?;
    let encoded_salt = &rest[..delimiter];
    if encoded_salt.is_empty() || encoded_salt.len() > MAX_ENCODED_SALT {
        return Err(BadHash);
    }
    let mut salt = [0u8; SHA1_LEN];
    let decoded = Base64::decode(encoded_salt, &mut salt).map_err(|_| BadHash)?;
    if decoded.len() != SHA1_LEN {
        return Err(BadHash);
    }
    let expected = encode(&salt, host)?;
    Ok(expected.as_bytes() == field)
}

/// `host_hash`: the field OpenSSH writes for `host` with `salt`.
///
/// HMAC takes keys of any length, so keying never fails in practice; the error is passed on
/// rather than assumed away.
pub(crate) fn encode(salt: &[u8; SHA1_LEN], host: &str) -> Result<String, BadHash> {
    let mut mac = <Hmac<Sha1> as KeyInit>::new_from_slice(salt).map_err(|_| BadHash)?;
    mac.update(host.as_bytes());
    let digest = mac.finalize().into_bytes();
    let mut out = String::with_capacity(3 + 28 + 1 + 28);
    out.push_str("|1|");
    out.push_str(&Base64::encode_string(salt));
    out.push('|');
    out.push_str(&Base64::encode_string(&digest));
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let salt = [7u8; 20];
        let field = encode(&salt, "web.example.org").unwrap();
        assert!(field.starts_with("|1|BwcH"));
        assert_eq!(matches("web.example.org", field.as_bytes()), Ok(true));
        assert_eq!(matches("web2.example.org", field.as_bytes()), Ok(false));
    }

    #[test]
    fn damaged_fields_are_errors() {
        assert_eq!(matches("h", b"|2|abc|def"), Err(BadHash));
        assert_eq!(matches("h", b"|1|"), Err(BadHash));
        assert_eq!(matches("h", b"|1||x"), Err(BadHash));
        assert_eq!(matches("h", b"|1|AAAA|BBBB"), Err(BadHash));
        // A salt of the wrong length (16 bytes, not 20).
        assert_eq!(matches("h", b"|1|AAAAAAAAAAAAAAAAAAAAAA==|x"), Err(BadHash));
    }

    #[test]
    fn a_non_canonical_hash_does_not_match() {
        let salt = [1u8; 20];
        let mut field = encode(&salt, "h").unwrap().into_bytes();
        // Change the last Base64 digit of the hash.
        let last = field.len() - 2;
        field[last] = if field[last] == b'A' { b'B' } else { b'A' };
        assert_eq!(matches("h", &field), Ok(false));
    }
}
