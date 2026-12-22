//! Typed errors. None of them carries a key, a host name from a file, or server text beyond
//! algorithm names, and those pass through [`algorithm_name`] first, so they are safe to log
//! and to show.

use std::io;
use std::path::PathBuf;

/// A key or certificate could not be read.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum KeyError {
    /// The blob is larger than [`crate::MAX_KEY_BLOB`].
    #[error("the key is {len} bytes, more than the {max} allowed")]
    TooLarge {
        /// Its length (approximate when it came as Base64).
        len: usize,
        /// The limit.
        max: usize,
    },
    /// The SSH encoding is malformed.
    #[error("the key is malformed")]
    Malformed(#[source] ssh_key::Error),
    /// A `.pub`-style line does not have a type and a Base64 field.
    #[error("the key line does not have a type and a key")]
    NotOneLine,
    /// The Base64 field is not valid Base64.
    #[error("the key is not valid Base64")]
    BadBase64,
    /// The type named on the line is not the type encoded in the key.
    #[error("the line says {named} but the key is {encoded}")]
    TypeMismatch {
        /// The type the line names.
        named: String,
        /// The type inside the key.
        encoded: String,
    },
    /// A certificate was given where a plain key was expected.
    #[error("a certificate was given where a plain key was expected")]
    UnexpectedCertificate,
    /// A key type OpenSSH 10.6 does not use for host keys (DSA, which OpenSSH 10 removed, or a
    /// type unknown to us).
    #[error("the key type {0} is not supported")]
    UnsupportedType(String),
    /// An RSA key shorter than 1,024 or longer than 16,384 bits, which OpenSSH 10.6 refuses to
    /// read (`sshkey_check_rsa_length`, `SSHBUF_MAX_BIGNUM`).
    #[error("the RSA key has {bits} bits, outside the 1024 to 16384 OpenSSH reads")]
    RsaKeyLength {
        /// The size of its modulus.
        bits: u64,
    },
    /// The certificate's CA key is not a usable plain key.
    #[error("the certificate authority's key is not supported")]
    BadCertificateAuthority,
    /// More than 256 principals (OpenSSH's `SSHKEY_CERT_MAX_PRINCIPALS`).
    #[error("the certificate lists too many names")]
    TooManyPrincipals,
    /// The CA signature does not verify over the certificate.
    #[error("the certificate's signature is not valid")]
    BadCertificateSignature,
}

/// A known_hosts file could not be read or written.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum KnownHostsError {
    /// Reading a file failed (a missing file is not an error: it has no entries).
    #[error("could not read {}", path.display())]
    Read {
        /// The file.
        path: PathBuf,
        /// What went wrong.
        #[source]
        source: io::Error,
    },
    /// A file is larger than [`crate::MAX_FILE_SIZE`].
    #[error("{} is larger than {max} bytes", path.display())]
    FileTooLarge {
        /// The file.
        path: PathBuf,
        /// The limit.
        max: u64,
    },
    /// Writing my-cm's own file failed; the previous file is unchanged.
    #[error("could not save {}", path.display())]
    Write {
        /// The file.
        path: PathBuf,
        /// What went wrong.
        #[source]
        source: io::Error,
    },
    /// A host name or alias is empty, longer than 1,024 bytes, or holds whitespace, control
    /// characters or brackets.
    #[error("the host name is not valid")]
    InvalidHostName,
    /// The host name cannot be written to a known_hosts file: it is empty, too long, or holds
    /// a character OpenSSH refuses to record (`@?*#[]|'"\`, spaces, commas, control
    /// characters). The key can still be trusted for this connection only.
    #[error("this host name cannot be saved in known hosts")]
    UnsavableHostName,
    /// A key could not be encoded for writing.
    #[error("the key could not be written")]
    Key(#[from] KeyError),
    /// Other writers of my-cm's known_hosts (threads of this process or other my-cm processes)
    /// kept this one waiting for more than ten seconds. Nothing was written; trying again is
    /// safe.
    #[error("the known hosts file is busy; try again")]
    Busy,
    /// "Trust" was asked for a host whose saved key is now a different one (another my-cm
    /// window, or the user, saved it in between). Nothing was written; the host-key-changed
    /// screen and [`crate::KnownHosts::replace`] decide that case.
    #[error("another key was saved for this host in the meantime")]
    KeyChangedMeanwhile,
    /// "Trust" was asked for a key that is revoked for this host. Nothing was written.
    #[error("this key is revoked for this host")]
    KeyRevoked,
    /// A `RevokedHostKeys` file is set but cannot be read or is not a valid key revocation
    /// list or key list. Like OpenSSH, no host key is accepted then.
    #[error("the revoked keys file {} cannot be used: {reason}", path.display())]
    RevokedKeysFile {
        /// The file.
        path: PathBuf,
        /// Why (a fixed description, never file contents).
        reason: String,
    },
}

/// A server- or file-chosen algorithm name made safe to show: kept when it is 1 to 64
/// characters of `A-Z a-z 0-9 @ . _ + -` (every name OpenSSH defines), else `unknown`.
#[must_use]
pub fn algorithm_name(name: &str) -> String {
    let safe = !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'@' | b'.' | b'_' | b'+' | b'-'));
    if safe {
        name.to_owned()
    } else {
        "unknown".to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn algorithm_names_are_escaped() {
        assert_eq!(algorithm_name("ssh-ed25519"), "ssh-ed25519");
        assert_eq!(
            algorithm_name("sk-ecdsa-sha2-nistp256@openssh.com"),
            "sk-ecdsa-sha2-nistp256@openssh.com"
        );
        for bad in ["", "a b", "a\u{1b}[2J", "\u{202e}x", "a/b", &"a".repeat(65)] {
            assert_eq!(algorithm_name(bad), "unknown", "{bad:?}");
        }
    }
}
