//! Whether a host certificate is valid for a host now, after its CA was found trusted for that
//! host: OpenSSH 10.6p1's `sshkey_cert_check_host` and `sshkey_cert_check_authority`, in their
//! order (`sshkey.c`).

use std::fmt;

use crate::key::{CertificateKind, HostCertificate};
use crate::pattern::{ListMatch, match_pattern, match_pattern_list};

/// The CA signature algorithms accepted by default: OpenSSH 10.6p1's `CASignatureAlgorithms`
/// default (`ssh_config(5)`). SHA-1 RSA (`ssh-rsa`) is not in it.
pub const DEFAULT_CA_SIGNATURE_ALGORITHMS: &str = "ssh-ed25519,ecdsa-sha2-nistp256,\
ecdsa-sha2-nistp384,ecdsa-sha2-nistp521,sk-ssh-ed25519@openssh.com,\
sk-ecdsa-sha2-nistp256@openssh.com,rsa-sha2-512,rsa-sha2-256,ssh-mldsa44-ed25519";

/// Why a certificate signed by a trusted CA was still not accepted.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum CertificateProblem {
    /// It is a user certificate, not a host certificate.
    NotAHostCertificate,
    /// Its validity starts later (seconds since the Unix epoch).
    NotYetValid {
        /// The start of its validity.
        valid_after: u64,
    },
    /// Its validity has ended (seconds since the Unix epoch).
    Expired {
        /// The first second it is no longer valid.
        valid_before: u64,
    },
    /// It lists no host names; OpenSSH 10.6 refuses such host certificates.
    NoPrincipals,
    /// The host name is not among its principals.
    NameNotListed {
        /// The name that was checked (the host key alias or the host name).
        name: String,
        /// The names it lists (written by the CA: show as plain text).
        principals: Vec<String>,
    },
    /// It carries critical options; none is defined for host certificates, so OpenSSH refuses
    /// any.
    CriticalOptions(Vec<String>),
    /// The CA signed it with an algorithm not allowed (`CASignatureAlgorithms`), such as
    /// SHA-1 RSA.
    SignatureAlgorithm(String),
}

impl fmt::Display for CertificateProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotAHostCertificate => f.write_str("it is not a host certificate"),
            Self::NotYetValid { .. } => f.write_str("it is not valid yet"),
            Self::Expired { .. } => f.write_str("it has expired"),
            Self::NoPrincipals => f.write_str("it does not name any host"),
            Self::NameNotListed { .. } => f.write_str("it does not name this host"),
            Self::CriticalOptions(_) => f.write_str("it has critical options"),
            Self::SignatureAlgorithm(algorithm) => write!(
                f,
                "its signature algorithm {} is not allowed",
                crate::error::algorithm_name(algorithm)
            ),
        }
    }
}

/// Checks a certificate whose CA is trusted for `name` (the host key alias, or the host name
/// lower-cased) at `now` (seconds since the Unix epoch).
///
/// `allowed_signatures` is an OpenSSH algorithm pattern list such as
/// [`DEFAULT_CA_SIGNATURE_ALGORITHMS`]. Principals may hold `*` and `?` wildcards (OpenSSH
/// matches them as patterns for host certificates).
pub(crate) fn check_host_certificate(
    certificate: &HostCertificate,
    name: &str,
    now: u64,
    allowed_signatures: &str,
) -> Result<(), CertificateProblem> {
    if certificate.kind() != CertificateKind::Host {
        return Err(CertificateProblem::NotAHostCertificate);
    }
    if now < certificate.valid_after() {
        return Err(CertificateProblem::NotYetValid {
            valid_after: certificate.valid_after(),
        });
    }
    if now >= certificate.valid_before() {
        return Err(CertificateProblem::Expired {
            valid_before: certificate.valid_before(),
        });
    }
    if certificate.principals().is_empty() {
        return Err(CertificateProblem::NoPrincipals);
    }
    if !certificate
        .principals()
        .iter()
        .any(|principal| match_pattern(name.as_bytes(), principal.as_bytes()))
    {
        return Err(CertificateProblem::NameNotListed {
            name: name.to_owned(),
            principals: certificate.principals().to_vec(),
        });
    }
    if !certificate.critical_options().is_empty() {
        return Err(CertificateProblem::CriticalOptions(
            certificate.critical_options().to_vec(),
        ));
    }
    let algorithm = certificate.signature_algorithm();
    if !certificate.signature_verified()
        || match_pattern_list(algorithm.as_bytes(), allowed_signatures.as_bytes(), false)
            != ListMatch::Positive
    {
        return Err(CertificateProblem::SignatureAlgorithm(
            crate::error::algorithm_name(algorithm),
        ));
    }
    Ok(())
}
