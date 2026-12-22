//! The errors of every request. None of them holds a secret or a response body: text the server
//! wrote is kept only as [`ServerText`] (bounded, escaped), and parse errors name what was being
//! read, never its content.

use std::time::Duration;

use crate::address::AddressError;
use crate::json::{MAX_JSON_DEPTH, Malformed};
use crate::text::ServerText;

/// Where a request stopped.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The address, a namespace, a mount, a path or a name was refused before anything was sent.
    #[error(transparent)]
    Address(#[from] AddressError),
    /// The TLS handshake failed.
    #[error(transparent)]
    Tls(#[from] TlsError),
    /// The connection failed or closed (`kind` is the I/O error's kind; nothing else is kept).
    #[error("the connection to the server failed ({kind})")]
    Connection {
        /// The kind of the I/O error.
        kind: std::io::ErrorKind,
    },
    /// The server answered something that is not HTTP/1.1, or broke a limit on headers.
    #[error("the server's answer was not valid HTTP")]
    Http,
    /// No answer within the time allowed.
    #[error("the server did not answer within {} s ({stage})", .after.as_secs())]
    Timeout {
        /// What was being waited for.
        stage: Stage,
        /// How long was waited.
        after: Duration,
    },
    /// The answer was larger than allowed.
    #[error("the server's answer was larger than {limit} bytes")]
    ResponseTooLarge {
        /// The limit in bytes.
        limit: usize,
    },
    /// The answer nested deeper than [`MAX_JSON_DEPTH`].
    #[error("the server's answer nests deeper than {MAX_JSON_DEPTH} levels")]
    TooDeep,
    /// The answer was not the JSON Vault sends for this request.
    #[error(transparent)]
    Malformed(#[from] Malformed),
    /// The server redirected to another server; redirects are followed only to the same scheme,
    /// host and port (a standby node redirects to the active node: use the active node's or the
    /// load balancer's address).
    #[error("the server redirected to another server ({target})")]
    RedirectedElsewhere {
        /// Where it pointed, escaped.
        target: ServerText,
    },
    /// More than [`crate::MAX_REDIRECTS`] redirects, or one without a usable `Location`.
    #[error("the server redirected too often or without a usable target")]
    BadRedirect,
    /// Vault refused the request; `status` is its HTTP status.
    #[error("{} (HTTP {status}){}", .kind.describe(), if .messages.is_empty() { String::new() } else { format!(": {}", .messages) })]
    Server {
        /// What the status means.
        kind: ServerErrorKind,
        /// The HTTP status.
        status: u16,
        /// Vault's messages, bounded and escaped.
        messages: ServerText,
    },
    /// The KV version asked for was deleted (it can be undeleted in Vault).
    #[error("this version of the secret was deleted")]
    VersionDeleted,
    /// The KV version asked for was destroyed for good.
    #[error("this version of the secret was destroyed")]
    VersionDestroyed,
    /// The sign-in needs a second factor (Vault's login MFA), which my-cm does not offer yet.
    #[error("the sign-in needs a second factor (login MFA), which my-cm does not support yet")]
    MfaRequired,
    /// The kernel's random number generator could not be read (for the OIDC client nonce).
    #[error("this computer's random number generator could not be read")]
    RandomUnavailable,
    /// The signed SSH certificate failed a check.
    #[error(transparent)]
    Certificate(#[from] crate::ssh::CertificateCheckError),
    /// The OIDC sign-in failed.
    #[error(transparent)]
    Oidc(#[from] crate::oidc::OidcError),
}

/// What was being waited for when a timeout struck.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Stage {
    /// The TLS handshake.
    Handshake,
    /// A request and its whole answer.
    Request,
    /// The browser's return to the OIDC callback.
    OidcCallback,
}

impl std::fmt::Display for Stage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Handshake => "TLS handshake",
            Self::Request => "request",
            Self::OidcCallback => "sign-in in the browser",
        })
    }
}

/// What an HTTP error status means for the user.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ServerErrorKind {
    /// 400: the request was refused as invalid (often a wrong user name or password on sign-in,
    /// a role that does not exist, or a principal the role does not allow).
    BadRequest,
    /// 403: the token is missing, expired, revoked or lacks a policy for this path; or a wrong
    /// password on sign-in.
    PermissionDenied,
    /// 404: nothing at this path (or no permission to know).
    NotFound,
    /// 405: the path does not accept this operation (often a wrong mount type).
    UnsupportedOperation,
    /// 429: rate limited.
    RateLimited,
    /// 500 and others: Vault failed.
    Internal,
    /// 502: Vault could not reach a backend (LDAP, the OIDC provider).
    BadGateway,
    /// 503: sealed or in maintenance.
    Unavailable,
    /// 412: a node has not caught up with a write (performance standbys).
    Inconsistent,
    /// Another status.
    Other,
}

impl ServerErrorKind {
    pub(crate) fn from_status(status: u16) -> Self {
        match status {
            400 => Self::BadRequest,
            401 | 403 => Self::PermissionDenied,
            404 => Self::NotFound,
            405 => Self::UnsupportedOperation,
            412 => Self::Inconsistent,
            429 => Self::RateLimited,
            502 => Self::BadGateway,
            503 => Self::Unavailable,
            500..=599 => Self::Internal,
            _ => Self::Other,
        }
    }

    fn describe(self) -> &'static str {
        match self {
            Self::BadRequest => "Vault refused the request",
            Self::PermissionDenied => "permission denied",
            Self::NotFound => "not found",
            Self::UnsupportedOperation => "this path does not support the operation",
            Self::RateLimited => "Vault is limiting requests",
            Self::Internal => "Vault failed",
            Self::BadGateway => "Vault could not reach a service it needs",
            Self::Unavailable => "Vault is sealed or unavailable",
            Self::Inconsistent => "Vault has not caught up with a recent change",
            Self::Other => "Vault answered with an unexpected status",
        }
    }
}

/// Why the TLS handshake failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum TlsError {
    /// The server's certificate is not signed by a trusted authority.
    #[error("the server's certificate is not signed by an authority this computer trusts")]
    UnknownIssuer,
    /// The certificate is not for the host name in the address.
    #[error("the server's certificate is not valid for this host name")]
    WrongName,
    /// The certificate has expired.
    #[error("the server's certificate has expired")]
    Expired,
    /// The certificate is not valid yet.
    #[error("the server's certificate is not valid yet")]
    NotValidYet,
    /// The certificate was revoked.
    #[error("the server's certificate was revoked")]
    Revoked,
    /// Another problem with the certificate (bad encoding, wrong usage, bad signature).
    #[error("the server's certificate is not acceptable")]
    BadCertificate,
    /// The handshake failed for another reason (no common protocol version or cipher suite,
    /// an alert from the server).
    #[error("the TLS handshake failed")]
    Handshake,
    /// The CA file holds no certificate, or more than allowed, or one that cannot be used.
    #[error("the CA file holds no usable certificate")]
    CaFile,
    /// The system's CA store yielded no certificate.
    #[error("no trusted certificate authorities were found on this computer")]
    NoSystemRoots,
}

impl TlsError {
    /// Classifies a rustls error by its kind; the error's own text is not kept.
    pub(crate) fn from_rustls(error: &rustls::Error) -> Self {
        use rustls::CertificateError as C;
        match error {
            rustls::Error::InvalidCertificate(certificate) => match certificate {
                C::UnknownIssuer => Self::UnknownIssuer,
                C::NotValidForName | C::NotValidForNameContext { .. } => Self::WrongName,
                C::Expired | C::ExpiredContext { .. } => Self::Expired,
                C::NotValidYet | C::NotValidYetContext { .. } => Self::NotValidYet,
                C::Revoked => Self::Revoked,
                _ => Self::BadCertificate,
            },
            _ => Self::Handshake,
        }
    }

    /// Classifies the I/O error a TLS handshake returned.
    pub(crate) fn from_io(error: &std::io::Error) -> Option<Self> {
        error
            .get_ref()
            .and_then(|inner| inner.downcast_ref::<rustls::Error>())
            .map(Self::from_rustls)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_errors_read_well_and_stay_bounded() {
        let error = Error::Server {
            kind: ServerErrorKind::from_status(403),
            status: 403,
            messages: ServerText::from_messages(["permission denied"]),
        };
        assert_eq!(
            error.to_string(),
            "permission denied (HTTP 403): permission denied"
        );
        let error = Error::Server {
            kind: ServerErrorKind::from_status(404),
            status: 404,
            messages: ServerText::default(),
        };
        assert_eq!(error.to_string(), "not found (HTTP 404)");
        assert_eq!(ServerErrorKind::from_status(599), ServerErrorKind::Internal);
        assert_eq!(ServerErrorKind::from_status(418), ServerErrorKind::Other);
    }
}
