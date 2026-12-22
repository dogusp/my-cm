//! Where a request goes: the server's address, its namespace, mount paths and the paths of
//! secrets, each checked before anything is sent, and the request path built from them with
//! every segment percent-encoded.
//!
//! Mounts, secret paths, roles and user names may come from a shared source folder that another
//! person writes, so a segment can never be `.` or `..`, empty or hold a control character, and
//! no segment can add a `/`, `?` or `#` of its own to the request.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use crate::percent;

/// The longest address accepted, in bytes.
pub const MAX_ADDRESS_LEN: usize = 2048;
/// The most segments in a mount path.
pub const MAX_MOUNT_SEGMENTS: usize = 16;
/// The most segments in a secret's path.
pub const MAX_SECRET_SEGMENTS: usize = 64;
/// The longest segment, in bytes.
pub const MAX_SEGMENT_LEN: usize = 512;
/// The longest secret path, mount path or namespace, in bytes.
pub const MAX_PATH_LEN: usize = 4096;

/// Why an address, namespace or path was refused. None of them carries the text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum AddressError {
    /// The address does not start with `https://` (or `http://`).
    #[error("the address must start with https://")]
    Scheme,
    /// `http://` to a host other than this computer: the token would cross the network in
    /// clear text.
    #[error(
        "plain http:// is allowed only to this computer (localhost, 127.0.0.1, ::1); use https://"
    )]
    PlainHttpToRemoteHost,
    /// User name or password in the address (`user@host`).
    #[error("the address may not hold a user name or password")]
    UserInfo,
    /// A query (`?`) or fragment (`#`) in the address.
    #[error("the address may not hold a query or fragment")]
    QueryOrFragment,
    /// The host is not a valid host name, IPv4 or bracketed IPv6 address.
    #[error("the host is not a valid host name or IP address")]
    Host,
    /// The port is not a number from 1 to 65535.
    #[error("the port must be a number from 1 to 65535")]
    Port,
    /// A path segment is empty, `.`, `..`, too long or holds a character it may not.
    #[error("a path segment is empty, '.', '..', too long or holds a character it may not")]
    Segment,
    /// Too many segments or too long.
    #[error("the path is too long")]
    TooLong,
    /// A namespace segment holds characters other than letters, digits, `-`, `_` and `.`.
    #[error("a namespace may hold only letters, digits, '-', '_' and '.' between its slashes")]
    Namespace,
}

/// The kind of host in an address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Host {
    /// A DNS name, in lower case, without a final dot.
    Name(String),
    /// An IP address.
    Ip(IpAddr),
}

impl Host {
    /// Whether the host is this computer: `localhost` (any case, with or without a final dot,
    /// which parsing removes), `127.0.0.0/8` or `::1`.
    #[must_use]
    pub fn is_loopback(&self) -> bool {
        match self {
            Self::Name(name) => name == "localhost",
            Self::Ip(ip) => ip.is_loopback(),
        }
    }
}

impl fmt::Display for Host {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Name(name) => f.write_str(name),
            Self::Ip(IpAddr::V4(ip)) => write!(f, "{ip}"),
            Self::Ip(IpAddr::V6(ip)) => write!(f, "[{ip}]"),
        }
    }
}

/// `http` or `https`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scheme {
    /// TLS. Every remote server.
    Https,
    /// Plain HTTP, accepted only for a server on this computer (a development server).
    Http,
}

/// A Vault or OpenBao server's address, as `VAULT_ADDR` writes it:
/// `https://vault.example.org:8200`, optionally with a path prefix for a server behind a
/// reverse proxy (`https://example.org/vault`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultAddress {
    scheme: Scheme,
    host: Host,
    port: u16,
    prefix: Vec<String>,
}

impl VaultAddress {
    /// Parses and checks an address.
    ///
    /// - `https://` always; `http://` only to `localhost`, `127.0.0.0/8` or `[::1]`, so a token
    ///   never crosses a network unencrypted;
    /// - no user name or password, no query, no fragment;
    /// - the host a DNS name (letters, digits and `-`, labels of 1 to 63 characters, at most
    ///   253 in all; the last label not all digits), a dotted-quad IPv4 address (shorthands
    ///   such as `127.1` are refused) or a bracketed IPv6 address without a zone;
    /// - the port 1 to 65535, by default 443 (`https`) or 80 (`http`), as in a URL;
    /// - a path prefix of unreserved characters (letters, digits, `-`, `.`, `_`, `~`).
    ///
    /// # Errors
    /// [`AddressError`], naming the part that is wrong.
    pub fn parse(text: &str) -> Result<Self, AddressError> {
        if text.len() > MAX_ADDRESS_LEN {
            return Err(AddressError::TooLong);
        }
        let (scheme, rest) = split_scheme(text).ok_or(AddressError::Scheme)?;
        if rest.contains(['?', '#']) {
            return Err(AddressError::QueryOrFragment);
        }
        let (authority, path) = match rest.find('/') {
            Some(index) => rest.split_at(index),
            None => (rest, ""),
        };
        if authority.contains('@') {
            return Err(AddressError::UserInfo);
        }
        let (host, port) = split_host_port(authority)?;
        let port = match port {
            Some(port) => port,
            None => match scheme {
                Scheme::Https => 443,
                Scheme::Http => 80,
            },
        };
        let prefix =
            path.split('/')
                .filter(|segment| !segment.is_empty())
                .map(|segment| {
                    if segment == "." || segment == ".." || segment.len() > MAX_SEGMENT_LEN {
                        return Err(AddressError::Segment);
                    }
                    if !segment.bytes().all(|b| {
                        b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~')
                    }) {
                        return Err(AddressError::Segment);
                    }
                    Ok(segment.to_owned())
                })
                .collect::<Result<Vec<_>, _>>()?;
        if scheme == Scheme::Http && !host.is_loopback() {
            return Err(AddressError::PlainHttpToRemoteHost);
        }
        Ok(Self {
            scheme,
            host,
            port,
            prefix,
        })
    }

    /// `http` or `https`.
    #[must_use]
    pub fn scheme(&self) -> Scheme {
        self.scheme
    }

    /// The host, as written in the address (and as TLS verifies it). To connect, use
    /// [`VaultAddress::connect_target`], never this: it is not resolved the same way.
    #[must_use]
    pub fn host(&self) -> &Host {
        &self.host
    }

    /// Where to connect for this address. The caller (in my-cm the broker) must connect to
    /// exactly this, and must not resolve the host name itself:
    ///
    /// - an IP address is connected to as it is;
    /// - `localhost` is this computer's loopback addresses, `127.0.0.1` then `::1`, never a
    ///   name lookup (RFC 6761 section 6.3, as browsers do). Through the system resolver,
    ///   `localhost` may fall through to DNS and its search domains when `/etc/hosts` lacks it,
    ///   and a plain `http://` address would then send the token in clear to whoever answers;
    /// - any other name is resolved (it is always an `https` address, so TLS verifies the
    ///   server whatever the lookup returned).
    #[must_use]
    pub fn connect_target(&self) -> ConnectTarget {
        match &self.host {
            Host::Ip(ip) => ConnectTarget::Addresses(vec![SocketAddr::new(*ip, self.port)]),
            Host::Name(name) if name == "localhost" => ConnectTarget::Addresses(vec![
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), self.port),
                SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), self.port),
            ]),
            Host::Name(name) => ConnectTarget::Name {
                host: name.clone(),
                port: self.port,
            },
        }
    }

    /// The port.
    #[must_use]
    pub fn port(&self) -> u16 {
        self.port
    }

    /// The value of the `Host` header: the host, and the port when it is not the scheme's
    /// default.
    pub(crate) fn host_header(&self) -> String {
        let default = match self.scheme {
            Scheme::Https => 443,
            Scheme::Http => 80,
        };
        if self.port == default {
            self.host.to_string()
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    /// The request path's start: the prefix and `/v1`.
    pub(crate) fn api_root(&self) -> String {
        let mut root = String::new();
        for segment in &self.prefix {
            root.push('/');
            root.push_str(segment);
        }
        root.push_str("/v1");
        root
    }

    /// Whether `scheme`, `host` and `port` name this server (a redirect's target).
    pub(crate) fn same_origin(&self, scheme: Scheme, host: &Host, port: u16) -> bool {
        self.scheme == scheme && &self.host == host && self.port == port
    }
}

impl fmt::Display for VaultAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let scheme = match self.scheme {
            Scheme::Https => "https",
            Scheme::Http => "http",
        };
        write!(f, "{scheme}://{}:{}", self.host, self.port)?;
        for segment in &self.prefix {
            write!(f, "/{segment}")?;
        }
        Ok(())
    }
}

/// Where to connect for a [`VaultAddress`] ([`VaultAddress::connect_target`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectTarget {
    /// Connect to these addresses, in order, until one answers; nothing is resolved.
    Addresses(Vec<SocketAddr>),
    /// Resolve this DNS name and connect to `port` (only for `https` addresses).
    Name {
        /// The name, in lower case.
        host: String,
        /// The port.
        port: u16,
    },
}

/// Splits `scheme://rest`, the scheme compared without case.
pub(crate) fn split_scheme(text: &str) -> Option<(Scheme, &str)> {
    let (scheme, rest) = text.split_once("://")?;
    if scheme.eq_ignore_ascii_case("https") {
        Some((Scheme::Https, rest))
    } else if scheme.eq_ignore_ascii_case("http") {
        Some((Scheme::Http, rest))
    } else {
        None
    }
}

/// Splits and checks `host[:port]` or `[v6][:port]`.
pub(crate) fn split_host_port(authority: &str) -> Result<(Host, Option<u16>), AddressError> {
    let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
        let (inside, after) = rest.split_once(']').ok_or(AddressError::Host)?;
        let ip: Ipv6Addr = inside.parse().map_err(|_| AddressError::Host)?;
        let port = match after {
            "" => None,
            _ => Some(after.strip_prefix(':').ok_or(AddressError::Host)?),
        };
        (Host::Ip(IpAddr::V6(ip)), port)
    } else {
        let (name, port) = match authority.split_once(':') {
            Some((name, port)) => (name, Some(port)),
            None => (authority, None),
        };
        (parse_host_name(name)?, port)
    };
    let port = match port {
        None => None,
        Some(port) => Some(parse_port(port)?),
    };
    Ok((host, port))
}

fn parse_port(text: &str) -> Result<u16, AddressError> {
    if text.is_empty() || text.len() > 5 || !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err(AddressError::Port);
    }
    match text.parse::<u16>() {
        Ok(0) | Err(_) => Err(AddressError::Port),
        Ok(port) => Ok(port),
    }
}

/// A DNS name or a dotted-quad IPv4 address.
fn parse_host_name(name: &str) -> Result<Host, AddressError> {
    if let Ok(ip) = name.parse::<Ipv4Addr>() {
        return Ok(Host::Ip(IpAddr::V4(ip)));
    }
    let name = name.strip_suffix('.').unwrap_or(name);
    if name.is_empty() || name.len() > 253 {
        return Err(AddressError::Host);
    }
    let mut last = "";
    for label in name.split('.') {
        let bytes = label.as_bytes();
        let valid = !bytes.is_empty()
            && bytes.len() <= 63
            && bytes
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
            && bytes.first() != Some(&b'-')
            && bytes.last() != Some(&b'-');
        if !valid {
            return Err(AddressError::Host);
        }
        last = label;
    }
    // A name whose last label is a number (`127.1`, `0x7f.0x1`, `2130706433`, `0x7f000001`)
    // is one `inet_aton` reads as an IPv4 address in a shorthand form; refused rather than
    // guessed, as the broker does (`ends_in_a_number`, the WHATWG URL standard's rule).
    if ends_in_a_number(last) {
        return Err(AddressError::Host);
    }
    Ok(Host::Name(name.to_ascii_lowercase()))
}

/// Whether a label is a decimal or `0x` hexadecimal number.
fn ends_in_a_number(label: &str) -> bool {
    if !label.is_empty() && label.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    label
        .strip_prefix("0x")
        .or_else(|| label.strip_prefix("0X"))
        .is_some_and(|hex| hex.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// A namespace (Vault Enterprise, OpenBao), such as `team/prod`, sent as `X-Vault-Namespace`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Namespace(String);

impl Namespace {
    /// Parses `a/b/c`: segments of letters, digits, `-`, `_` and `.` (not `.` or `..` alone);
    /// slashes at either end are dropped.
    ///
    /// # Errors
    /// [`AddressError::Namespace`] or [`AddressError::TooLong`].
    pub fn parse(text: &str) -> Result<Self, AddressError> {
        if text.len() > MAX_PATH_LEN {
            return Err(AddressError::TooLong);
        }
        let trimmed = text.trim_matches('/');
        if trimmed.is_empty() {
            return Err(AddressError::Namespace);
        }
        for segment in trimmed.split('/') {
            let valid = !segment.is_empty()
                && segment != "."
                && segment != ".."
                && segment.len() <= MAX_SEGMENT_LEN
                && segment
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
            if !valid {
                return Err(AddressError::Namespace);
            }
        }
        Ok(Self(format!("{trimmed}/")))
    }

    /// The header value, ending in `/`.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// One path segment: a role, a user name, a mount's part, a part of a secret's path. Besides
/// control characters, the line separators and direction-changing characters are refused, so a
/// name taken from a listing is safe to show as it is.
fn check_segment(segment: &str) -> Result<(), AddressError> {
    if segment.is_empty()
        || segment == "."
        || segment == ".."
        || segment.len() > MAX_SEGMENT_LEN
        || segment.chars().any(crate::text::must_escape)
        || segment.contains('/')
    {
        return Err(AddressError::Segment);
    }
    Ok(())
}

/// Splits `a/b/c` into checked segments; slashes at either end are dropped.
fn segments(text: &str, max: usize) -> Result<Vec<String>, AddressError> {
    if text.len() > MAX_PATH_LEN {
        return Err(AddressError::TooLong);
    }
    let trimmed = text.trim_matches('/');
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let parts: Vec<String> = trimmed
        .split('/')
        .map(|segment| check_segment(segment).map(|()| segment.to_owned()))
        .collect::<Result<_, _>>()?;
    if parts.len() > max {
        return Err(AddressError::TooLong);
    }
    Ok(parts)
}

/// Where a secrets engine or an auth method is mounted, such as `secret`, `ssh-client-signer`
/// or `team/kv`; for an auth method without the `auth/` in front (`userpass`, `oidc`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountPath(Vec<String>);

impl MountPath {
    /// Parses a mount path: 1 to [`MAX_MOUNT_SEGMENTS`] segments, none empty, `.` or `..`,
    /// none with a control character.
    ///
    /// # Errors
    /// [`AddressError::Segment`] or [`AddressError::TooLong`].
    pub fn parse(text: &str) -> Result<Self, AddressError> {
        let parts = segments(text, MAX_MOUNT_SEGMENTS)?;
        if parts.is_empty() {
            return Err(AddressError::Segment);
        }
        Ok(Self(parts))
    }

    pub(crate) fn segments(&self) -> &[String] {
        &self.0
    }
}

impl fmt::Display for MountPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0.join("/"))
    }
}

/// A secret's path inside a KV mount, such as `team/db/admin`. Empty for the mount's top when
/// listing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretPath(Vec<String>);

impl SecretPath {
    /// Parses a path: up to [`MAX_SECRET_SEGMENTS`] segments, none empty, `.` or `..`, none
    /// with a control character. Slashes at either end are dropped.
    ///
    /// # Errors
    /// [`AddressError::Segment`] or [`AddressError::TooLong`].
    pub fn parse(text: &str) -> Result<Self, AddressError> {
        segments(text, MAX_SECRET_SEGMENTS).map(Self)
    }

    /// Whether this is the mount's top (only listing accepts it).
    #[must_use]
    pub fn is_root(&self) -> bool {
        self.0.is_empty()
    }

    /// The path of an entry `name` that listing this path returned (`name` may end in `/`).
    ///
    /// # Errors
    /// [`AddressError`] if the name is not one segment.
    pub fn join(&self, name: &str) -> Result<Self, AddressError> {
        let name = name.strip_suffix('/').unwrap_or(name);
        check_segment(name)?;
        if self.0.len() >= MAX_SECRET_SEGMENTS {
            return Err(AddressError::TooLong);
        }
        let mut parts = self.0.clone();
        parts.push(name.to_owned());
        Ok(Self(parts))
    }

    pub(crate) fn segments(&self) -> &[String] {
        &self.0
    }
}

impl fmt::Display for SecretPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0.join("/"))
    }
}

/// One name in a request path: a role, an SSH signing role, a user name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Name(String);

impl Name {
    /// Checks one segment: not empty, `.` or `..`, no `/` and no control character.
    ///
    /// # Errors
    /// [`AddressError::Segment`].
    pub fn parse(text: &str) -> Result<Self, AddressError> {
        check_segment(text)?;
        Ok(Self(text.to_owned()))
    }

    /// The name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A request path under `/v1`, each segment encoded, and its query, in wiped memory: the query
/// of an OIDC completion holds the authorisation code and the client nonce. `Debug` shows the
/// path without its query.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct ApiPath {
    path: zeroize::Zeroizing<String>,
}

impl fmt::Debug for ApiPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let route = self.path.split('?').next().unwrap_or_default();
        write!(f, "ApiPath({route})")
    }
}

impl ApiPath {
    /// `/<prefix>/v1` followed by `parts`, each percent-encoded.
    pub(crate) fn new<'a>(
        address: &VaultAddress,
        parts: impl IntoIterator<Item = &'a str>,
    ) -> Self {
        let mut path = zeroize::Zeroizing::new(address.api_root());
        for part in parts {
            path.push('/');
            percent::encode_into(&mut path, part);
        }
        Self { path }
    }

    /// Appends `?name=value&…`, each encoded, into a new allocation of the final size, so no
    /// copy of a value is left behind in a smaller buffer that grew.
    pub(crate) fn with_query<'a>(
        self,
        pairs: impl IntoIterator<Item = (&'a str, &'a str)> + Clone,
    ) -> Self {
        let extra: usize = pairs
            .clone()
            .into_iter()
            .map(|(name, value)| 2 + percent::encoded_len(name) + percent::encoded_len(value))
            .sum();
        let mut path = zeroize::Zeroizing::new(String::with_capacity(self.path.len() + extra));
        path.push_str(&self.path);
        let mut first = !path.contains('?');
        for (name, value) in pairs {
            path.push(if first { '?' } else { '&' });
            first = false;
            percent::encode_into(&mut path, name);
            path.push('=');
            percent::encode_into(&mut path, value);
        }
        Self { path }
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.path
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn addresses_parse() {
        let address = VaultAddress::parse("https://Vault.Example.org:8200").unwrap();
        assert_eq!(address.host(), &Host::Name("vault.example.org".into()));
        assert_eq!(address.port(), 8200);
        assert_eq!(address.api_root(), "/v1");
        assert_eq!(address.host_header(), "vault.example.org:8200");
        let address = VaultAddress::parse("HTTPS://example.org/vault/").unwrap();
        assert_eq!(address.port(), 443);
        assert_eq!(address.api_root(), "/vault/v1");
        assert_eq!(address.host_header(), "example.org");
        let address = VaultAddress::parse("https://[2001:db8::1]:8200").unwrap();
        assert_eq!(address.host_header(), "[2001:db8::1]:8200");
        let address = VaultAddress::parse("http://127.0.0.1:8200").unwrap();
        assert_eq!(address.scheme(), Scheme::Http);
        assert!(VaultAddress::parse("http://localhost:8200").is_ok());
        assert!(VaultAddress::parse("http://[::1]:8200").is_ok());
    }

    #[test]
    fn bad_addresses_are_refused() {
        let cases = [
            ("vault.example.org", AddressError::Scheme),
            ("ftp://vault.example.org", AddressError::Scheme),
            (
                "http://vault.example.org",
                AddressError::PlainHttpToRemoteHost,
            ),
            ("http://10.0.0.1:8200", AddressError::PlainHttpToRemoteHost),
            ("https://user:pw@vault.example.org", AddressError::UserInfo),
            (
                "https://vault.example.org/?x=1",
                AddressError::QueryOrFragment,
            ),
            ("https://vault.example.org#x", AddressError::QueryOrFragment),
            ("https://127.1", AddressError::Host),
            ("http://0x7f000001", AddressError::Host),
            ("http://0x7f.0x1", AddressError::Host),
            ("http://2130706433:8200", AddressError::Host),
            ("https://vault.0X1f", AddressError::Host),
            ("https://-bad.example", AddressError::Host),
            ("https://bad_name.example", AddressError::Host),
            ("https://", AddressError::Host),
            ("https://[fe80::1%eth0]", AddressError::Host),
            ("https://vault:0", AddressError::Port),
            ("https://vault:65536", AddressError::Port),
            ("https://vault:+1", AddressError::Port),
            ("https://vault/../x", AddressError::Segment),
            ("https://vault/a b", AddressError::Segment),
        ];
        for (text, error) in cases {
            assert_eq!(VaultAddress::parse(text), Err(error), "{text}");
        }
    }

    #[test]
    fn paths_are_checked_and_encoded() {
        let address = VaultAddress::parse("https://vault.example.org").unwrap();
        let mount = MountPath::parse("/team/kv/").unwrap();
        let path = SecretPath::parse("db/admin user?#").unwrap();
        let api = ApiPath::new(
            &address,
            mount
                .segments()
                .iter()
                .map(String::as_str)
                .chain(["data"])
                .chain(path.segments().iter().map(String::as_str)),
        )
        .with_query([("version", "3")]);
        assert_eq!(
            api.as_str(),
            "/v1/team/kv/data/db/admin%20user%3F%23?version=3"
        );
        for bad in [
            "a/../b",
            "a/./b",
            "a//b",
            "a/\u{7}",
            "a/b\u{202e}c",
            "a\u{2028}b",
        ] {
            assert_eq!(
                SecretPath::parse(bad),
                Err(AddressError::Segment),
                "{bad:?}"
            );
        }
        assert!(MountPath::parse("/").is_err());
        assert!(SecretPath::parse("").unwrap().is_root());
        assert!(Name::parse("a/b").is_err());
        assert!(Name::parse("..").is_err());
        let joined = SecretPath::parse("a").unwrap().join("b/").unwrap();
        assert_eq!(joined.to_string(), "a/b");
        assert!(SecretPath::parse("a").unwrap().join("../x").is_err());
    }

    #[test]
    fn localhost_is_never_resolved() {
        let v4 = SocketAddr::from(([127, 0, 0, 1], 8200));
        let v6 = SocketAddr::from((Ipv6Addr::LOCALHOST, 8200));
        for text in [
            "http://localhost:8200",
            "http://LOCALHOST:8200",
            "http://localhost.:8200",
            "https://Localhost.:8200",
        ] {
            let address = VaultAddress::parse(text).unwrap();
            assert_eq!(
                address.connect_target(),
                ConnectTarget::Addresses(vec![v4, v6]),
                "{text}"
            );
        }
        assert_eq!(
            VaultAddress::parse("http://127.0.0.2:8200")
                .unwrap()
                .connect_target(),
            ConnectTarget::Addresses(vec![SocketAddr::from(([127, 0, 0, 2], 8200))])
        );
        assert_eq!(
            VaultAddress::parse("http://[::1]")
                .unwrap()
                .connect_target(),
            ConnectTarget::Addresses(vec![SocketAddr::from((Ipv6Addr::LOCALHOST, 80))])
        );
        assert_eq!(
            VaultAddress::parse("https://Vault.Example.org.")
                .unwrap()
                .connect_target(),
            ConnectTarget::Name {
                host: "vault.example.org".into(),
                port: 443
            }
        );
        // Names that only look like this computer are remote: plain http is refused for them.
        for text in [
            "http://localhost.example.org",
            "http://my.localhost",
            "http://localhostx",
        ] {
            assert_eq!(
                VaultAddress::parse(text),
                Err(AddressError::PlainHttpToRemoteHost),
                "{text}"
            );
        }
    }

    #[test]
    fn namespaces() {
        assert_eq!(
            Namespace::parse("/team/prod/").unwrap().as_str(),
            "team/prod/"
        );
        for bad in ["", "/", "a b", "a/../b", "a\r\nX: 1", "ä"] {
            assert_eq!(
                Namespace::parse(bad),
                Err(AddressError::Namespace),
                "{bad:?}"
            );
        }
    }

    proptest! {
        #[test]
        fn parsing_never_panics(text in any::<String>()) {
            let _ = VaultAddress::parse(&text);
            let _ = SecretPath::parse(&text);
            let _ = Namespace::parse(&text);
        }

        #[test]
        fn an_encoded_path_has_only_its_own_slashes(parts in proptest::collection::vec("[^/\\x00-\\x1f\\x7f]{1,20}", 1..6)) {
            let text = parts.join("/");
            if let Ok(path) = SecretPath::parse(&text) {
                let address = VaultAddress::parse("https://v.example").unwrap();
                let api = ApiPath::new(&address, path.segments().iter().map(String::as_str));
                prop_assert_eq!(api.as_str().matches('/').count(), 1 + path.segments().len());
                prop_assert!(!api.as_str().contains(['?', '#', ' ']));
            }
        }
    }
}
