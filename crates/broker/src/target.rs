//! Where to connect: a host (a DNS name or an IP literal) and a port, validated before anything
//! touches the network.
//!
//! A host may come from a shared source or an imported file, so it is treated as untrusted text
//! (the `untrusted-remote` skill): it is parsed with bounds, and everything the parser accepts is
//! plain ASCII that is safe to show and to log.
//!
//! What is accepted, and why:
//!
//! - **IPv4 literals** in the dotted-quad form only (`192.0.2.1`), as Rust's parser reads them.
//!   The shorthand and octal or hexadecimal forms `inet_aton(3)` would also take (`127.1`,
//!   `0x7f.0.0.1`, `0177.0.0.1`) are refused rather than handed to `getaddrinfo(3)`, which would
//!   read them as addresses: a name whose last label is a number is refused, as the WHATWG URL
//!   standard's "ends in a number" rule does and RFC 1123 section 2.1 implies (a top-level
//!   label is never all-numeric).
//! - **IPv6 literals** (RFC 4291 section 2.2), bare or in brackets (`[2001:db8::1]`), with an
//!   optional zone id after `%` (RFC 4007 section 11): an interface index (`%2`) or name
//!   (`%eth0`). URL percent-encoding of the `%` (RFC 6874) is the URL handler's business, not
//!   this parser's. A zone is accepted only where it means something, on an address of link-local
//!   scope (`fe80::/10`, and the loopback, RFC 4291 section 2.5.3), and a link-local address
//!   without one is refused: it names no interface, and Linux refuses to connect it (`EINVAL`).
//!   An IPv4-mapped address (`::ffff:192.0.2.1`, RFC 4291 section 2.5.5.2) is taken as the IPv4
//!   address it maps, and every check applies to that address; the deprecated IPv4-compatible
//!   form (`::192.0.2.1`, section 2.5.5.1) is refused.
//! - **Host names**: at most 253 characters (RFC 1035 section 2.3.4, without the optional final
//!   dot), labels of 1 to 63 letters, digits, hyphens and underscores, not starting or ending with
//!   a hyphen (RFC 952 and RFC 1123 section 2.1; the underscore because real internal names carry
//!   it). Names that are not ASCII are refused: internationalised names must be written in their
//!   ASCII (`xn--`) form, since converting them needs IDNA tables we do not carry.
//! - Addresses that are not a single host are refused: the unspecified address (`0.0.0.0`, `::`;
//!   Linux connects it to the local machine), multicast, and the IPv4 limited broadcast.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::num::{NonZeroU16, NonZeroU32};
use std::str::FromStr;

use thiserror::Error;

/// The longest host name accepted, in characters, not counting a final dot (RFC 1035 section
/// 2.3.4: 255 octets on the wire).
pub const MAX_NAME_LEN: usize = 253;

/// The longest label of a host name, in characters (RFC 1035 section 2.3.4).
pub const MAX_LABEL_LEN: usize = 63;

/// The longest network interface name, in bytes (Linux `IFNAMSIZ` less its terminating NUL).
pub const MAX_INTERFACE_NAME_LEN: usize = 15;

/// Why a host, a zone or a port was refused.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum TargetError {
    /// The host is empty.
    #[error("the host is empty")]
    Empty,
    /// The host name has more than [`MAX_NAME_LEN`] characters.
    #[error("the host name is {len} characters long; at most {MAX_NAME_LEN} are allowed")]
    NameTooLong {
        /// Its length.
        len: usize,
    },
    /// Two dots in a row, or a dot at the start.
    #[error("the host name has an empty part between dots")]
    EmptyLabel,
    /// A label has more than [`MAX_LABEL_LEN`] characters.
    #[error(
        "a part of the host name is {len} characters long; at most {MAX_LABEL_LEN} are allowed"
    )]
    LabelTooLong {
        /// Its length.
        len: usize,
    },
    /// A label starts or ends with a hyphen.
    #[error("a part of the host name starts or ends with a hyphen")]
    LabelHyphen,
    /// A character that is not a letter, digit, hyphen, underscore or dot.
    #[error("the host name contains the character '{}' at position {position}", .character.escape_default())]
    InvalidCharacter {
        /// The character (always ASCII: other text is [`TargetError::NonAscii`]).
        character: char,
        /// Its position, counted from 0.
        position: usize,
    },
    /// The host is not ASCII.
    #[error("the host name is not plain ASCII; write an international name in its xn-- form")]
    NonAscii,
    /// The last label is a number: an IPv4 address in a form that is not dotted-quad, or no
    /// valid address at all.
    #[error("the host looks like an IPv4 address but is not one in the form a.b.c.d")]
    NumericName,
    /// A `[` without its `]`.
    #[error("the host starts with '[' but does not end with ']'")]
    UnclosedBracket,
    /// Brackets around something that is not an IPv6 address.
    #[error("only an IPv6 address may be written in brackets")]
    BracketsWithoutIpv6,
    /// It contains `:` but is not an IPv6 address.
    #[error("the host is not a valid IPv6 address")]
    InvalidIpv6,
    /// It looks like `host:port` or `[address]:port`; the port is given on its own.
    #[error("the host contains a port; give the port separately")]
    HostWithPort,
    /// The zone id after `%` is empty, zero, too long or not an interface name.
    #[error("the zone after '%' is not an interface name or a non-zero interface number")]
    InvalidZone,
    /// A zone on an address that is not of link-local scope.
    #[error("a zone after '%' applies only to a link-local IPv6 address (fe80::/10) or ::1")]
    ZoneNotAllowed,
    /// A link-local address without its zone.
    #[error("a link-local IPv6 address needs its interface after '%', as in fe80::1%eth0")]
    ZoneRequired,
    /// The deprecated IPv4-compatible IPv6 form `::a.b.c.d` (RFC 4291 section 2.5.5.1).
    #[error("the IPv4-compatible IPv6 form ::a.b.c.d is deprecated; write the IPv4 address")]
    Ipv4Compatible,
    /// The unspecified address, a multicast address or the broadcast address.
    #[error("{0} is not the address of a single host")]
    NotAHostAddress(IpAddr),
    /// Port 0.
    #[error("port 0 cannot be connected to")]
    PortZero,
    /// A port that is not a number from 1 to 65535.
    #[error("the port is not a number from 1 to 65535")]
    InvalidPort,
}

/// A TCP port to connect to: 1 to 65535.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Port(NonZeroU16);

impl Port {
    /// Takes `port`, refusing 0.
    pub fn new(port: u16) -> Result<Self, TargetError> {
        NonZeroU16::new(port).map(Port).ok_or(TargetError::PortZero)
    }

    /// The port number.
    pub fn get(self) -> u16 {
        self.0.get()
    }
}

impl FromStr for Port {
    type Err = TargetError;

    /// Parses decimal digits only (no sign, no spaces), at most five of them.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s.is_empty() || s.len() > 5 || !s.bytes().all(|b| b.is_ascii_digit()) {
            return Err(TargetError::InvalidPort);
        }
        let value: u32 = s.parse().map_err(|_| TargetError::InvalidPort)?;
        let value = u16::try_from(value).map_err(|_| TargetError::InvalidPort)?;
        Port::new(value)
    }
}

impl fmt::Display for Port {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// A validated network interface name, used as an IPv6 zone id (`fe80::1%eth0`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct InterfaceName(String);

impl InterfaceName {
    /// Checks `name`: 1 to [`MAX_INTERFACE_NAME_LEN`] ASCII letters, digits, `-`, `_` and `.`,
    /// not `.` or `..` (a subset of what Linux's `dev_valid_name` allows, without whitespace,
    /// `/`, `:` and `%`).
    pub fn new(name: &str) -> Result<Self, TargetError> {
        let valid = !name.is_empty()
            && name.len() <= MAX_INTERFACE_NAME_LEN
            && name != "."
            && name != ".."
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
        if valid {
            Ok(Self(name.to_owned()))
        } else {
            Err(TargetError::InvalidZone)
        }
    }

    /// The name.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for InterfaceName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// The zone of a scoped IPv6 address (RFC 4007 section 11): which interface it is reached on.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Zone {
    /// An interface index (`%2`).
    Index(NonZeroU32),
    /// An interface name (`%eth0`), turned into its index when connecting.
    Interface(InterfaceName),
}

impl Zone {
    /// Parses the text after `%`: all digits is an index (RFC 4007 section 11.2), anything else
    /// an interface name.
    pub fn parse(zone: &str) -> Result<Self, TargetError> {
        if !zone.is_empty() && zone.bytes().all(|b| b.is_ascii_digit()) {
            let index: u32 = zone.parse().map_err(|_| TargetError::InvalidZone)?;
            return NonZeroU32::new(index)
                .map(Zone::Index)
                .ok_or(TargetError::InvalidZone);
        }
        InterfaceName::new(zone).map(Zone::Interface)
    }
}

impl fmt::Display for Zone {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Zone::Index(index) => index.fmt(f),
            Zone::Interface(name) => name.fmt(f),
        }
    }
}

/// A validated DNS host name.
///
/// It keeps the user's spelling for display ([`as_str`](Self::as_str), `Display`) and compares,
/// hashes and keys by its normalised form ([`key`](Self::key)): ASCII lowercase, without the
/// final dot, since DNS names do not differ by case (RFC 4343) and `example.com.` and
/// `example.com` name the same host for a connection.
#[derive(Clone, Debug)]
pub struct HostName {
    text: String,
    key: String,
}

impl PartialEq for HostName {
    fn eq(&self, other: &Self) -> bool {
        self.key == other.key
    }
}

impl Eq for HostName {}

impl std::hash::Hash for HostName {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.key.hash(state);
    }
}

impl HostName {
    /// Checks `name` by the rules in the module documentation. It must not be an IP literal
    /// (use [`Host::parse`] for input that may be either).
    pub fn new(name: &str) -> Result<Self, TargetError> {
        if name.is_empty() {
            return Err(TargetError::Empty);
        }
        if !name.is_ascii() {
            return Err(TargetError::NonAscii);
        }
        let body = name.strip_suffix('.').unwrap_or(name);
        if body.is_empty() {
            return Err(TargetError::EmptyLabel);
        }
        if body.len() > MAX_NAME_LEN {
            return Err(TargetError::NameTooLong { len: body.len() });
        }
        let mut offset = 0;
        let mut last = "";
        for label in body.split('.') {
            check_label(label, offset)?;
            offset += label.len() + 1;
            last = label;
        }
        if ends_in_a_number(last) {
            return Err(TargetError::NumericName);
        }
        Ok(Self {
            text: name.to_owned(),
            key: body.to_ascii_lowercase(),
        })
    }

    /// The name, as written.
    pub fn as_str(&self) -> &str {
        &self.text
    }

    /// The name as it is compared: ASCII lowercase, without the final dot.
    pub fn key(&self) -> &str {
        &self.key
    }
}

impl fmt::Display for HostName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}

fn check_label(label: &str, offset: usize) -> Result<(), TargetError> {
    if label.is_empty() {
        return Err(TargetError::EmptyLabel);
    }
    if label.len() > MAX_LABEL_LEN {
        return Err(TargetError::LabelTooLong { len: label.len() });
    }
    if let Some((index, byte)) = label
        .bytes()
        .enumerate()
        .find(|(_, b)| !(b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')))
    {
        return Err(TargetError::InvalidCharacter {
            character: char::from(byte),
            position: offset + index,
        });
    }
    if label.starts_with('-') || label.ends_with('-') {
        return Err(TargetError::LabelHyphen);
    }
    Ok(())
}

/// The WHATWG URL standard's "ends in a number" check on the last label: all decimal digits, or
/// `0x`/`0X` followed by hexadecimal digits (possibly none).
fn ends_in_a_number(label: &str) -> bool {
    if !label.is_empty() && label.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    label
        .strip_prefix("0x")
        .or_else(|| label.strip_prefix("0X"))
        .is_some_and(|hex| hex.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// Whether `ip` names a single host that a TCP connection can be made to. An IPv4-mapped
/// address is judged as the IPv4 address it maps (`::ffff:0.0.0.0` is the unspecified address).
pub(crate) fn is_host_address(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => !(v4.is_unspecified() || v4.is_multicast() || v4.is_broadcast()),
        IpAddr::V6(v6) => !(v6.is_unspecified() || v6.is_multicast()),
    }
}

/// Whether an IPv6 address has link-local scope, so that a zone means something for it:
/// `fe80::/10`, and the loopback (RFC 4291 section 2.5.3, RFC 4007 section 4).
pub(crate) fn is_link_scoped(v6: Ipv6Addr) -> bool {
    v6.is_unicast_link_local() || v6.is_loopback()
}

/// The deprecated IPv4-compatible form `::a.b.c.d`: `::/96` except `::` and `::1`.
pub(crate) fn is_ipv4_compatible(v6: Ipv6Addr) -> bool {
    v6.segments()[..6] == [0; 6] && !v6.is_unspecified() && !v6.is_loopback()
}

/// The host part of a [`Target`]: an address that names a single host, or a host name.
///
/// Only the checked constructors make one ([`parse`](Self::parse), [`from_ip`](Self::from_ip),
/// [`from_ip_with_zone`](Self::from_ip_with_zone), `From<HostName>`), so a `Host` is never the
/// unspecified, a multicast or the broadcast address (which the kernel would treat as "this
/// computer" or several hosts), never an IPv4-mapped or IPv4-compatible IPv6 address, and has a
/// zone exactly when its address is link-local (or a zone on the loopback). Read it with
/// [`kind`](Self::kind).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Host(Inner);

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum Inner {
    Ipv4(Ipv4Addr),
    Ipv6 { addr: Ipv6Addr, zone: Option<Zone> },
    Name(HostName),
}

/// What a [`Host`] is, borrowed from it ([`Host::kind`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostKind<'a> {
    /// An IPv4 address.
    Ipv4(Ipv4Addr),
    /// An IPv6 address, with its zone if it has one.
    Ipv6 {
        /// The address.
        addr: Ipv6Addr,
        /// The zone (`%eth0`, `%2`).
        zone: Option<&'a Zone>,
    },
    /// A name, looked up through the resolver helper when connecting.
    Name(&'a HostName),
}

impl From<HostName> for Host {
    fn from(name: HostName) -> Self {
        Host(Inner::Name(name))
    }
}

impl Host {
    /// What the host is.
    pub fn kind(&self) -> HostKind<'_> {
        match &self.0 {
            Inner::Ipv4(v4) => HostKind::Ipv4(*v4),
            Inner::Ipv6 { addr, zone } => HostKind::Ipv6 {
                addr: *addr,
                zone: zone.as_ref(),
            },
            Inner::Name(name) => HostKind::Name(name),
        }
    }

    /// The address, for an address literal.
    pub fn ip(&self) -> Option<IpAddr> {
        match &self.0 {
            Inner::Ipv4(v4) => Some(IpAddr::V4(*v4)),
            Inner::Ipv6 { addr, .. } => Some(IpAddr::V6(*addr)),
            Inner::Name(_) => None,
        }
    }

    /// The name, for a host name.
    pub fn name(&self) -> Option<&HostName> {
        match &self.0 {
            Inner::Name(name) => Some(name),
            _ => None,
        }
    }

    /// A link-scoped IPv6 address with its zone: `fe80::/10` (where the zone is required) or the
    /// loopback (RFC 4007 section 11).
    pub fn from_ip_with_zone(addr: Ipv6Addr, zone: Zone) -> Result<Self, TargetError> {
        let ip = IpAddr::V6(addr);
        // What the address is decides first: `::ffff:0.0.0.0%lo` is the unspecified address.
        if !is_host_address(ip) {
            return Err(TargetError::NotAHostAddress(ip.to_canonical()));
        }
        if addr.to_ipv4_mapped().is_some() || !is_link_scoped(addr) {
            return Err(TargetError::ZoneNotAllowed);
        }
        Ok(Host(Inner::Ipv6 {
            addr,
            zone: Some(zone),
        }))
    }

    /// Parses a host as a user or a connection file writes it: an IPv4 literal, an IPv6 literal
    /// (bare or in brackets, with an optional zone), or a host name (module documentation). No
    /// surrounding spaces, no port.
    pub fn parse(input: &str) -> Result<Self, TargetError> {
        if input.is_empty() {
            return Err(TargetError::Empty);
        }
        if let Some(inner) = input.strip_prefix('[') {
            if let Some((_, after)) = inner.rsplit_once("]:")
                && after.parse::<Port>().is_ok()
            {
                return Err(TargetError::HostWithPort);
            }
            let inner = inner
                .strip_suffix(']')
                .ok_or(TargetError::UnclosedBracket)?;
            return parse_ipv6(inner).map_err(|e| match e {
                TargetError::InvalidIpv6 => TargetError::BracketsWithoutIpv6,
                other => other,
            });
        }
        if input.contains(':') {
            return parse_ipv6(input).map_err(|e| match e {
                TargetError::InvalidIpv6 if input.matches(':').count() == 1 => {
                    TargetError::HostWithPort
                }
                other => other,
            });
        }
        if let Ok(v4) = Ipv4Addr::from_str(input) {
            return Host::from_ip(IpAddr::V4(v4));
        }
        HostName::new(input).map(Host::from)
    }

    /// A host from an address without a zone, refusing addresses that are not a single host,
    /// the IPv4-compatible form and link-local addresses (which need a zone). An IPv4-mapped
    /// IPv6 address becomes the IPv4 address it maps.
    pub fn from_ip(ip: IpAddr) -> Result<Self, TargetError> {
        let ip = ip.to_canonical();
        if !is_host_address(ip) {
            return Err(TargetError::NotAHostAddress(ip));
        }
        match ip {
            IpAddr::V4(v4) => Ok(Host(Inner::Ipv4(v4))),
            IpAddr::V6(addr) if is_ipv4_compatible(addr) => Err(TargetError::Ipv4Compatible),
            IpAddr::V6(addr) if addr.is_unicast_link_local() => Err(TargetError::ZoneRequired),
            IpAddr::V6(addr) => Ok(Host(Inner::Ipv6 { addr, zone: None })),
        }
    }
}

fn parse_ipv6(text: &str) -> Result<Host, TargetError> {
    let (addr, zone) = match text.split_once('%') {
        Some((addr, zone)) => (addr, Some(Zone::parse(zone)?)),
        None => (text, None),
    };
    let addr = Ipv6Addr::from_str(addr).map_err(|_| TargetError::InvalidIpv6)?;
    match zone {
        None => Host::from_ip(IpAddr::V6(addr)),
        Some(zone) => Host::from_ip_with_zone(addr, zone),
    }
}

impl fmt::Display for Host {
    /// The host as it is parsed back: IPv6 without brackets, with `%zone`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.0 {
            Inner::Ipv4(v4) => v4.fmt(f),
            Inner::Ipv6 { addr, zone: None } => addr.fmt(f),
            Inner::Ipv6 {
                addr,
                zone: Some(zone),
            } => write!(f, "{addr}%{zone}"),
            Inner::Name(name) => name.fmt(f),
        }
    }
}

/// A host and a port: what the core asks the broker to connect to.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Target {
    host: Host,
    port: Port,
}

impl Target {
    /// A target from parts already validated.
    pub fn new(host: Host, port: Port) -> Self {
        Self { host, port }
    }

    /// Parses `host` with [`Host::parse`] and checks `port`.
    pub fn parse(host: &str, port: u16) -> Result<Self, TargetError> {
        Ok(Self {
            host: Host::parse(host)?,
            port: Port::new(port)?,
        })
    }

    /// The host.
    pub fn host(&self) -> &Host {
        &self.host
    }

    /// The port.
    pub fn port(&self) -> Port {
        self.port
    }
}

impl fmt::Display for Target {
    /// `host:port`, with IPv6 in brackets (RFC 3986 section 3.2.2).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.host.kind() {
            HostKind::Ipv6 { .. } => write!(f, "[{}]:{}", self.host, self.port),
            _ => write!(f, "{}:{}", self.host, self.port),
        }
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn name(s: &str) -> Host {
        Host::from(HostName::new(s).unwrap())
    }

    #[test]
    fn ipv4_literals() {
        assert_eq!(
            Host::parse("192.0.2.1"),
            Ok(Host(Inner::Ipv4(Ipv4Addr::new(192, 0, 2, 1))))
        );
        assert_eq!(
            Host::parse("127.0.0.1"),
            Ok(Host(Inner::Ipv4(Ipv4Addr::LOCALHOST)))
        );
    }

    #[test]
    fn inet_aton_shorthands_are_refused_not_resolved() {
        for input in [
            "127.1",
            "0x7f.0.0.1",
            "0177.0.0.1",
            "1.2.3",
            "4294967295",
            "1.2.3.256",
            "example.0x",
            "example.0X1f",
            "192.0.2.1.",
        ] {
            assert_eq!(Host::parse(input), Err(TargetError::NumericName), "{input}");
        }
        // A hex-looking label that is not last, or a last label with letters, is a name.
        assert_eq!(Host::parse("0x7f.example"), Ok(name("0x7f.example")));
        assert_eq!(Host::parse("1.2.3.4x"), Ok(name("1.2.3.4x")));
        assert_eq!(Host::parse("0xg"), Ok(name("0xg")));
    }

    #[test]
    fn ipv6_literals_bare_bracketed_and_zoned() {
        let doc: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let ll: Ipv6Addr = "fe80::1".parse().unwrap();
        let plain = Host(Inner::Ipv6 {
            addr: doc,
            zone: None,
        });
        assert_eq!(Host::parse("2001:db8::1"), Ok(plain.clone()));
        assert_eq!(Host::parse("[2001:db8::1]"), Ok(plain));
        assert_eq!(
            Host::parse("fe80::1%eth0"),
            Ok(Host(Inner::Ipv6 {
                addr: ll,
                zone: Some(Zone::Interface(InterfaceName::new("eth0").unwrap()))
            }))
        );
        assert_eq!(
            Host::parse("[fe80::1%2]"),
            Ok(Host(Inner::Ipv6 {
                addr: ll,
                zone: Some(Zone::Index(NonZeroU32::new(2).unwrap()))
            }))
        );
        assert_eq!(
            Host::parse("::1"),
            Ok(Host(Inner::Ipv6 {
                addr: Ipv6Addr::LOCALHOST,
                zone: None
            }))
        );
    }

    #[test]
    fn hosts_are_built_only_through_checks() {
        let lo = || Zone::Interface(InterfaceName::new("lo").unwrap());
        let ll: Ipv6Addr = "fe80::1".parse().unwrap();
        let host = Host::from_ip_with_zone(ll, lo()).unwrap();
        assert_eq!(
            host.kind(),
            HostKind::Ipv6 {
                addr: ll,
                zone: Some(&lo())
            }
        );
        assert_eq!(host.ip(), Some(IpAddr::V6(ll)));
        assert_eq!(host.name(), None);
        assert!(Host::from_ip_with_zone(Ipv6Addr::LOCALHOST, lo()).is_ok());
        for (addr, error) in [
            ("2001:db8::1", TargetError::ZoneNotAllowed),
            ("::ffff:192.0.2.1", TargetError::ZoneNotAllowed),
            ("::192.0.2.1", TargetError::ZoneNotAllowed),
            (
                "::",
                TargetError::NotAHostAddress(IpAddr::V6(Ipv6Addr::UNSPECIFIED)),
            ),
            (
                "::ffff:0.0.0.0",
                TargetError::NotAHostAddress(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
            ),
            (
                "ff02::1",
                TargetError::NotAHostAddress("ff02::1".parse().unwrap()),
            ),
        ] {
            let addr: Ipv6Addr = addr.parse().unwrap();
            assert_eq!(Host::from_ip_with_zone(addr, lo()), Err(error), "{addr}");
        }
        for ip in [
            "0.0.0.0",
            "255.255.255.255",
            "224.0.0.1",
            "::",
            "::ffff:0.0.0.0",
        ] {
            let ip: IpAddr = ip.parse().unwrap();
            assert!(
                matches!(Host::from_ip(ip), Err(TargetError::NotAHostAddress(_))),
                "{ip}"
            );
        }
        let named = Host::from(HostName::new("server.example").unwrap());
        assert_eq!(named.ip(), None);
        assert_eq!(named.name().map(HostName::as_str), Some("server.example"));
        assert!(matches!(named.kind(), HostKind::Name(_)));
    }

    #[test]
    fn ipv4_mapped_becomes_ipv4() {
        assert_eq!(
            Host::parse("::ffff:192.0.2.1"),
            Ok(Host(Inner::Ipv4(Ipv4Addr::new(192, 0, 2, 1))))
        );
        assert_eq!(
            Host::parse("[::ffff:c000:201]"),
            Ok(Host(Inner::Ipv4(Ipv4Addr::new(192, 0, 2, 1))))
        );
        // Every check applies to the IPv4 address it maps.
        for input in [
            "::ffff:0.0.0.0",
            "::ffff:0.0.0.0%lo",
            "[::ffff:255.255.255.255]",
            "::ffff:224.0.0.1%1",
        ] {
            assert!(
                matches!(
                    Host::parse(input),
                    Err(TargetError::NotAHostAddress(IpAddr::V4(_)))
                ),
                "{input}"
            );
        }
        assert_eq!(
            Host::parse("::ffff:192.0.2.1%eth0"),
            Err(TargetError::ZoneNotAllowed)
        );
    }

    #[test]
    fn zones_only_where_they_mean_something() {
        assert_eq!(Host::parse("fe80::1"), Err(TargetError::ZoneRequired));
        assert_eq!(Host::parse("[febf::1]"), Err(TargetError::ZoneRequired));
        assert_eq!(
            Host::parse("2001:db8::1%eth0"),
            Err(TargetError::ZoneNotAllowed)
        );
        assert_eq!(Host::parse("fc00::1%2"), Err(TargetError::ZoneNotAllowed));
        assert!(Host::parse("::1%lo").is_ok());
        assert!(Host::parse("fe80::1%lo").is_ok());
        assert_eq!(
            Host::from_ip("fe80::1".parse().unwrap()),
            Err(TargetError::ZoneRequired)
        );
    }

    #[test]
    fn the_ipv4_compatible_form_is_refused() {
        assert_eq!(Host::parse("::192.0.2.1"), Err(TargetError::Ipv4Compatible));
        assert_eq!(Host::parse("::2"), Err(TargetError::Ipv4Compatible));
        assert!(Host::parse("::1").is_ok());
        assert!(matches!(
            Host::parse("::"),
            Err(TargetError::NotAHostAddress(_))
        ));
    }

    #[test]
    fn host_names_compare_without_case_or_final_dot() {
        let a = HostName::new("Server.Example.").unwrap();
        let b = HostName::new("server.example").unwrap();
        assert_eq!(a, b);
        assert_eq!(a.key(), "server.example");
        assert_eq!(a.as_str(), "Server.Example.");
        assert_eq!(a.to_string(), "Server.Example.");
        let hash = |n: &HostName| {
            use std::hash::{BuildHasher, BuildHasherDefault};
            BuildHasherDefault::<std::collections::hash_map::DefaultHasher>::default().hash_one(n)
        };
        assert_eq!(hash(&a), hash(&b));
        assert_ne!(a, HostName::new("server.example.org").unwrap());
    }

    #[test]
    fn malformed_ipv6_and_brackets() {
        assert_eq!(
            Host::parse("[2001:db8::1"),
            Err(TargetError::UnclosedBracket)
        );
        assert_eq!(
            Host::parse("[example.com]"),
            Err(TargetError::BracketsWithoutIpv6)
        );
        assert_eq!(
            Host::parse("[192.0.2.1]"),
            Err(TargetError::BracketsWithoutIpv6)
        );
        assert_eq!(Host::parse("[]"), Err(TargetError::BracketsWithoutIpv6));
        assert_eq!(Host::parse("2001:db8::1::2"), Err(TargetError::InvalidIpv6));
        assert_eq!(
            Host::parse("example.com:22"),
            Err(TargetError::HostWithPort)
        );
        assert_eq!(Host::parse("192.0.2.1:22"), Err(TargetError::HostWithPort));
        assert_eq!(
            Host::parse("[2001:db8::1]:22"),
            Err(TargetError::HostWithPort)
        );
        assert_eq!(Host::parse("fe80::1%"), Err(TargetError::InvalidZone));
        assert_eq!(Host::parse("fe80::1%0"), Err(TargetError::InvalidZone));
        assert_eq!(Host::parse("fe80::1%eth 0"), Err(TargetError::InvalidZone));
        assert_eq!(Host::parse("fe80::1%a/b"), Err(TargetError::InvalidZone));
        assert_eq!(Host::parse("fe80::1%.."), Err(TargetError::InvalidZone));
        assert_eq!(
            Host::parse("fe80::1%abcdefghijklmnop"),
            Err(TargetError::InvalidZone)
        );
        assert_eq!(
            Host::parse("fe80::1%99999999999"),
            Err(TargetError::InvalidZone)
        );
        assert_eq!(
            Host::parse("192.0.2.1%eth0"),
            Err(TargetError::InvalidCharacter {
                character: '%',
                position: 9
            })
        );
    }

    #[test]
    fn addresses_that_are_not_one_host_are_refused() {
        for input in [
            "0.0.0.0",
            "::",
            "[::]",
            "255.255.255.255",
            "224.0.0.1",
            "ff02::1",
            "ff02::1%eth0",
            "::ffff:0.0.0.0",
        ] {
            assert!(
                matches!(Host::parse(input), Err(TargetError::NotAHostAddress(_))),
                "{input}"
            );
        }
    }

    #[test]
    fn host_names() {
        for ok in [
            "localhost",
            "db",
            "example.com",
            "example.com.",
            "web-01.example.internal",
            "_service.example",
            "a1.b2",
            "xn--bcher-kva.example",
        ] {
            assert_eq!(Host::parse(ok), Ok(name(ok)), "{ok}");
        }
        assert_eq!(Host::parse(""), Err(TargetError::Empty));
        assert_eq!(Host::parse("."), Err(TargetError::EmptyLabel));
        assert_eq!(Host::parse("a..b"), Err(TargetError::EmptyLabel));
        assert_eq!(Host::parse(".a"), Err(TargetError::EmptyLabel));
        assert_eq!(Host::parse("-a.example"), Err(TargetError::LabelHyphen));
        assert_eq!(Host::parse("a-.example"), Err(TargetError::LabelHyphen));
        assert_eq!(Host::parse("bücher.example"), Err(TargetError::NonAscii));
        assert_eq!(
            Host::parse("a b"),
            Err(TargetError::InvalidCharacter {
                character: ' ',
                position: 1
            })
        );
        assert_eq!(
            Host::parse("ok.bad\u{1b}[31m"),
            Err(TargetError::InvalidCharacter {
                character: '\u{1b}',
                position: 6
            })
        );
        assert_eq!(
            Host::parse("a\0b"),
            Err(TargetError::InvalidCharacter {
                character: '\0',
                position: 1
            })
        );
    }

    #[test]
    fn name_length_limits() {
        let label = "a".repeat(63);
        assert!(Host::parse(&label).is_ok());
        assert_eq!(
            Host::parse(&"a".repeat(64)),
            Err(TargetError::LabelTooLong { len: 64 })
        );
        // 4 labels of 63 + 3 dots = 255 > 253.
        let long = [label.as_str(); 4].join(".");
        assert_eq!(
            Host::parse(&long),
            Err(TargetError::NameTooLong { len: 255 })
        );
        // Exactly 253, with and without the final dot.
        let exact = format!("{}.{}.{}.{}", label, label, label, "a".repeat(61));
        assert_eq!(exact.len(), 253);
        assert!(Host::parse(&exact).is_ok());
        assert!(Host::parse(&format!("{exact}.")).is_ok());
    }

    #[test]
    fn errors_show_control_characters_escaped() {
        let err = Host::parse("a\u{1b}b").unwrap_err().to_string();
        assert!(!err.contains('\u{1b}'), "{err}");
        assert!(err.contains("\\u{1b}"), "{err}");
    }

    #[test]
    fn ports() {
        assert_eq!(Port::new(0), Err(TargetError::PortZero));
        assert_eq!(Port::new(22).map(Port::get), Ok(22));
        assert_eq!("65535".parse::<Port>().map(Port::get), Ok(65535));
        assert_eq!("00022".parse::<Port>().map(Port::get), Ok(22));
        assert_eq!("0".parse::<Port>(), Err(TargetError::PortZero));
        for bad in [
            "", "65536", "000022", "+22", "-1", " 22", "22 ", "2a", "99999",
        ] {
            assert_eq!(
                bad.parse::<Port>(),
                Err(TargetError::InvalidPort),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn target_display() {
        assert_eq!(
            Target::parse("example.com", 22).unwrap().to_string(),
            "example.com:22"
        );
        assert_eq!(
            Target::parse("192.0.2.1", 3389).unwrap().to_string(),
            "192.0.2.1:3389"
        );
        assert_eq!(
            Target::parse("[fe80::1%eth0]", 5900).unwrap().to_string(),
            "[fe80::1%eth0]:5900"
        );
        assert_eq!(Target::parse("example.com", 0), Err(TargetError::PortZero));
    }

    proptest! {
        #[test]
        fn parsing_never_panics_and_accepts_only_safe_text(input in "\\PC{0,300}") {
            if let Ok(host) = Host::parse(&input) {
                let shown = host.to_string();
                prop_assert!(shown.is_ascii());
                prop_assert!(shown.bytes().all(|b| b.is_ascii_graphic()));
                prop_assert_eq!(Host::parse(&shown), Ok(host));
            }
        }

        #[test]
        fn arbitrary_bytes_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..300)) {
            let input = String::from_utf8_lossy(&bytes);
            let _ = Host::parse(&input);
        }

        #[test]
        fn name_like_input_round_trips(input in "[a-zA-Z0-9_.-]{1,80}") {
            if let Ok(host) = Host::parse(&input) {
                prop_assert_eq!(host.to_string(), input.clone());
                if let Some(name) = host.name() {
                    prop_assert!(name.as_str().len() <= MAX_NAME_LEN + 1);
                    prop_assert!(!ends_in_a_number(
                        name.as_str().trim_end_matches('.').rsplit('.').next().unwrap_or("")
                    ));
                }
            }
        }

        #[test]
        fn every_host_address_round_trips(
            v4 in any::<u32>(),
            v6 in prop_oneof![
                any::<u128>(),
                any::<u32>().prop_map(|v| 0xffff_0000_0000 | u128::from(v)),
                any::<u32>().prop_map(u128::from),
                any::<u64>().prop_map(|v| (0xfe80u128 << 112) | u128::from(v)),
            ],
            zone in 1u32..,
        ) {
            for ip in [IpAddr::V4(Ipv4Addr::from(v4)), IpAddr::V6(Ipv6Addr::from(v6))] {
                match Host::from_ip(ip) {
                    Ok(host) => {
                        prop_assert_eq!(Host::parse(&host.to_string()), Ok(host.clone()));
                        let target = Target::new(host, Port::new(1).unwrap());
                        let shown = target.to_string();
                        let (h, p) = shown.rsplit_once(':').unwrap();
                        prop_assert_eq!(Target::parse(h, p.parse().unwrap()), Ok(target));
                    }
                    Err(TargetError::NotAHostAddress(shown)) => {
                        prop_assert_eq!(shown, ip.to_canonical());
                        prop_assert!(!is_host_address(ip));
                    }
                    Err(TargetError::ZoneRequired) => {
                        prop_assert!(matches!(ip, IpAddr::V6(a) if a.is_unicast_link_local()));
                    }
                    Err(TargetError::Ipv4Compatible) => {
                        prop_assert!(matches!(ip, IpAddr::V6(a) if is_ipv4_compatible(a)));
                    }
                    Err(e) => prop_assert!(false, "{ip}: {e}"),
                }
            }
            let zoned = format!("{}%{zone}", Ipv6Addr::from(v6));
            if let Ok(host) = Host::parse(&zoned) {
                // A zoned host is a single host of link-local scope, never IPv4 in disguise.
                match host.kind() {
                    HostKind::Ipv6 { addr, zone: Some(_) } => {
                        prop_assert!(is_host_address(IpAddr::V6(addr)));
                        prop_assert!(is_link_scoped(addr));
                        prop_assert!(addr.to_ipv4_mapped().is_none());
                    }
                    other => prop_assert!(false, "{zoned} parsed as {other:?}"),
                }
                prop_assert_eq!(Host::parse(&host.to_string()), Ok(host));
            }
        }

        #[test]
        fn port_text_matches_number(port in any::<u16>()) {
            let parsed = port.to_string().parse::<Port>();
            if port == 0 {
                prop_assert_eq!(parsed, Err(TargetError::PortZero));
            } else {
                prop_assert_eq!(parsed.map(Port::get), Ok(port));
            }
        }
    }
}
