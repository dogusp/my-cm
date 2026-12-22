//! Host names, IP addresses and ports.
//!
//! A host is either a DNS name (RFC 1123 labels, with the underscore that real networks use), an
//! IPv4 address in dotted decimal (no octal or shortened forms, which mean different addresses
//! to different parsers), or an IPv6 address with an optional zone (`fe80::1%eth0`). Anything
//! else is refused when it is entered or read, so a hostile shared source cannot hand the broker
//! a string that some resolver reads differently.

use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::num::NonZeroU16;
use std::str::FromStr;

use crate::error::FieldProblem;

/// The longest DNS name, without its optional final dot (RFC 1035 section 2.3.4).
const MAX_NAME_LEN: usize = 253;
/// The longest label between dots (RFC 1035).
const MAX_LABEL_LEN: usize = 63;
/// The longest interface name, `IFNAMSIZ` minus its NUL.
const MAX_ZONE_LEN: usize = 15;

/// Where to connect: a DNS name or an IP address.
#[derive(Clone, PartialEq, Eq, Hash)]
pub enum Host {
    /// A DNS name, as entered (case kept, optional final dot kept).
    Name(String),
    /// An IPv4 address.
    Ipv4(Ipv4Addr),
    /// An IPv6 address, with the zone (interface) of a link-local address.
    Ipv6 {
        /// The address.
        addr: Ipv6Addr,
        /// The zone after `%`, an interface name.
        zone: Option<String>,
    },
}

impl Host {
    /// Reads a host as the user or a file wrote it. An IPv6 address may be written in brackets
    /// (`[2001:db8::1]`); the brackets are not kept.
    pub fn parse(text: &str) -> Result<Self, FieldProblem> {
        if text.is_empty() {
            return Err(FieldProblem::Empty);
        }
        if text.contains(':') {
            return parse_ipv6(text);
        }
        if let Ok(addr) = Ipv4Addr::from_str(text) {
            return Ok(Self::Ipv4(addr));
        }
        parse_name(text).map(|()| Self::Name(text.to_owned()))
    }

    /// Whether this is an IP address rather than a name.
    pub fn is_ip(&self) -> bool {
        !matches!(self, Self::Name(_))
    }

    /// Whether this means only this computer itself: the name `localhost` (in any case, with or
    /// without the final dot), an address in 127.0.0.0/8, `::1`, or an IPv4-mapped loopback
    /// address (`::ffff:127.0.0.1`). A listener on such a host is reachable from this computer
    /// only. Other names are not taken as loopback, whatever they may resolve to.
    pub fn is_loopback(&self) -> bool {
        match self {
            Self::Name(name) => {
                let name = name.strip_suffix('.').unwrap_or(name);
                name.eq_ignore_ascii_case("localhost")
            }
            Self::Ipv4(addr) => addr.is_loopback(),
            Self::Ipv6 { addr, .. } => {
                addr.is_loopback() || addr.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
            }
        }
    }

    /// Whether this is the unspecified address `0.0.0.0` or `::`: a listener on it listens on
    /// every interface of the computer.
    pub fn is_unspecified(&self) -> bool {
        match self {
            Self::Name(_) => false,
            Self::Ipv4(addr) => addr.is_unspecified(),
            Self::Ipv6 { addr, .. } => addr.is_unspecified(),
        }
    }

    /// The host in brackets when it is an IPv6 address, as it is written before `:port`.
    pub fn with_brackets(&self) -> String {
        match self {
            Self::Ipv6 { .. } => format!("[{self}]"),
            _ => self.to_string(),
        }
    }
}

fn parse_ipv6(text: &str) -> Result<Host, FieldProblem> {
    let inner = match text.strip_prefix('[') {
        Some(rest) => rest.strip_suffix(']').ok_or(FieldProblem::InvalidIpv6)?,
        None => text,
    };
    let (addr, zone) = match inner.split_once('%') {
        Some((addr, zone)) => {
            let valid = !zone.is_empty()
                && zone.len() <= MAX_ZONE_LEN
                && zone
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
            if !valid {
                return Err(FieldProblem::InvalidZone);
            }
            (addr, Some(zone.to_owned()))
        }
        None => (inner, None),
    };
    let addr = Ipv6Addr::from_str(addr).map_err(|_| FieldProblem::InvalidIpv6)?;
    Ok(Host::Ipv6 { addr, zone })
}

fn parse_name(text: &str) -> Result<(), FieldProblem> {
    if !text.is_ascii() {
        // Control characters first: they are the more serious finding and have their own words.
        if text.chars().any(char::is_control) {
            return Err(FieldProblem::ControlCharacter);
        }
        return Err(FieldProblem::HostNotAscii);
    }
    if text.bytes().any(|b| b.is_ascii_control()) {
        return Err(FieldProblem::ControlCharacter);
    }
    let name = text.strip_suffix('.').unwrap_or(text);
    if name.len() > MAX_NAME_LEN {
        return Err(FieldProblem::TooLong { max: MAX_NAME_LEN });
    }
    let mut last = "";
    for label in name.split('.') {
        let valid = (1..=MAX_LABEL_LEN).contains(&label.len())
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            && !label.starts_with('-')
            && !label.ends_with('-');
        if !valid {
            return Err(FieldProblem::InvalidHostLabel);
        }
        last = label;
    }
    // A name whose last label is a number is an IPv4 address that did not parse (`10.0.0.256`,
    // `010.1.1.1`, `1.2.3`): refuse it rather than let a resolver guess (RFC 3696 section 2).
    if last.bytes().all(|b| b.is_ascii_digit()) {
        return Err(FieldProblem::InvalidIpv4);
    }
    Ok(())
}

impl fmt::Display for Host {
    /// The host as it is written in a file and shown: IPv6 without brackets.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Name(name) => f.write_str(name),
            Self::Ipv4(addr) => fmt::Display::fmt(addr, f),
            Self::Ipv6 { addr, zone: None } => fmt::Display::fmt(addr, f),
            Self::Ipv6 {
                addr,
                zone: Some(zone),
            } => write!(f, "{addr}%{zone}"),
        }
    }
}

impl fmt::Debug for Host {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Host({self})")
    }
}

/// A TCP port, 1 to 65535.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Port(NonZeroU16);

impl Port {
    /// SSH's port.
    pub const SSH: Self = Self::constant(22);
    /// RDP's port.
    pub const RDP: Self = Self::constant(3389);
    /// VNC's port (display 0).
    pub const VNC: Self = Self::constant(5900);
    /// HTTPS's port, the default of a Remote Desktop Gateway.
    pub const HTTPS: Self = Self::constant(443);

    /// A port known at compile time. `port - 1` fails to compile for 0, so the result is
    /// `port` itself and never zero.
    const fn constant(port: u16) -> Self {
        Self(NonZeroU16::MIN.saturating_add(port - 1))
    }

    /// A port from a number; 0 is refused.
    pub fn new(port: u16) -> Result<Self, FieldProblem> {
        NonZeroU16::new(port)
            .map(Self)
            .ok_or(FieldProblem::PortOutOfRange)
    }

    /// A port from what the user typed: digits only, 1 to 65535.
    pub fn parse(text: &str) -> Result<Self, FieldProblem> {
        if text.is_empty() {
            return Err(FieldProblem::Empty);
        }
        if !text.bytes().all(|b| b.is_ascii_digit()) {
            return Err(FieldProblem::PortOutOfRange);
        }
        u16::from_str(text)
            .map_err(|_| FieldProblem::PortOutOfRange)
            .and_then(Self::new)
    }

    /// The number.
    pub fn get(self) -> u16 {
        self.0.get()
    }
}

impl fmt::Display for Port {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}

impl fmt::Debug for Port {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Port({})", self.0)
    }
}

/// A host and a port: where a tunnel listens or where it forwards to.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Endpoint {
    /// The host.
    pub host: Host,
    /// The port.
    pub port: Port,
}

impl fmt::Display for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.host.with_brackets(), self.port)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_and_any_are_recognised() {
        for text in [
            "localhost",
            "LocalHost.",
            "127.0.0.1",
            "127.0.0.2",
            "::1",
            "::ffff:127.0.0.1",
        ] {
            assert!(Host::parse(text).unwrap().is_loopback(), "{text}");
        }
        for text in [
            "0.0.0.0",
            "::",
            "192.0.2.1",
            "localhost.example.org",
            "2001:db8::1",
        ] {
            assert!(!Host::parse(text).unwrap().is_loopback(), "{text}");
        }
        assert!(Host::parse("0.0.0.0").unwrap().is_unspecified());
        assert!(Host::parse("::").unwrap().is_unspecified());
        assert!(!Host::parse("localhost").unwrap().is_unspecified());
    }

    #[test]
    fn names_and_addresses_are_told_apart() {
        assert_eq!(
            Host::parse("web-01.example.org"),
            Ok(Host::Name("web-01.example.org".into()))
        );
        assert_eq!(
            Host::parse("example.org."),
            Ok(Host::Name("example.org.".into()))
        );
        assert_eq!(
            Host::parse("srv_01.example.org"),
            Ok(Host::Name("srv_01.example.org".into()))
        );
        assert_eq!(Host::parse("localhost"), Ok(Host::Name("localhost".into())));
        assert_eq!(
            Host::parse("192.0.2.15"),
            Ok(Host::Ipv4(Ipv4Addr::new(192, 0, 2, 15)))
        );
        assert_eq!(
            Host::parse("2001:db8::1"),
            Ok(Host::Ipv6 {
                addr: "2001:db8::1".parse().unwrap(),
                zone: None
            })
        );
        assert_eq!(
            Host::parse("[fe80::1%eth0]"),
            Ok(Host::Ipv6 {
                addr: "fe80::1".parse().unwrap(),
                zone: Some("eth0".into())
            })
        );
    }

    #[test]
    fn display_parses_back() {
        for text in [
            "web-01.example.org",
            "192.0.2.1",
            "2001:db8::1",
            "fe80::1%enp3s0",
            "a.",
        ] {
            let host = Host::parse(text).unwrap();
            assert_eq!(Host::parse(&host.to_string()), Ok(host.clone()));
        }
        assert_eq!(Host::parse("::1").unwrap().with_brackets(), "[::1]");
    }

    #[test]
    fn ambiguous_ipv4_forms_are_refused() {
        for text in [
            "10.0.0.256",
            "010.1.1.1",
            "1.2.3",
            "0x7f.1",
            "127.1",
            "4294967295",
        ] {
            let result = Host::parse(text);
            assert!(
                matches!(
                    result,
                    Err(FieldProblem::InvalidIpv4 | FieldProblem::InvalidHostLabel)
                ),
                "{text}: {result:?}"
            );
        }
    }

    #[test]
    fn bad_names_are_refused() {
        assert_eq!(Host::parse(""), Err(FieldProblem::Empty));
        assert_eq!(
            Host::parse("-oProxyCommand=x"),
            Err(FieldProblem::InvalidHostLabel)
        );
        assert_eq!(Host::parse("a..b"), Err(FieldProblem::InvalidHostLabel));
        assert_eq!(Host::parse("a b"), Err(FieldProblem::InvalidHostLabel));
        assert_eq!(Host::parse("a/b"), Err(FieldProblem::InvalidHostLabel));
        assert_eq!(Host::parse("a-.b"), Err(FieldProblem::InvalidHostLabel));
        assert_eq!(
            Host::parse(&"a".repeat(64)),
            Err(FieldProblem::InvalidHostLabel)
        );
        assert_eq!(
            Host::parse("bücher.example"),
            Err(FieldProblem::HostNotAscii)
        );
        assert_eq!(Host::parse("a\u{1b}b"), Err(FieldProblem::ControlCharacter));
        assert_eq!(Host::parse("a\u{85}b"), Err(FieldProblem::ControlCharacter));
        let long = [
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(63),
        ]
        .join(".");
        assert_eq!(Host::parse(&long), Err(FieldProblem::TooLong { max: 253 }));
    }

    #[test]
    fn bad_ipv6_is_refused() {
        assert_eq!(Host::parse("2001:db8::g"), Err(FieldProblem::InvalidIpv6));
        assert_eq!(Host::parse("[2001:db8::1"), Err(FieldProblem::InvalidIpv6));
        assert_eq!(Host::parse("fe80::1%"), Err(FieldProblem::InvalidZone));
        assert_eq!(
            Host::parse("fe80::1%eth0/x"),
            Err(FieldProblem::InvalidZone)
        );
        assert_eq!(
            Host::parse("fe80::1%abcdefghijklmnop"),
            Err(FieldProblem::InvalidZone)
        );
        assert_eq!(
            Host::parse("example.org:22"),
            Err(FieldProblem::InvalidIpv6)
        );
    }

    #[test]
    fn ports() {
        assert_eq!(Port::parse("22"), Ok(Port::SSH));
        assert_eq!(Port::parse("65535").map(Port::get), Ok(65535));
        assert_eq!(Port::parse(""), Err(FieldProblem::Empty));
        for text in [
            "0",
            "65536",
            "-1",
            "+22",
            " 22",
            "22a",
            "99999999999999999999",
        ] {
            assert_eq!(
                Port::parse(text),
                Err(FieldProblem::PortOutOfRange),
                "{text}"
            );
        }
        assert_eq!(Port::new(0), Err(FieldProblem::PortOutOfRange));
    }

    #[test]
    fn endpoints_bracket_ipv6() {
        let endpoint = Endpoint {
            host: Host::parse("::1").unwrap(),
            port: Port::SSH,
        };
        assert_eq!(endpoint.to_string(), "[::1]:22");
    }
}
