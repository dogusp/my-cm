//! Parses arbitrary bytes as a host, as a connection file from a shared source may write it
//! (crates/broker, `Host::parse`): never a panic; what is accepted is printable ASCII that parses
//! back to the same host; an accepted address is a single host (never `0.0.0.0`, `::`, multicast
//! or broadcast, not even as an IPv4-mapped IPv6 address); a zone only on link-local scope.

#![no_main]

use std::net::IpAddr;

use libfuzzer_sys::fuzz_target;
use my_cm_broker::{Host, HostKind, HostName, MAX_NAME_LEN};

fn single_host(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => !(v4.is_unspecified() || v4.is_multicast() || v4.is_broadcast()),
        IpAddr::V6(v6) => !(v6.is_unspecified() || v6.is_multicast()),
    }
}

fuzz_target!(|bytes: &[u8]| {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return;
    };
    if let Ok(name) = HostName::new(text) {
        assert!(name.as_str().is_ascii());
        assert!(name.key().len() <= MAX_NAME_LEN);
        assert_eq!(HostName::new(name.key()).ok().as_ref(), Some(&name));
    }
    let Ok(host) = Host::parse(text) else {
        return;
    };
    let shown = host.to_string();
    assert!(shown.bytes().all(|b| b.is_ascii_graphic()), "{shown:?}");
    assert_eq!(Host::parse(&shown).ok().as_ref(), Some(&host), "{shown}");
    match host.kind() {
        HostKind::Ipv4(v4) => assert!(single_host(IpAddr::V4(v4)), "{v4}"),
        HostKind::Ipv6 { addr, zone } => {
            assert!(single_host(IpAddr::V6(addr)), "{addr}");
            // Mapped addresses become IPv4; link-local needs its zone and only it may have one.
            assert!(addr.to_ipv4_mapped().is_none(), "{addr}");
            let link_scoped = addr.is_unicast_link_local() || addr.is_loopback();
            assert!(zone.is_none() || link_scoped, "{shown}");
            assert!(zone.is_some() || !addr.is_unicast_link_local(), "{shown}");
            // The IPv4-compatible form `::a.b.c.d` is refused.
            let compatible =
                addr.segments()[..6] == [0; 6] && !addr.is_unspecified() && !addr.is_loopback();
            assert!(!compatible, "{shown}");
            // The checked constructors agree with the parser.
            match zone {
                None => assert_eq!(Host::from_ip(IpAddr::V6(addr)).ok().as_ref(), Some(&host)),
                Some(zone) => assert_eq!(
                    Host::from_ip_with_zone(addr, zone.clone()).ok().as_ref(),
                    Some(&host)
                ),
            }
        }
        HostKind::Name(name) => {
            assert!(name.as_str().len() <= MAX_NAME_LEN + 1);
            assert_eq!(Host::from(name.clone()), host);
        }
    }
});
