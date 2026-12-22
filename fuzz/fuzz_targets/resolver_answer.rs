//! Decodes arbitrary bytes as the resolver helper's answer, for each address family
//! (crates/broker, `helper`): the helper parses DNS answers and may be compromised, so its answer
//! is hostile input to the main process. Never a panic; what is accepted is 1 to 16 addresses of
//! the family asked for, with port 0 and a scope id only on link-local scope; and every accepted
//! answer has exactly one encoding.

#![no_main]

use std::net::SocketAddr;

use libfuzzer_sys::fuzz_target;
use my_cm_broker::fuzzing::{decode_resolver_answer, resolver_answer_round_trips};
use my_cm_broker::{Family, MAX_ADDRESSES_PER_FAMILY};

fuzz_target!(|bytes: &[u8]| {
    for family in [Family::Ipv4, Family::Ipv6] {
        if let Some(Some(addresses)) = decode_resolver_answer(bytes, family) {
            assert!(!addresses.is_empty());
            assert!(addresses.len() <= MAX_ADDRESSES_PER_FAMILY);
            for address in addresses {
                assert_eq!(Family::of(&address), family);
                assert_eq!(address.port(), 0);
                if let SocketAddr::V6(v6) = address {
                    assert!(
                        v6.scope_id() == 0
                            || v6.ip().is_unicast_link_local()
                            || v6.ip().is_loopback(),
                        "{v6}"
                    );
                    assert_eq!(v6.flowinfo(), 0);
                }
            }
        }
        assert!(resolver_answer_round_trips(bytes, family));
    }
});
