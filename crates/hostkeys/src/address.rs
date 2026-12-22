//! Host names as `ssh` writes them before looking them up in known_hosts (OpenSSH 10.6p1
//! `ssh.c`: `is_addr`, `lowercase`, `resolve_canonicalize`): a name is lower-cased; an address
//! is not, and is replaced by its canonical text (`getnameinfo(NI_NUMERICHOST)`) unless that
//! differs from it only in case. So `2001:DB8::0001` becomes `2001:db8::1`, `127.1` becomes
//! `127.0.0.1`, and `::FFFF:192.0.2.1` stays as written, exactly as `ssh -G` prints them;
//! hashed known_hosts names only match the exact text.
//!
//! The address forms are glibc's, which OpenSSH uses through `getaddrinfo(AI_NUMERICHOST)`:
//! `inet_aton` for IPv4 (one to four parts, each decimal, octal with a leading `0` or
//! hexadecimal with `0x`) and `inet_pton` for IPv6, printed by `inet_ntop` (an IPv4 tail for
//! `::a.b.c.d` and `::ffff:a.b.c.d`). An address with a scope (`fe80::1%eth0`) is kept as
//! written: its canonical text depends on the computer's interfaces.

use std::net::{Ipv4Addr, Ipv6Addr};

/// `ssh`'s form of a host name or address (see the module documentation).
#[must_use]
pub fn canonical_host_name(name: &str) -> String {
    if !is_address(name) {
        return name.to_ascii_lowercase();
    }
    match numeric(name) {
        Some(canonical) if !canonical.eq_ignore_ascii_case(name) => canonical,
        _ => name.to_owned(),
    }
}

/// `is_addr`: holds a `%` or a `:`, is made only of digits and dots, or reads as an address.
fn is_address(name: &str) -> bool {
    name.contains(['%', ':'])
        || name.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        || numeric(name).is_some()
}

/// The canonical text of a numeric address, if `name` is one.
fn numeric(name: &str) -> Option<String> {
    if name.contains('%') {
        return None;
    }
    if let Some(v4) = inet_aton(name) {
        return Some(v4.to_string());
    }
    name.parse::<Ipv6Addr>().ok().map(inet_ntop6)
}

/// glibc's `inet_aton_exact` (`resolv/inet_addr.c`).
fn inet_aton(text: &str) -> Option<Ipv4Addr> {
    const MAX: [u64; 4] = [0xffff_ffff, 0x00ff_ffff, 0xffff, 0xff];
    let mut parts: Vec<u64> = Vec::with_capacity(4);
    let mut rest = text;
    loop {
        if !rest.starts_with(|c: char| c.is_ascii_digit()) {
            return None;
        }
        let (value, after) = strtoul(rest)?;
        if value > 0xffff_ffff {
            return None;
        }
        match after.strip_prefix('.') {
            Some(next) => {
                if parts.len() > 2 || value > 0xff {
                    return None;
                }
                parts.push(value);
                rest = next;
            }
            None => {
                if !after.is_empty() || value > MAX[parts.len()] {
                    return None;
                }
                let mut address = value;
                for (index, part) in parts.iter().enumerate() {
                    address |= part << (24 - 8 * index);
                }
                return Some(Ipv4Addr::from(u32::try_from(address).ok()?));
            }
        }
    }
}

/// `strtoul(s, &end, 0)` for a string starting with a digit: the value and the rest.
fn strtoul(text: &str) -> Option<(u64, &str)> {
    let bytes = text.as_bytes();
    let (radix, start) = match bytes {
        [b'0', b'x' | b'X', next, ..] if next.is_ascii_hexdigit() => (16, 2),
        [b'0', ..] => (8, 0),
        _ => (10, 0),
    };
    let digits = bytes[start..]
        .iter()
        .take_while(|b| char::from(**b).is_digit(radix))
        .count();
    let end = start + digits;
    // ERANGE: more than an unsigned long holds.
    let value = u64::from_str_radix(&text[start..end], radix).ok()?;
    Some((value, &text[end..]))
}

/// glibc's `inet_ntop6`: the longest run of two or more zero groups (the first of equal ones)
/// becomes `::`, and `::a.b.c.d` and `::ffff:a.b.c.d` end in IPv4 form.
fn inet_ntop6(address: Ipv6Addr) -> String {
    let words = address.segments();
    let (mut best, mut current): ((usize, usize), Option<(usize, usize)>) = ((0, 0), None);
    for (i, &word) in words.iter().enumerate() {
        if word == 0 {
            let run = current.map_or((i, 1), |(base, len)| (base, len + 1));
            current = Some(run);
            if run.1 > best.1 {
                best = run;
            }
        } else {
            current = None;
        }
    }
    let best = (best.1 >= 2).then_some(best);
    let mut out = String::new();
    let mut i = 0;
    while i < 8 {
        if let Some((base, len)) = best
            && i >= base
            && i < base + len
        {
            if i == base {
                out.push(':');
            }
            i += 1;
            continue;
        }
        if i != 0 {
            out.push(':');
        }
        if i == 6
            && best.is_some_and(|(base, len)| {
                base == 0 && (len == 6 || (len == 5 && words[5] == 0xffff))
            })
        {
            let [a, b] = words[6].to_be_bytes();
            let [c, d] = words[7].to_be_bytes();
            out.push_str(&format!("{a}.{b}.{c}.{d}"));
            return out;
        }
        out.push_str(&format!("{:x}", words[i]));
        i += 1;
    }
    if best.is_some_and(|(base, len)| base + len == 8) {
        out.push(':');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each pair was printed by `ssh -F /dev/null -G <name>` (OpenSSH 10.6p1, glibc, Fedora 45).
    #[test]
    fn names_match_ssh_g() {
        for (name, expected) in [
            ("Web.Example.ORG", "web.example.org"),
            ("::FFFF:192.0.2.1", "::FFFF:192.0.2.1"),
            ("::ffff:c000:201", "::ffff:192.0.2.1"),
            ("2001:DB8::0001", "2001:db8::1"),
            ("0x7f.1", "127.0.0.1"),
            ("127.1", "127.0.0.1"),
            ("192.0.2.010", "192.0.2.8"),
            ("FE80::1%eth0", "FE80::1%eth0"),
            ("[::1]", "[::1]"),
            ("1..2", "1..2"),
            ("0x", "0x"),
            ("0x.1", "0x.1"),
            ("4294967295", "255.255.255.255"),
            ("4294967296", "4294967296"),
            ("0x100000000", "0x100000000"),
            ("01.2.3.4", "1.2.3.4"),
            ("1.2.3.0x", "1.2.3.0x"),
            ("1.2.3.", "1.2.3."),
            (".1", ".1"),
            ("1.2.3.4.5", "1.2.3.4.5"),
            ("08.1", "08.1"),
            ("0X1F.1", "31.0.0.1"),
            ("::1.2.3.4", "::1.2.3.4"),
            ("::c000:201", "::192.0.2.1"),
            ("::ffff:0:c000:201", "::ffff:0:c000:201"),
            ("1::", "1::"),
            ("FFFF::", "FFFF::"),
            ("::FFFF:C000:0201", "::ffff:192.0.2.1"),
            ("::0:1", "::1"),
            ("2001:db8:0:0:1:0:0:1", "2001:db8::1:0:0:1"),
            ("1:0:0:2:0:0:0:3", "1:0:0:2::3"),
            ("0:0:0:0:0:0:0:0", "::"),
            ("::0.0.1.2", "::102"),
            ("::0.1.0.0", "::0.1.0.0"),
            ("::1:0:0", "::1:0:0"),
            ("::ffff:0.0.0.0", "::ffff:0.0.0.0"),
            ("::FFFF:1.2.3.4", "::FFFF:1.2.3.4"),
            ("1:2:3:4:5:6:7:8", "1:2:3:4:5:6:7:8"),
            ("1:2:3:4:5:6:1.2.3.4", "1:2:3:4:5:6:102:304"),
            ("0::0:0:0:0:0:1:2", "0::0:0:0:0:0:1:2"),
            ("00000::1", "00000::1"),
            ("1:2:3:4:5:6:7::", "1:2:3:4:5:6:7:0"),
            ("::ffff:1.2.3", "::ffff:1.2.3"),
            ("fe80::1%lo", "fe80::1%lo"),
        ] {
            assert_eq!(canonical_host_name(name), expected, "{name}");
        }
    }
}
