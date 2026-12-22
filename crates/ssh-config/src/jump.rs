//! `ProxyJump` hops: `[user@]host[:port]` or `ssh://[user@]host[:port]`, comma-separated
//! (OpenSSH 10.6p1 `parse_jump` in `readconf.c`, `parse_user_host_port`, `parse_uri`,
//! `hpdelim2`, `cleanhostname`, `urldecode` and `valid_domain` in `misc.c`).

use crate::ConfigError;
use crate::files::FileProvider;

/// One hop as written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HopSpec {
    /// The user given for the hop, if any (it overrides the hop's own `User`).
    pub user: Option<String>,
    /// The host, as the configuration is queried with it.
    pub host: String,
    /// The port given for the hop, if any (it overrides the hop's own `Port`).
    pub port: Option<u16>,
}

/// The hops of a `ProxyJump` value, first hop first. `None` for `none`.
pub(crate) fn parse_jump(
    value: &str,
    files: &dyn FileProvider,
) -> Result<Option<Vec<HopSpec>>, ConfigError> {
    if value.eq_ignore_ascii_case("none") {
        return Ok(None);
    }
    // `parse_jump` cuts the value at a `#` and trims trailing whitespace.
    let value = value.split('#').next().unwrap_or_default().trim_end();
    let hops = value
        .split(',')
        .map(|hop| {
            parse_hop(hop, files)
                .ok_or_else(|| ConfigError::BadProxyJump(Some(crate::excerpt(value))))
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Some(hops))
}

/// One hop. In a configuration file `parse_jump` checks the form only (not `strict`); the
/// host and user are checked when the hop itself is resolved, as the `ssh` started for it
/// checks its command line.
fn parse_hop(hop: &str, files: &dyn FileProvider) -> Option<HopSpec> {
    if let Some(uri) = hop.strip_prefix("ssh://") {
        return parse_uri(uri, files);
    }
    // `parse_user_host_port`: the user is before the last `@`.
    let (user, rest) = match hop.rfind('@') {
        Some(at) => {
            let user = &hop[..at];
            if user.is_empty() {
                return None;
            }
            (Some(user.to_owned()), &hop[at + 1..])
        }
        None => (None, hop),
    };
    let (host, delimiter, rest) = hpdelim(rest)?;
    if host.is_empty() || delimiter == Some('/') {
        return None;
    }
    let port = match rest {
        Some(port) if !port.is_empty() => Some(a2port(port, files)?),
        _ => None,
    };
    Some(HopSpec {
        user,
        host: clean_host_name(host).to_owned(),
        port,
    })
}

fn parse_uri(uri: &str, files: &dyn FileProvider) -> Option<HopSpec> {
    // The user is before the first `@`; connection parameters after `;` are ignored.
    let (user, rest) = match uri.find('@') {
        Some(at) => {
            let info = &uri[..at];
            let user = info.split(';').next().unwrap_or_default();
            if user.is_empty() {
                return None;
            }
            (Some(url_decode(user)?), &uri[at + 1..])
        }
        None => (None, uri),
    };
    let (host, delimiter, rest) = hpdelim(rest)?;
    let host = clean_host_name(host);
    if host.is_empty() || !valid_domain(host) {
        return None;
    }
    let mut port = None;
    if let Some(rest) = rest.filter(|rest| !rest.is_empty()) {
        let mut path = Some(rest);
        if delimiter == Some(':') {
            let (number, after) = match rest.find('/') {
                Some(slash) => (&rest[..slash], Some(&rest[slash + 1..])),
                None => (rest, None),
            };
            port = Some(a2port(number, files)?);
            path = after;
        }
        // `parse_ssh_uri` refuses a path.
        if path.is_some_and(|path| !path.is_empty()) {
            return None;
        }
    }
    Some(HopSpec {
        user,
        host: host.to_owned(),
        port,
    })
}

/// `hpdelim2`: the host (bracketed IPv6 kept whole), the delimiter after it and the rest.
fn hpdelim(s: &str) -> Option<(&str, Option<char>, Option<&str>)> {
    let end = if s.starts_with('[') {
        s.find(']')? + 1
    } else {
        s.find([':', '/']).unwrap_or(s.len())
    };
    match s[end..].chars().next() {
        None => Some((s, None, None)),
        Some(c @ (':' | '/')) => Some((&s[..end], Some(c), Some(&s[end + 1..]))),
        Some(_) => None,
    }
}

/// `ssh_valid_hostname`: no shell or quoting characters, whitespace or control characters,
/// and no leading `-`.
pub(crate) fn valid_hostname(name: &str) -> bool {
    !name.starts_with('-')
        && !name.bytes().any(|b| {
            b"'`\"$\\;&<>|(){},".contains(&b) || b.is_ascii_whitespace() || b.is_ascii_control()
        })
}

/// `ssh_valid_ruser`: no shell or quoting characters or control characters, and no `-` at
/// the start or after whitespace.
pub(crate) fn valid_ruser(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.first() == Some(&b'-') {
        return false;
    }
    bytes.iter().enumerate().all(|(index, &b)| {
        !b.is_ascii_control()
            && !b"'`\";&<>|(){}$\\".contains(&b)
            && !((b == b' ' || (0x09..=0x0d).contains(&b)) && bytes.get(index + 1) == Some(&b'-'))
    })
}

/// `cleanhostname`: `[address]` without its brackets.
fn clean_host_name(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
        .unwrap_or(host)
}

/// `a2port` (a number or a service name), refusing 0 as `parse_user_host_port` and
/// `parse_uri` do.
fn a2port(text: &str, files: &dyn FileProvider) -> Option<u16> {
    crate::keywords::a2port(text, files).filter(|&port| port > 0)
}

/// `urldecode`: `+` is a space, `%XX` a byte (never NUL).
fn url_decode(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => out.push(b' '),
            b'%' => {
                let hex = bytes.get(i + 1..i + 3)?;
                let value = u8::from_str_radix(std::str::from_utf8(hex).ok()?, 16).ok()?;
                if value == 0 || !hex.iter().all(u8::is_ascii_hexdigit) {
                    return None;
                }
                out.push(value);
                i += 2;
            }
            byte => out.push(byte),
        }
        i += 1;
    }
    String::from_utf8(out).ok()
}

/// `valid_domain`: letters, digits, `-`, `_` and single dots, starting with a letter, digit
/// or `_`.
fn valid_domain(name: &str) -> bool {
    let bytes = name.as_bytes();
    let Some(&first) = bytes.first() else {
        return false;
    };
    if !first.is_ascii_alphanumeric() && first != b'_' {
        return false;
    }
    let mut last = 0u8;
    for &c in bytes {
        if last == b'.' && c == b'.' {
            return false;
        }
        if c != b'.' && c != b'-' && c != b'_' && !c.is_ascii_alphanumeric() {
            return false;
        }
        last = c;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::files::MemoryFiles;

    fn parse(value: &str) -> Result<Option<Vec<HopSpec>>, ConfigError> {
        parse_jump(value, &MemoryFiles::new())
    }

    fn hop(user: Option<&str>, host: &str, port: Option<u16>) -> HopSpec {
        HopSpec {
            user: user.map(str::to_owned),
            host: host.to_owned(),
            port,
        }
    }

    #[test]
    fn hops_in_every_form() {
        assert_eq!(parse("none").unwrap(), None);
        assert_eq!(parse("NONE").unwrap(), None);
        assert_eq!(
            parse(
                "bastion.example.org:2200,op@[2001:db8::1]:23,a@b@c,ssh://u%40x@d.example.org:24"
            )
            .unwrap()
            .unwrap(),
            vec![
                hop(None, "bastion.example.org", Some(2200)),
                hop(Some("op"), "2001:db8::1", Some(23)),
                hop(Some("a@b"), "c", None),
                hop(Some("u@x"), "d.example.org", Some(24)),
            ]
        );
        assert_eq!(
            parse("j # comment ").unwrap().unwrap(),
            vec![hop(None, "j", None)]
        );
    }

    #[test]
    fn names_are_checked_as_ssh_checks_its_command_line() {
        for host in ["db.example.org", "192.0.2.1", "2001:db8::1", "a_b", "x/y"] {
            assert!(valid_hostname(host), "{host}");
        }
        for host in [
            "-oProxyCommand=x",
            "a;b",
            "a b",
            "\"q\"",
            "a$b",
            "a,b",
            "a\u{7f}",
        ] {
            assert!(!valid_hostname(host), "{host}");
        }
        for user in ["deploy", "a b", "first.last@example.org", "a-b"] {
            assert!(valid_ruser(user), "{user}");
        }
        for user in ["-l", "a -b", "a;b", "a$b", "a`b", "a\tb\u{1}"] {
            assert!(!valid_ruser(user), "{user}");
        }
    }

    #[test]
    fn bad_hops_are_refused() {
        for value in [
            "",
            "@host",
            "host:0",
            "host:65536",
            "host:ssh",
            "host/path",
            "[::1",
            "a,,b",
            "ssh://[::1]",
            "ssh://host/path",
            "ssh://@host",
            "ssh://u%00@host",
            "ssh://-host",
        ] {
            assert!(parse(value).is_err(), "{value}");
        }
    }
}
