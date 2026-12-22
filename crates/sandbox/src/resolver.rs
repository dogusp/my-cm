//! What a name-resolver process needs: the NSS modules of the `hosts:` database loaded before
//! confinement, and the files, Unix sockets and ports `getaddrinfo(3)` reaches.
//!
//! glibc loads the NSS modules `/etc/nsswitch.conf` names (`dlopen`) the first time a lookup
//! reaches them; a confined process may map no new code (no `PROT_EXEC`), so
//! [`confine`](crate::confine) loads them beforehand for a [name-resolution
//! policy](crate::Policy::for_name_resolution). A later `dlopen` of the same module by glibc
//! finds it loaded and maps nothing.
//!
//! What a confined resolver can still do if a DNS answer or a module exploits it is written on
//! [`Policy::for_name_resolution`](crate::Policy::for_name_resolution): read these files, list
//! interface addresses, routes and neighbours through `NETLINK_ROUTE`, send to port 53 (TCP and
//! UDP) and UDP port 0 of any host (any port below Landlock ABI 4 for TCP and 10 for UDP), bind
//! abstract Unix socket names, and test whether a path exists; nothing else. Modules are found
//! by `dlopen`, which searches the program's `RUNPATH`: the confining program must have none.
//!
//! The lists below were taken from what glibc 2.44, systemd 262's `nss-resolve` and
//! `nss-myhostname`, and `nss-mdns` 0.15.1 do in `getaddrinfo` for one address family
//! (`AF_INET` or `AF_INET6`, `SOCK_STREAM`), traced system call by system call on Fedora.

use std::ffi::CString;

/// Files `getaddrinfo` reads: the resolver configuration (`resolv.conf` is followed to its
/// target, such as `/run/systemd/resolve/stub-resolv.conf`), the host table, the NSS
/// configuration, address sorting rules, and whether IPv6 is disabled (`nss-myhostname`).
/// Missing ones are skipped.
pub(crate) const READABLE_FILES: &[&str] = &[
    "/etc/hosts",
    "/etc/nsswitch.conf",
    "/etc/resolv.conf",
    "/etc/host.conf",
    "/etc/gai.conf",
    "/etc/mdns.allow",
    "/proc/sys/net/ipv6/conf/all/disable_ipv6",
];

/// The Unix sockets of local resolvers: systemd-resolved's Varlink socket (`nss-resolve`), nscd
/// (glibc's cache client) and Avahi (`nss-mdns`). Missing ones are skipped.
pub(crate) const RESOLVER_SOCKETS: &[&str] = &[
    "/run/systemd/resolve/io.systemd.Resolve",
    "/run/nscd/socket",
    "/run/avahi-daemon/socket",
];

/// The NSS configuration file.
const NSSWITCH: &str = "/etc/nsswitch.conf";

/// The services of the `hosts:` database in an `nsswitch.conf` text, in order and without
/// duplicates; glibc's default (`dns files`) when there is no `hosts:` line. Only names made of
/// ASCII letters, digits, `_` and `-` are kept: a module is loaded as `libnss_<name>.so.2`, so
/// nothing else may reach a library path.
pub(crate) fn hosts_services(text: &str) -> Vec<String> {
    let mut services: Vec<String> = Vec::new();
    let mut found = false;
    for line in text.lines() {
        // Comments run from `#` to the end of the line.
        let line = line.split('#').next().unwrap_or_default();
        let Some((database, rest)) = line.split_once(':') else {
            continue;
        };
        if database.trim() != "hosts" {
            continue;
        }
        // The last `hosts:` line wins, as in glibc.
        found = true;
        services.clear();
        let mut in_action = false;
        for token in rest.split_whitespace() {
            // Action blocks such as `[NOTFOUND=return]`, possibly split over several tokens.
            if in_action || token.starts_with('[') {
                in_action = !token.ends_with(']');
                continue;
            }
            let valid = token
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-');
            if valid && !services.iter().any(|known| known == token) {
                services.push(token.to_owned());
            }
        }
    }
    if !found {
        services = vec!["dns".to_owned(), "files".to_owned()];
    }
    services
}

/// Loads the NSS modules of the `hosts:` database and returns the names of those that loaded.
/// A module that does not exist is skipped, as glibc skips it (`UNAVAIL`). The modules stay
/// loaded for the life of the process (there is no `dlclose`).
pub(crate) fn preload_hosts_modules() -> Vec<String> {
    let text = std::fs::read_to_string(NSSWITCH).unwrap_or_default();
    let mut loaded = Vec::new();
    for service in hosts_services(&text) {
        let Ok(library) = CString::new(format!("libnss_{service}.so.2")) else {
            continue;
        };
        // SAFETY: `library` is a NUL-terminated name; loading runs the module's constructors, as
        // glibc's own lookup would on first use. The handle is never closed, so the module stays
        // mapped for the process's life.
        let handle = unsafe { libc::dlopen(library.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
        if !handle.is_null() {
            loaded.push(service);
        }
    }
    loaded
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn the_hosts_line_gives_its_services_in_order() {
        let text = "passwd: files sss\n\
                    # hosts: nothing\n\
                    hosts:      files myhostname mdns4_minimal [NOTFOUND=return] resolve [!UNAVAIL=return] dns # end\n\
                    group: files\n";
        assert_eq!(
            hosts_services(text),
            ["files", "myhostname", "mdns4_minimal", "resolve", "dns"]
        );
    }

    #[test]
    fn action_blocks_split_over_tokens_are_skipped() {
        assert_eq!(
            hosts_services("hosts: files [ NOTFOUND=return UNAVAIL=continue ] dns\n"),
            ["files", "dns"]
        );
    }

    #[test]
    fn the_last_hosts_line_wins_and_duplicates_are_dropped() {
        assert_eq!(
            hosts_services("hosts: files\nhosts: dns dns files\n"),
            ["dns", "files"]
        );
    }

    #[test]
    fn without_a_hosts_line_glibc_s_default_applies() {
        assert_eq!(hosts_services(""), ["dns", "files"]);
        assert_eq!(hosts_services("passwd: files\n"), ["dns", "files"]);
    }

    #[test]
    fn names_that_could_reach_another_path_are_dropped() {
        assert_eq!(
            hosts_services("hosts: ../../tmp/evil files a/b dns.so x\0y\n"),
            ["files"]
        );
    }

    proptest! {
        #[test]
        fn any_text_gives_only_safe_names(text in any::<String>()) {
            for service in hosts_services(&text) {
                prop_assert!(!service.is_empty());
                prop_assert!(service
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-'));
            }
        }

        #[test]
        fn a_hosts_line_of_valid_names_round_trips(
            names in proptest::collection::vec("[a-z][a-z0-9_]{0,12}", 1..6),
        ) {
            let line = format!("hosts: {}\n", names.join(" "));
            let mut expected: Vec<String> = Vec::new();
            for name in names {
                if !expected.contains(&name) {
                    expected.push(name);
                }
            }
            prop_assert_eq!(hosts_services(&line), expected);
        }
    }
}
