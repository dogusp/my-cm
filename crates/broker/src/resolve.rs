//! Name resolution through the system resolver, `getaddrinfo(3)`, so that everything the user's
//! system is set up with applies: `/etc/nsswitch.conf`, `/etc/hosts`, systemd-resolved, mDNS
//! through `nss-mdns`, search domains.
//!
//! Each address family is asked separately (`AF_INET6` and `AF_INET`), in parallel, because
//! Happy Eyeballs (RFC 8305 section 3) starts connecting as soon as one family's answer is in
//! and does not wait for a slow `AAAA` query when the `A` answer is there. The price: glibc's
//! RFC 6724 ordering (and `/etc/gai.conf`) then applies within each family but not between
//! them; RFC 8305 section 4 puts IPv6 first, which is RFC 6724's default policy, and its
//! interleaving falls back to IPv4 within 250 ms when IPv6 is not usable.
//!
//! `AI_ADDRCONFIG` is not used: glibc ignores loopback addresses for it, so on a machine (or a
//! container) without a global address it would refuse `localhost`; an address family that is not
//! configured fails its attempt at once with `ENETUNREACH` instead.
//!
//! This runs only in the resolver helper process (`helper.rs`), never in the main process: a DNS
//! answer is written by a server, and the main process parses nothing a server wrote. Killing
//! the helper is how a lookup is cancelled; `getaddrinfo` itself cannot be.

use std::ffi::CString;
use std::future::Future;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

use crate::error::{Family, ResolveFailure};
use crate::target::HostName;

/// The most addresses kept from one family's answer; the rest are dropped. A name that resolves
/// to more is unusual, and every address is a connection attempt and a line in the error.
pub const MAX_ADDRESSES_PER_FAMILY: usize = 16;

/// What one family's lookup ended with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum LookupError {
    /// `EAI_NONAME`, `EAI_NODATA`, `EAI_ADDRFAMILY`: no address of this family.
    NotFound,
    /// The resolver failed.
    Failed(ResolveFailure),
}

/// Looks up the addresses of a name in one family; the port of every address is 0.
pub(crate) trait Resolve {
    /// Starts the lookup. The future owns everything it needs.
    fn lookup(
        &self,
        name: &HostName,
        family: Family,
    ) -> impl Future<Output = Result<Vec<SocketAddr>, LookupError>> + Send + 'static;
}

/// Owns the list `getaddrinfo` returned and frees it.
struct AddrInfoList(*mut libc::addrinfo);

impl Drop for AddrInfoList {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: the pointer came from a successful `getaddrinfo` call, is freed exactly once
            // (here) and nothing borrowed from the list outlives this value.
            unsafe { libc::freeaddrinfo(self.0) };
        }
    }
}

/// One family's addresses of `name`, through `getaddrinfo(3)`, blocking. Called by the resolver
/// helper only.
pub(crate) fn getaddrinfo(name: &HostName, family: Family) -> Result<Vec<SocketAddr>, LookupError> {
    // A validated host name holds letters, digits, `-`, `_` and `.` only: never a NUL.
    let c_name = CString::new(name.as_str())
        .map_err(|_| LookupError::Failed(ResolveFailure::Other { code: 0 }))?;
    // SAFETY: `addrinfo` is a plain C struct of integers and pointers; all-zero (null pointers,
    // no flags) is the value getaddrinfo(3) documents for unused hint fields.
    let mut hints: libc::addrinfo = unsafe { std::mem::zeroed() };
    hints.ai_family = match family {
        Family::Ipv4 => libc::AF_INET,
        Family::Ipv6 => libc::AF_INET6,
    };
    hints.ai_socktype = libc::SOCK_STREAM;
    hints.ai_protocol = libc::IPPROTO_TCP;
    let mut list: *mut libc::addrinfo = std::ptr::null_mut();
    // SAFETY: `c_name` is a NUL-terminated string alive for the call, the service is null (allowed
    // when the node is not), `hints` is a valid struct, and `list` is a valid out-pointer.
    let code = unsafe { libc::getaddrinfo(c_name.as_ptr(), std::ptr::null(), &hints, &mut list) };
    if code != 0 {
        // Read errno before anything else can change it.
        let errno = io::Error::last_os_error().raw_os_error().unwrap_or(0);
        return Err(classify(code, errno));
    }
    let list = AddrInfoList(list);
    let mut addresses = Vec::new();
    let mut entry = list.0;
    while !entry.is_null() && addresses.len() < MAX_ADDRESSES_PER_FAMILY {
        // SAFETY: `entry` is a non-null node of the list owned by `list`, which is alive.
        let info = unsafe { &*entry };
        if let Some(address) = socket_addr(info) {
            addresses.push(address);
        }
        entry = info.ai_next;
    }
    if addresses.is_empty() {
        return Err(LookupError::NotFound);
    }
    Ok(addresses)
}

/// The address of one `addrinfo` node, if it is one of ours.
fn socket_addr(info: &libc::addrinfo) -> Option<SocketAddr> {
    if info.ai_addr.is_null() {
        return None;
    }
    let len = usize::try_from(info.ai_addrlen).ok()?;
    match info.ai_family {
        libc::AF_INET if len >= std::mem::size_of::<libc::sockaddr_in>() => {
            // SAFETY: the node says its address is an `AF_INET` one at least as long as
            // `sockaddr_in`; `read_unaligned` makes no alignment assumption.
            let sin = unsafe { info.ai_addr.cast::<libc::sockaddr_in>().read_unaligned() };
            let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
            Some(SocketAddr::V4(SocketAddrV4::new(ip, 0)))
        }
        libc::AF_INET6 if len >= std::mem::size_of::<libc::sockaddr_in6>() => {
            // SAFETY: as above, for `AF_INET6` and `sockaddr_in6`.
            let sin6 = unsafe { info.ai_addr.cast::<libc::sockaddr_in6>().read_unaligned() };
            let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
            Some(SocketAddr::V6(SocketAddrV6::new(
                ip,
                0,
                sin6.sin6_flowinfo,
                sin6.sin6_scope_id,
            )))
        }
        _ => None,
    }
}

/// glibc's `EAI_ADDRFAMILY` (`<netdb.h>`, under `__USE_GNU`): the host has no address in the
/// family asked for. The `libc` crate does not export it on Linux; musl never returns it.
const EAI_ADDRFAMILY: i32 = -9;

/// Maps a `getaddrinfo` error code (and `errno`, for `EAI_SYSTEM`).
fn classify(code: i32, errno: i32) -> LookupError {
    match code {
        libc::EAI_NONAME | libc::EAI_NODATA | EAI_ADDRFAMILY => LookupError::NotFound,
        libc::EAI_AGAIN => LookupError::Failed(ResolveFailure::Temporary),
        libc::EAI_FAIL => LookupError::Failed(ResolveFailure::ServerFailed),
        libc::EAI_MEMORY => LookupError::Failed(ResolveFailure::OutOfMemory),
        libc::EAI_SYSTEM => LookupError::Failed(ResolveFailure::System { errno }),
        code => LookupError::Failed(ResolveFailure::Other { code }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_codes() {
        assert_eq!(classify(libc::EAI_NONAME, 0), LookupError::NotFound);
        assert_eq!(classify(libc::EAI_NODATA, 0), LookupError::NotFound);
        assert_eq!(classify(EAI_ADDRFAMILY, 0), LookupError::NotFound);
        assert_eq!(
            classify(libc::EAI_AGAIN, 0),
            LookupError::Failed(ResolveFailure::Temporary)
        );
        assert_eq!(
            classify(libc::EAI_FAIL, 0),
            LookupError::Failed(ResolveFailure::ServerFailed)
        );
        assert_eq!(
            classify(libc::EAI_SYSTEM, libc::EMFILE),
            LookupError::Failed(ResolveFailure::System {
                errno: libc::EMFILE
            })
        );
        assert_eq!(
            classify(libc::EAI_SERVICE, 0),
            LookupError::Failed(ResolveFailure::Other {
                code: libc::EAI_SERVICE
            })
        );
    }

    // The one lookup through the real system resolver: `localhost`, which never touches the
    // network (RFC 6761 section 6.3; /etc/hosts or nss-myhostname). A name that does not exist
    // would ask a name server (glibc does not answer `.invalid` itself), so "not found" is
    // covered hermetically: `error_codes` above, and a scripted helper in `tests/connect.rs`.

    #[test]
    fn localhost_resolves_in_each_family() {
        let name = HostName::new("localhost").unwrap();
        let v4 = getaddrinfo(&name, Family::Ipv4).unwrap();
        assert!(
            v4.iter().all(|a| a.is_ipv4() && a.ip().is_loopback()),
            "{v4:?}"
        );
        assert!(!v4.is_empty());
        // IPv6 for localhost depends on /etc/hosts; when present it is ::1 and only IPv6.
        if let Ok(v6) = getaddrinfo(&name, Family::Ipv6) {
            assert!(
                v6.iter().all(|a| a.is_ipv6() && a.ip().is_loopback()),
                "{v6:?}"
            );
        }
    }
}
