//! This process's entry in the password database (`getpwuid_r(3)`): the local user name and
//! home folder, which OpenSSH's `ssh` takes from there and not from the environment (`ssh.c`:
//! `pw = getpwuid(getuid())`, then `pw->pw_name` and `pw->pw_dir` for the default user, `%u`,
//! `%d`, `~` and `~/.ssh/config`).

use std::ffi::CStr;
use std::io;
use std::path::PathBuf;

use crate::ConfigError;

/// The buffer tried first when the C library suggests none (`sysconf` gives glibc's 1024).
const FIRST_BUFFER: usize = 1024;

/// The largest buffer tried for one entry. An entry holds a name, a password field, a comment
/// and two paths; one that needs more than this is not a real entry and is refused.
const MAX_BUFFER: usize = 1 << 20;

/// How often a lookup interrupted by a signal is started again.
const MAX_INTERRUPTED: u32 = 8;

/// A user's name and home folder from the password database.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Entry {
    /// `pw_name`.
    pub(crate) name: String,
    /// `pw_dir`.
    pub(crate) home: PathBuf,
}

/// The password database's entry for `uid`, through the re-entrant `getpwuid_r` (NSS: files,
/// and whatever directory service the system names, so it may block).
///
/// # Errors
/// [`ConfigError::NoLocalUser`] when the database has no entry for `uid`, or one without a
/// name or with a home folder that is not an absolute path (`ssh` would read `/.ssh/config`
/// for an empty one; a connection manager refuses to guess); [`ConfigError::LocalUserLookup`]
/// when it cannot be read (or the entry is larger than [`MAX_BUFFER`]);
/// [`ConfigError::LocalUserNotUtf8`] when the name or home folder is not UTF-8.
pub(crate) fn lookup(uid: u32) -> Result<Entry, ConfigError> {
    let mut size = first_buffer();
    let mut interrupted = 0;
    loop {
        let mut buffer: Vec<libc::c_char> = vec![0; size];
        // SAFETY: `passwd` is a C struct of pointers and integers, for which all zeroes is a
        // valid value (null pointers, zero ids); `getpwuid_r` overwrites it on success.
        let mut entry: libc::passwd = unsafe { std::mem::zeroed() };
        let mut found: *mut libc::passwd = std::ptr::null_mut();
        // SAFETY: `entry`, `buffer` (exactly `buffer.len()` writable bytes) and `found` are
        // live, exclusively borrowed and outlive the call; `getpwuid_r` writes only into them
        // and keeps no pointer to them after it returns.
        let code = unsafe {
            libc::getpwuid_r(
                uid,
                &raw mut entry,
                buffer.as_mut_ptr(),
                buffer.len(),
                &raw mut found,
            )
        };
        match code {
            0 if found.is_null() => return Err(ConfigError::NoLocalUser),
            // `found` points at `entry`, whose strings point into `buffer`; both are still
            // alive here and are read before either is dropped.
            0 => return entry_of(&entry),
            libc::ERANGE if size < MAX_BUFFER => size = size.saturating_mul(2).min(MAX_BUFFER),
            libc::EINTR if interrupted < MAX_INTERRUPTED => interrupted += 1,
            // What C libraries and NSS modules return for "no such user" instead of 0
            // (getpwnam(3), NOTES).
            libc::ENOENT | libc::ESRCH | libc::EBADF | libc::EPERM => {
                return Err(ConfigError::NoLocalUser);
            }
            code => {
                return Err(ConfigError::LocalUserLookup(io::Error::from_raw_os_error(
                    code,
                )));
            }
        }
    }
}

/// The size the C library suggests for one entry's strings, within the bounds above.
fn first_buffer() -> usize {
    // SAFETY: `sysconf` only reads a configuration value; it takes no pointers.
    let suggested = unsafe { libc::sysconf(libc::_SC_GETPW_R_SIZE_MAX) };
    usize::try_from(suggested)
        .ok()
        .filter(|&size| size > 0)
        .map_or(FIRST_BUFFER, |size| size.min(MAX_BUFFER))
}

/// The name and home folder of an entry `getpwuid_r` filled in.
fn entry_of(entry: &libc::passwd) -> Result<Entry, ConfigError> {
    let text = |field: *const libc::c_char| -> Result<String, ConfigError> {
        if field.is_null() {
            // An NSS module may leave a field out; checked as empty below.
            return Ok(String::new());
        }
        // SAFETY: `getpwuid_r` succeeded, so a non-null field points at a NUL-terminated
        // string inside the caller's buffer, which is alive for this call.
        let bytes = unsafe { CStr::from_ptr(field) }.to_bytes();
        String::from_utf8(bytes.to_vec()).map_err(|_| ConfigError::LocalUserNotUtf8)
    };
    let name = text(entry.pw_name)?;
    let home = PathBuf::from(text(entry.pw_dir)?);
    if name.is_empty() || !home.is_absolute() {
        return Err(ConfigError::NoLocalUser);
    }
    Ok(Entry { name, home })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn this_process_has_an_entry_with_a_name_and_an_absolute_home() {
        let entry = lookup(rustix::process::getuid().as_raw()).unwrap();
        assert!(!entry.name.is_empty());
        assert!(entry.home.is_absolute(), "{entry:?}");
    }

    #[test]
    fn root_is_root() {
        let entry = lookup(0).unwrap();
        assert_eq!(entry.name, "root");
    }

    #[test]
    fn a_user_id_without_an_entry_is_no_local_user() {
        // In the range systemd reserves and never assigns (2^31 to 2^32 - 2), away from
        // `(uid_t)-2`, which old systems gave to `nfsnobody`.
        let result = lookup(3_000_000_000);
        assert!(
            matches!(result, Err(ConfigError::NoLocalUser)),
            "{result:?}"
        );
    }

    #[test]
    fn the_first_buffer_is_within_its_bounds() {
        let size = first_buffer();
        assert!((1..=MAX_BUFFER).contains(&size), "{size}");
    }
}
