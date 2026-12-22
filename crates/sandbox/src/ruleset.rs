//! The Landlock wall: no file system access except below the allowed folders, no TCP (and, from
//! ABI 10, no UDP), abstract Unix sockets and signals scoped to the sandbox (ABI 6).
//!
//! The ruleset asks for everything the newest ABI this build knows (10) can restrict, in the
//! `landlock` crate's best-effort mode: on an older kernel, what it cannot enforce is left out and
//! the report says what was enforced. Whether the result is enough (ABI 4 or a namespace wall)
//! is decided before, in `confine`.

use landlock::{
    ABI, Access, AccessFs, AccessNet, BitFlags, LandlockStatus, NetPort, PathBeneath, PathFd,
    Ruleset, RulesetAttr, RulesetCreated, RulesetCreatedAttr, RulesetStatus, Scope,
};

use crate::error::Error;
use crate::policy::{AllowedDir, DirAccess};
use crate::report::LandlockReport;

/// The newest Landlock ABI this build was written and tested against.
const TARGET_ABI: ABI = ABI::V10;

/// The first ABI that restricts connecting to Unix sockets by path (`ResolveUnix`).
pub(crate) const RESOLVE_UNIX_ABI: u32 = 9;

/// The first ABI that restricts UDP (`BindUdp`, `ConnectSendUdp`).
pub(crate) const UDP_ABI: u32 = 10;

/// The DNS port.
const DNS_PORT: u16 = 53;

/// The rules of a name-resolution policy: read its files, reach its resolvers' sockets, TCP and
/// UDP to the DNS port, and the UDP source-address probes (port 0) of RFC 6724 sorting, which
/// also bind an ephemeral port. Files and sockets that do not exist are skipped, and so are the
/// rules of rights `kernel_abi` cannot restrict (they would only be refused).
fn name_resolution_rules(
    mut ruleset: RulesetCreated,
    kernel_abi: u32,
) -> Result<RulesetCreated, Error> {
    for path in crate::resolver::READABLE_FILES {
        if let Ok(file) = PathFd::new(path) {
            ruleset = ruleset
                .add_rule(PathBeneath::new(file, AccessFs::ReadFile))
                .map_err(Error::Landlock)?;
        }
    }
    if kernel_abi >= RESOLVE_UNIX_ABI {
        for path in crate::resolver::RESOLVER_SOCKETS {
            if let Ok(socket) = PathFd::new(path) {
                ruleset = ruleset
                    .add_rule(PathBeneath::new(socket, AccessFs::ResolveUnix))
                    .map_err(Error::Landlock)?;
            }
        }
    }
    if kernel_abi >= crate::MIN_LANDLOCK_ABI {
        ruleset = ruleset
            .add_rule(NetPort::new(DNS_PORT, AccessNet::ConnectTcp))
            .map_err(Error::Landlock)?;
    }
    if kernel_abi >= UDP_ABI {
        ruleset = ruleset
            .add_rule(NetPort::new(DNS_PORT, AccessNet::ConnectSendUdp))
            .and_then(|ruleset| ruleset.add_rule(NetPort::new(0, AccessNet::ConnectSendUdp)))
            .and_then(|ruleset| ruleset.add_rule(NetPort::new(0, AccessNet::BindUdp)))
            .map_err(Error::Landlock)?;
    }
    Ok(ruleset)
}

/// The Landlock ABI of the running kernel, or `None` when Landlock is not built in or not
/// enabled.
///
/// The `landlock` crate keeps its version query private (it wants rulesets, not callers, to
/// adapt to the kernel), but my-cm must decide before confining whether Landlock alone is a wall,
/// so the documented query (`landlock_create_ruleset` with `LANDLOCK_CREATE_RULESET_VERSION`) is
/// made here through `libc`; `rustix` has no Landlock calls.
pub(crate) fn kernel_abi() -> Option<u32> {
    const LANDLOCK_CREATE_RULESET_VERSION: libc::c_uint = 1;
    // SAFETY: with a null attribute pointer, size 0 and the VERSION flag the call reads and writes
    // no memory; it returns the ABI version or -1 with errno set.
    let version = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<libc::c_void>(),
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    };
    u32::try_from(version).ok().filter(|&abi| abi > 0)
}

fn abi_number(abi: ABI) -> Option<u32> {
    Some(match abi {
        ABI::V1 => 1,
        ABI::V2 => 2,
        ABI::V3 => 3,
        ABI::V4 => 4,
        ABI::V5 => 5,
        ABI::V6 => 6,
        ABI::V7 => 7,
        ABI::V8 => 8,
        ABI::V9 => 9,
        ABI::V10 => 10,
        _ => return None,
    })
}

/// The rights a folder rule grants. Never: executing, making symbolic links (a link inside a
/// shared folder could point the user's other programs anywhere), device nodes, named pipes or
/// sockets, device `ioctl`s, or connecting to Unix sockets by path.
fn folder_rights(access: DirAccess) -> BitFlags<AccessFs> {
    let read = AccessFs::ReadFile | AccessFs::ReadDir;
    match access {
        DirAccess::ReadOnly => read,
        DirAccess::ReadWrite => {
            read | AccessFs::WriteFile
                | AccessFs::RemoveDir
                | AccessFs::RemoveFile
                | AccessFs::MakeDir
                | AccessFs::MakeReg
                | AccessFs::Refer
                | AccessFs::Truncate
        }
    }
}

/// Restricts the calling thread (the whole process, as `confine` runs single-threaded) with
/// Landlock, allowing only `dirs`.
pub(crate) fn restrict(
    dirs: &[AllowedDir<'_>],
    kernel_abi: u32,
    name_resolution: bool,
) -> Result<LandlockReport, Error> {
    let mut ruleset = Ruleset::default()
        .handle_access(AccessFs::from_all(TARGET_ABI))
        .and_then(|ruleset| ruleset.handle_access(AccessNet::from_all(TARGET_ABI)))
        .and_then(|ruleset| ruleset.scope(Scope::from_all(TARGET_ABI)))
        .and_then(Ruleset::create)
        .map_err(Error::Landlock)?;
    for dir in dirs {
        ruleset = ruleset
            .add_rule(PathBeneath::new(dir.fd, folder_rights(dir.access)))
            .map_err(Error::Landlock)?;
    }
    if name_resolution {
        ruleset = name_resolution_rules(ruleset, kernel_abi)?;
    }
    let status = ruleset.restrict_self().map_err(Error::Landlock)?;
    if status.ruleset == RulesetStatus::NotEnforced || !status.no_new_privs {
        return Err(Error::LandlockNotEnforced);
    }
    let enforced_abi = match status.landlock {
        LandlockStatus::Available { effective_abi, .. } => {
            abi_number(effective_abi).unwrap_or(kernel_abi)
        }
        _ => return Err(Error::LandlockNotEnforced),
    };
    Ok(LandlockReport {
        kernel_abi,
        enforced_abi,
        filesystem: enforced_abi >= 1,
        tcp: enforced_abi >= 4,
        udp: enforced_abi >= 10,
        scoped: enforced_abi >= 6,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{ErrorKind, Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::os::fd::AsFd;
    use std::os::linux::net::SocketAddrExt;
    use std::os::unix::net::{SocketAddr, UnixListener, UnixStream};

    use rustix::fs::{Mode, OFlags};

    fn landlock_abi() -> u32 {
        // This machine and CI both have Landlock; a kernel without it cannot prove these rules,
        // and that must show as a failure, not as a pass.
        kernel_abi().expect("the kernel running the tests must have Landlock enabled")
    }

    /// Runs `body` on a thread of its own that confines itself with Landlock alone: Landlock and
    /// `no_new_privs` act on the calling thread, so the rest of the test process is untouched.
    fn on_confined_thread<T: Send + 'static>(
        dir: std::fs::File,
        access: DirAccess,
        body: impl FnOnce(&std::fs::File, &LandlockReport) -> T + Send + 'static,
    ) -> T {
        let abi = landlock_abi();
        std::thread::spawn(move || {
            let report = restrict(
                &[AllowedDir {
                    fd: dir.as_fd(),
                    access,
                }],
                abi,
                false,
            )
            .unwrap();
            body(&dir, &report)
        })
        .join()
        .unwrap()
    }

    #[test]
    fn the_kernel_abi_is_reported() {
        assert!(landlock_abi() >= 1);
    }

    #[test]
    fn a_read_write_folder_works_and_everything_else_is_walled_off() {
        let allowed = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("secret"), b"not for workers").unwrap();
        let outside_secret = outside.path().join("secret");
        let escape = format!(
            "../{}/secret",
            outside.path().file_name().unwrap().to_str().unwrap()
        );
        let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
        let tcp_addr = tcp.local_addr().unwrap();
        let abstract_name = format!("my-cm-sandbox-test-{}", std::process::id());
        let abstract_addr = SocketAddr::from_abstract_name(abstract_name.as_bytes()).unwrap();
        let _abstract_listener = UnixListener::bind_addr(&abstract_addr).unwrap();
        let mut sleeper = std::process::Command::new("sleep")
            .arg("60")
            .spawn()
            .unwrap();
        let sleeper_pid = rustix::process::Pid::from_raw(sleeper.id() as i32).unwrap();

        let dir = std::fs::File::open(allowed.path()).unwrap();
        let outcome = on_confined_thread(dir, DirAccess::ReadWrite, move |dir, report| {
            // Inside the folder: create, write, read back.
            let file = rustix::fs::openat(
                dir,
                "inside.txt",
                OFlags::CREATE | OFlags::RDWR | OFlags::CLOEXEC,
                Mode::from_bits_truncate(0o600),
            )
            .unwrap();
            let mut file = std::fs::File::from(file);
            file.write_all(b"hello").unwrap();
            let mut back = String::new();
            std::fs::File::from(
                rustix::fs::openat(dir, "inside.txt", OFlags::RDONLY, Mode::empty()).unwrap(),
            )
            .read_to_string(&mut back)
            .unwrap();
            assert_eq!(back, "hello");
            rustix::fs::mkdirat(dir, "sub", Mode::from_bits_truncate(0o700)).unwrap();
            // Never symbolic links, sockets or pipes.
            assert_eq!(
                rustix::fs::symlinkat("/etc/passwd", dir, "link"),
                Err(rustix::io::Errno::ACCESS)
            );
            assert_eq!(
                rustix::fs::mknodat(
                    dir,
                    "fifo",
                    rustix::fs::FileType::Fifo,
                    Mode::from_bits_truncate(0o600),
                    0
                ),
                Err(rustix::io::Errno::ACCESS)
            );

            let outside_open = std::fs::File::open(&outside_secret).map_err(|e| e.kind());
            let escape_open =
                rustix::fs::openat(dir, escape.as_str(), OFlags::RDONLY, Mode::empty());
            let tcp_connect = TcpStream::connect(tcp_addr).map_err(|e| e.raw_os_error());
            let abstract_connect =
                UnixStream::connect_addr(&abstract_addr).map_err(|e| e.raw_os_error());
            let signal = rustix::process::test_kill_process(sleeper_pid);
            (
                report.clone(),
                outside_open.err(),
                escape_open.err(),
                tcp_connect.err(),
                abstract_connect.err(),
                signal.err(),
            )
        });
        sleeper.kill().unwrap();
        sleeper.wait().unwrap();

        let (report, outside_open, escape_open, tcp_connect, abstract_connect, signal) = outcome;
        assert_eq!(report.kernel_abi, landlock_abi());
        assert!(report.filesystem);
        assert_eq!(outside_open, Some(ErrorKind::PermissionDenied));
        assert_eq!(escape_open, Some(rustix::io::Errno::ACCESS));
        assert_eq!(report.tcp, landlock_abi() >= 4);
        if report.tcp {
            assert_eq!(tcp_connect, Some(Some(libc::EACCES)));
        }
        assert_eq!(report.scoped, landlock_abi() >= 6);
        if report.scoped {
            assert_eq!(abstract_connect, Some(Some(libc::EPERM)));
            assert_eq!(signal, Some(rustix::io::Errno::PERM));
        }
        assert!(allowed.path().join("inside.txt").exists());
        assert!(allowed.path().join("sub").is_dir());
    }

    #[test]
    fn a_read_only_folder_can_be_read_but_not_changed() {
        let allowed = tempfile::tempdir().unwrap();
        std::fs::write(allowed.path().join("present"), b"data").unwrap();
        let dir = std::fs::File::open(allowed.path()).unwrap();
        let (read, create, write, remove) =
            on_confined_thread(dir, DirAccess::ReadOnly, |dir, _| {
                let mut text = String::new();
                let read =
                    rustix::fs::openat(dir, "present", OFlags::RDONLY, Mode::empty()).map(|fd| {
                        std::fs::File::from(fd)
                            .read_to_string(&mut text)
                            .map(|_| text)
                    });
                let create = rustix::fs::openat(
                    dir,
                    "new",
                    OFlags::CREATE | OFlags::WRONLY,
                    Mode::from_bits_truncate(0o600),
                )
                .err();
                let write = rustix::fs::openat(dir, "present", OFlags::WRONLY, Mode::empty()).err();
                let remove =
                    rustix::fs::unlinkat(dir, "present", rustix::fs::AtFlags::empty()).err();
                (read.ok().and_then(Result::ok), create, write, remove)
            });
        assert_eq!(read.as_deref(), Some("data"));
        assert_eq!(create, Some(rustix::io::Errno::ACCESS));
        assert_eq!(write, Some(rustix::io::Errno::ACCESS));
        assert_eq!(remove, Some(rustix::io::Errno::ACCESS));
    }

    #[test]
    fn folder_rights_never_include_dangerous_ones() {
        let dangerous = AccessFs::Execute
            | AccessFs::MakeSym
            | AccessFs::MakeChar
            | AccessFs::MakeBlock
            | AccessFs::MakeFifo
            | AccessFs::MakeSock
            | AccessFs::IoctlDev
            | AccessFs::ResolveUnix;
        for access in [DirAccess::ReadOnly, DirAccess::ReadWrite] {
            assert!((folder_rights(access) & dangerous).is_empty());
        }
        assert!(!folder_rights(DirAccess::ReadOnly).contains(AccessFs::WriteFile));
    }
}
