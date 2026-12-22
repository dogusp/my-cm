//! The worker executable, opened once and checked: [`WorkerProgram`].
//!
//! The main process opens the worker program when it starts (`O_PATH`, which reads nothing and
//! needs no read permission) and starts every worker from that descriptor with
//! `execveat(fd, "", …, AT_EMPTY_PATH)`. The descriptor pins the inode, not its contents: a file
//! put in its place by rename (how package managers and installers update, and the only way
//! someone without write access to the file could) is not what runs; an update takes effect when
//! my-cm restarts, and until then the workers stay the version the main process was built with
//! (the IPC protocol version they share). The file's owner, who may write it in place, could
//! change what runs; the checks below make sure that owner is root or the user.
//!
//! The checks follow OpenSSH's `safe_path`: the program must be a regular file owned by root or
//! by the current user and writable by neither its group nor others, and every folder from the
//! file system root down to it must be owned by root or the current user and writable by neither
//! group nor others. Otherwise someone else could have replaced the program before it was opened.

use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rustix::fs::{FileType, Mode, OFlags};

/// What [`WorkerProgram::open`] refuses.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ProgramError {
    /// The program path is not absolute; workers are never looked up in `PATH`.
    #[error("the worker program must be given by an absolute path")]
    RelativePath,

    /// The program, or the folder the walk reached, could not be opened or examined.
    #[error("{what} failed")]
    Examine {
        /// What was being done.
        what: &'static str,
        /// The error the system returned.
        #[source]
        source: std::io::Error,
    },

    /// The program is not a regular file.
    #[error("the worker program is not a regular file")]
    NotARegularFile,

    /// The program or one of its folders belongs to a user who is neither root nor the current
    /// user, who could replace the program.
    #[error("{} belongs to user {owner}, neither root nor the current user", .path.display())]
    Owner {
        /// The file or folder.
        path: PathBuf,
        /// Its owner's user ID.
        owner: u32,
    },

    /// The program or one of its folders can be written by its group or by others, who could
    /// replace the program.
    #[error("{} can be written by its group or by others (mode {mode:o})", .path.display())]
    Writable {
        /// The file or folder.
        path: PathBuf,
        /// Its permission bits.
        mode: u32,
    },
}

/// The worker executable, opened once (`O_PATH`) and checked; workers started from it with
/// [`WorkerCommand::with_program`](crate::WorkerCommand::with_program) run exactly the file that
/// was opened, whatever is at its path later. Cloning shares the descriptor.
#[derive(Debug, Clone)]
pub struct WorkerProgram {
    path: PathBuf,
    fd: Arc<OwnedFd>,
}

impl WorkerProgram {
    /// Opens and checks the program at `path`, an absolute path (module documentation). It
    /// blocks for a few `stat` calls: call it at start-up or from a blocking context.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, ProgramError> {
        let path = path.as_ref();
        if !path.is_absolute() {
            return Err(ProgramError::RelativePath);
        }
        let fd = rustix::fs::open(path, OFlags::PATH | OFlags::CLOEXEC, Mode::empty())
            .map_err(examine("opening the worker program"))?;
        let stat = rustix::fs::fstat(&fd).map_err(examine("examining the worker program"))?;
        let euid = rustix::process::geteuid().as_raw();
        check(
            path,
            FileType::from_raw_mode(stat.st_mode),
            stat.st_uid,
            stat.st_mode,
            euid,
            Kind::File,
        )?;
        // The folders of the file that was opened, whatever links led to it.
        let resolved = rustix::fs::readlinkat(
            rustix::fs::CWD,
            format!("/proc/self/fd/{}", std::os::fd::AsRawFd::as_raw_fd(&fd)),
            Vec::new(),
        )
        .map_err(examine("finding where the worker program is"))?;
        let resolved = PathBuf::from(
            <std::ffi::OsString as std::os::unix::ffi::OsStringExt>::from_vec(
                resolved.into_bytes(),
            ),
        );
        for folder in resolved.ancestors().skip(1) {
            let stat = rustix::fs::stat(folder).map_err(examine("examining a folder"))?;
            check(
                folder,
                FileType::from_raw_mode(stat.st_mode),
                stat.st_uid,
                stat.st_mode,
                euid,
                Kind::Folder,
            )?;
        }
        Ok(Self {
            path: path.to_path_buf(),
            fd: Arc::new(fd),
        })
    }

    /// The path the program was opened by; it is the workers' `argv[0]`.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The `O_PATH` descriptor of the program.
    pub fn fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }

    pub(crate) fn shared_fd(&self) -> Arc<OwnedFd> {
        Arc::clone(&self.fd)
    }
}

/// What a checked path must be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    File,
    Folder,
}

/// The ownership and permission rule for one file or folder (module documentation).
fn check(
    path: &Path,
    file_type: FileType,
    owner: u32,
    mode: u32,
    euid: u32,
    kind: Kind,
) -> Result<(), ProgramError> {
    match kind {
        Kind::File if file_type != FileType::RegularFile => {
            return Err(ProgramError::NotARegularFile);
        }
        Kind::Folder if file_type != FileType::Directory => {
            return Err(ProgramError::Examine {
                what: "examining a folder",
                source: std::io::Error::from_raw_os_error(libc::ENOTDIR),
            });
        }
        _ => {}
    }
    if owner != 0 && owner != euid {
        return Err(ProgramError::Owner {
            path: path.to_path_buf(),
            owner,
        });
    }
    let permissions = mode & 0o7777;
    if permissions & 0o022 != 0 {
        return Err(ProgramError::Writable {
            path: path.to_path_buf(),
            mode: permissions,
        });
    }
    Ok(())
}

fn examine(what: &'static str) -> impl Fn(rustix::io::Errno) -> ProgramError {
    move |errno| ProgramError::Examine {
        what,
        source: errno.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    const ME: u32 = 1000;

    fn file(owner: u32, mode: u32) -> Result<(), ProgramError> {
        check(
            Path::new("/x"),
            FileType::RegularFile,
            owner,
            mode,
            ME,
            Kind::File,
        )
    }

    fn folder(owner: u32, mode: u32) -> Result<(), ProgramError> {
        check(
            Path::new("/x"),
            FileType::Directory,
            owner,
            mode,
            ME,
            Kind::Folder,
        )
    }

    #[test]
    fn root_or_own_and_not_writable_by_others_is_accepted() {
        for owner in [0, ME] {
            for mode in [0o755, 0o700, 0o555, 0o4755] {
                assert!(file(owner, mode).is_ok(), "{owner} {mode:o}");
                assert!(folder(owner, mode).is_ok(), "{owner} {mode:o}");
            }
        }
    }

    #[test]
    fn another_owner_is_refused() {
        assert!(matches!(
            file(1001, 0o755),
            Err(ProgramError::Owner { owner: 1001, .. })
        ));
        assert!(matches!(
            folder(1001, 0o755),
            Err(ProgramError::Owner { owner: 1001, .. })
        ));
    }

    #[test]
    fn group_or_other_write_is_refused() {
        for mode in [0o775, 0o757, 0o777, 0o1777] {
            assert!(matches!(file(0, mode), Err(ProgramError::Writable { .. })));
            assert!(matches!(
                folder(ME, mode),
                Err(ProgramError::Writable { .. })
            ));
        }
    }

    #[test]
    fn only_a_regular_file_runs() {
        for file_type in [
            FileType::Directory,
            FileType::Symlink,
            FileType::Fifo,
            FileType::CharacterDevice,
        ] {
            assert!(matches!(
                check(Path::new("/x"), file_type, 0, 0o755, ME, Kind::File),
                Err(ProgramError::NotARegularFile)
            ));
        }
    }

    #[test]
    fn a_relative_path_is_refused() {
        assert!(matches!(
            WorkerProgram::open("bin/true"),
            Err(ProgramError::RelativePath)
        ));
    }

    /// A folder next to this test program (the build folder, which the checks accept; the
    /// system temporary folder is writable by everyone and would not be).
    fn private_folder() -> tempfile::TempDir {
        let exe = std::env::current_exe().unwrap();
        let folder = tempfile::Builder::new()
            .prefix("program-test-")
            .tempdir_in(exe.parent().unwrap())
            .unwrap();
        std::fs::set_permissions(folder.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        folder
    }

    /// Copies a program with `cp`, in a process of its own: a copy written by this process would
    /// hold a writable descriptor that a child forked by another test thread inherits until its
    /// `exec`, and executing the copy meanwhile fails with "Text file busy" (`ETXTBSY`).
    fn copy_program(from: &str, to: &Path) {
        let status = std::process::Command::new("cp")
            .arg("--")
            .arg(from)
            .arg(to)
            .status()
            .unwrap();
        assert!(status.success(), "cp {from} failed: {status}");
        std::fs::set_permissions(to, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    #[test]
    fn the_opened_file_runs_even_after_it_was_swapped() {
        let folder = private_folder();
        let path = folder.path().join("worker");
        copy_program("/usr/bin/true", &path);
        let program = WorkerProgram::open(&path).unwrap();
        assert_eq!(program.path(), path);

        // Replace the file at the path, as an update (or an attacker) would.
        let other = folder.path().join("other");
        copy_program("/usr/bin/false", &other);
        std::fs::rename(&other, &path).unwrap();

        let by_descriptor = crate::WorkerCommand::with_program(&program)
            .spawn()
            .unwrap()
            .wait()
            .unwrap();
        assert_eq!(
            by_descriptor,
            crate::WorkerExit::Exited(0),
            "the original ran"
        );
        let by_path = crate::WorkerCommand::new(&path)
            .spawn()
            .unwrap()
            .wait()
            .unwrap();
        assert_eq!(
            by_path,
            crate::WorkerExit::Exited(1),
            "the path has the new file"
        );
    }

    #[test]
    fn a_writable_program_or_folder_is_refused() {
        let folder = private_folder();
        let path = folder.path().join("worker");
        copy_program("/usr/bin/true", &path);
        assert!(WorkerProgram::open(&path).is_ok());

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o775)).unwrap();
        assert!(matches!(
            WorkerProgram::open(&path),
            Err(ProgramError::Writable { mode: 0o775, .. })
        ));
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();

        std::fs::set_permissions(folder.path(), std::fs::Permissions::from_mode(0o775)).unwrap();
        match WorkerProgram::open(&path) {
            Err(ProgramError::Writable {
                path: refused,
                mode,
            }) => {
                assert_eq!(mode, 0o775);
                assert_eq!(refused, folder.path().canonicalize().unwrap());
            }
            other => panic!("expected the folder to be refused, got {other:?}"),
        }
    }

    #[test]
    fn a_link_is_checked_where_it_leads() {
        let folder = private_folder();
        let real = folder.path().join("real");
        std::fs::create_dir(&real).unwrap();
        std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o775)).unwrap();
        let target = real.join("worker");
        copy_program("/usr/bin/true", &target);
        let link = folder.path().join("worker");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(matches!(
            WorkerProgram::open(&link),
            Err(ProgramError::Writable { mode: 0o775, .. })
        ));
    }
}
