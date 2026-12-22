//! Is the owner of my-cm's bus name my-cm?
//!
//! Before a start hands its request (its links, its activation token) to the owner of
//! [`APP_ID`], it asks the bus for the owner's process ID and compares the owner's executable
//! with its own. This **raises the bar; it is not a security boundary**: any program of the same
//! user can run the my-cm executable, the process ID can be reused between the question and the
//! look, and a process that made itself non-dumpable (as my-cm does while the vault is unlocked)
//! hides its executable, so then only the process names (`comm`, which a program can set) are
//! compared. Other programs of the same user are outside the threat model (ARCHITECTURE 10.4);
//! the check keeps a careless or squatting program from silently receiving what is meant for
//! my-cm.
//!
//! Inside Flatpak the check is skipped: the bus there only lets the application own names under
//! its own ID, and the process IDs the bus gives are not those of the sandbox's process view.

use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use crate::APP_ID;

/// What the check found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Owner {
    /// The owner runs the same executable (or, when its executable is hidden, has the same
    /// process name), or the check cannot apply (Flatpak, no process ID from the bus).
    Same,
    /// The owner is another program.
    Other { pid: u32 },
    /// The name has no owner any more.
    Gone,
}

/// Looks at the current owner of [`APP_ID`].
pub(crate) async fn owner_of_app_id(connection: &zbus::Connection) -> zbus::Result<Owner> {
    if Path::new("/.flatpak-info").exists() {
        return Ok(Owner::Same);
    }
    let bus = zbus::fdo::DBusProxy::new(connection).await?;
    let name = zbus::names::BusName::try_from(APP_ID)?;
    let credentials = match bus.get_connection_credentials(name).await {
        Ok(credentials) => credentials,
        Err(zbus::fdo::Error::NameHasNoOwner(_)) => return Ok(Owner::Gone),
        Err(error) => return Err(zbus::Error::FDO(Box::new(error))),
    };
    let Some(pid) = credentials.process_id() else {
        // dbus-daemon and dbus-broker always give it; a bus that does not cannot be checked.
        return Ok(Owner::Same);
    };
    Ok(compare_with_self(Path::new("/proc"), pid))
}

/// Compares process `pid` with this process under the `proc` file system at `proc`.
pub(crate) fn compare_with_self(proc: &Path, pid: u32) -> Owner {
    let theirs = proc.join(pid.to_string());
    match (
        executable(&theirs.join("exe")),
        executable(&proc.join("self/exe")),
    ) {
        (Ok(theirs), Ok(ours)) if theirs == ours => Owner::Same,
        (Ok(_), Ok(_)) => Owner::Other { pid },
        (Err(error), _) if error.kind() == ErrorKind::NotFound => Owner::Gone,
        // Hidden (not dumpable) or unreadable: fall back to the process names.
        _ => match (comm(&theirs), comm(&proc.join("self"))) {
            (Ok(theirs), Ok(ours)) if theirs == ours => Owner::Same,
            (Err(error), _) if error.kind() == ErrorKind::NotFound => Owner::Gone,
            _ => Owner::Other { pid },
        },
    }
}

/// The target of an `exe` link, without the " (deleted)" the kernel adds once the file was
/// replaced (an update installed while my-cm runs).
fn executable(link: &Path) -> std::io::Result<PathBuf> {
    use std::os::unix::ffi::OsStrExt;

    let target = std::fs::read_link(link)?;
    Ok(
        match target.as_os_str().as_bytes().strip_suffix(b" (deleted)") {
            Some(stripped) => PathBuf::from(std::ffi::OsStr::from_bytes(stripped)),
            None => target,
        },
    )
}

fn comm(process: &Path) -> std::io::Result<String> {
    Ok(std::fs::read_to_string(process.join("comm"))?
        .trim_end()
        .to_owned())
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    /// A fake `/proc` with `self` and process 42.
    fn fake_proc(
        ours: &str,
        theirs: Option<&str>,
        comms: (&str, &str),
    ) -> Result<tempfile::TempDir, std::io::Error> {
        let dir = tempfile::tempdir()?;
        std::fs::create_dir(dir.path().join("self"))?;
        std::fs::create_dir(dir.path().join("42"))?;
        symlink(ours, dir.path().join("self/exe"))?;
        if let Some(theirs) = theirs {
            symlink(theirs, dir.path().join("42/exe"))?;
        }
        std::fs::write(dir.path().join("self/comm"), format!("{}\n", comms.0))?;
        std::fs::write(dir.path().join("42/comm"), format!("{}\n", comms.1))?;
        Ok(dir)
    }

    #[test]
    fn the_same_executable_is_my_cm_even_after_an_update() -> TestResult {
        let proc = fake_proc(
            "/usr/bin/my-cm",
            Some("/usr/bin/my-cm (deleted)"),
            ("a", "b"),
        )?;
        assert_eq!(compare_with_self(proc.path(), 42), Owner::Same);
        let proc = fake_proc("/usr/bin/my-cm", Some("/usr/bin/my-cm"), ("a", "b"))?;
        assert_eq!(compare_with_self(proc.path(), 42), Owner::Same);
        Ok(())
    }

    #[test]
    fn another_executable_is_another_program() -> TestResult {
        let proc = fake_proc(
            "/usr/bin/my-cm",
            Some("/usr/bin/python3"),
            ("my-cm", "my-cm"),
        )?;
        assert_eq!(compare_with_self(proc.path(), 42), Owner::Other { pid: 42 });
        Ok(())
    }

    #[test]
    fn a_hidden_executable_falls_back_to_the_process_name() -> TestResult {
        let proc = fake_proc("/usr/bin/my-cm", None, ("my-cm", "my-cm"))?;
        // No exe link at all reads as NotFound: the process is gone.
        assert_eq!(compare_with_self(proc.path(), 42), Owner::Gone);
        // An exe that is not a link (as unreadable as a hidden one) compares the names.
        std::fs::write(proc.path().join("42/exe"), "")?;
        assert_eq!(compare_with_self(proc.path(), 42), Owner::Same);
        std::fs::write(proc.path().join("42/comm"), "python3\n")?;
        assert_eq!(compare_with_self(proc.path(), 42), Owner::Other { pid: 42 });
        Ok(())
    }

    #[test]
    fn a_vanished_process_is_gone() -> TestResult {
        let proc = fake_proc("/usr/bin/my-cm", Some("/usr/bin/my-cm"), ("a", "a"))?;
        assert_eq!(compare_with_self(proc.path(), 7), Owner::Gone);
        Ok(())
    }
}
