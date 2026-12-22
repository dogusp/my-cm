//! Finding the `my-cm-worker` executable.
//!
//! The worker is looked for **only** where the package put it, never through `PATH` or the
//! working folder, so no other program of the same name can be started in its place. In order:
//!
//! 0. `<MY_CM_LIBEXECDIR>/my-cm-worker`, when the package was built with the environment variable
//!    `MY_CM_LIBEXECDIR` set to an absolute folder (read when compiling, `option_env!`): a
//!    distribution package names its own place;
//! 1. `<folder of my-cm>/my-cm-worker`, by the absolute path the kernel reports for the running
//!    program (`/proc/self/exe`): development builds (`target/debug`), Flatpak (`/app/bin`)
//!    and packages that put both programs in one folder;
//! 2. `<folder of my-cm>/../libexec/my-cm/my-cm-worker`: the Filesystem Hierarchy Standard place
//!    for programs only other programs run, used by distribution packages
//!    (`/usr/bin/my-cm` and `/usr/libexec/my-cm/my-cm-worker`).
//!
//! The first that is a regular, executable file wins. The caller opens it once at start-up with
//! `my_cm_sandbox::WorkerProgram::open`, which checks its owner and permissions up the path and
//! pins the file: every worker runs that very file, so a worker installed by an update while
//! my-cm runs is used after a restart, and the two programs always share one protocol version.
//! (If my-cm itself was replaced, the kernel's path ends in ` (deleted)`; its folder is still
//! right.)

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use my_cm_worker::EXECUTABLE_NAME;

use crate::error::LocateError;

/// The folder a package put the worker in, set when compiling; ignored unless absolute.
const PACKAGED_LIBEXECDIR: Option<&str> = option_env!("MY_CM_LIBEXECDIR");

/// The places the worker is looked for, in order, for a running program at `program` (an
/// absolute path).
pub fn worker_candidates(program: &Path) -> Vec<PathBuf> {
    candidates_with(PACKAGED_LIBEXECDIR, program)
}

fn candidates_with(packaged: Option<&str>, program: &Path) -> Vec<PathBuf> {
    let mut candidates = Vec::new();
    if let Some(folder) = packaged
        .map(Path::new)
        .filter(|folder| folder.is_absolute())
    {
        candidates.push(folder.join(EXECUTABLE_NAME));
    }
    if let Some(folder) = program.parent() {
        candidates.push(folder.join(EXECUTABLE_NAME));
        if let Some(prefix) = folder.parent() {
            candidates.push(prefix.join("libexec").join("my-cm").join(EXECUTABLE_NAME));
        }
    }
    candidates
}

/// Finds the worker executable for the running program. It reads `/proc/self/exe` and looks at
/// up to three files: call it once at start, or from a blocking context.
pub fn locate_worker() -> Result<PathBuf, LocateError> {
    let program = std::env::current_exe().map_err(LocateError::OwnPath)?;
    locate_with(PACKAGED_LIBEXECDIR, &program)
}

fn locate_with(packaged: Option<&str>, program: &Path) -> Result<PathBuf, LocateError> {
    if !program.is_absolute() {
        return Err(LocateError::NotAbsolute);
    }
    let candidates = candidates_with(packaged, program);
    for candidate in &candidates {
        if is_executable_file(candidate) {
            return Ok(candidate.clone());
        }
    }
    Err(LocateError::NotFound { tried: candidates })
}

fn is_executable_file(path: &Path) -> bool {
    std::fs::metadata(path)
        .is_ok_and(|meta| meta.is_file() && meta.permissions().mode() & 0o111 != 0)
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    #[test]
    fn candidates_are_next_to_the_program_then_in_libexec() {
        assert_eq!(
            candidates_with(None, Path::new("/usr/bin/my-cm")),
            vec![
                PathBuf::from("/usr/bin/my-cm-worker"),
                PathBuf::from("/usr/libexec/my-cm/my-cm-worker"),
            ]
        );
        assert_eq!(
            candidates_with(None, Path::new("/my-cm")),
            vec![PathBuf::from("/my-cm-worker")]
        );
        assert!(candidates_with(None, Path::new("/")).is_empty());
    }

    #[test]
    fn a_packaged_folder_comes_first_when_absolute() {
        let program = Path::new("/usr/bin/my-cm");
        assert_eq!(
            candidates_with(Some("/usr/lib/my-cm"), program),
            vec![
                PathBuf::from("/usr/lib/my-cm/my-cm-worker"),
                PathBuf::from("/usr/bin/my-cm-worker"),
                PathBuf::from("/usr/libexec/my-cm/my-cm-worker"),
            ]
        );
        assert_eq!(
            candidates_with(Some("lib/my-cm"), program),
            candidates_with(None, program)
        );
        assert_eq!(
            candidates_with(Some(""), program),
            candidates_with(None, program)
        );
    }

    #[test]
    fn a_replaced_program_still_finds_its_folder() {
        assert_eq!(
            candidates_with(None, Path::new("/usr/bin/my-cm (deleted)"))[0],
            PathBuf::from("/usr/bin/my-cm-worker")
        );
    }

    fn write_file(path: &Path, mode: u32) -> std::io::Result<()> {
        fs::write(path, b"#!/bin/false\n")?;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))
    }

    #[test]
    fn the_first_executable_candidate_wins() -> Result<(), Box<dyn std::error::Error>> {
        let root = tempfile::tempdir()?;
        let bin = root.path().join("bin");
        let libexec = root.path().join("libexec").join("my-cm");
        fs::create_dir_all(&bin)?;
        fs::create_dir_all(&libexec)?;
        let program = bin.join("my-cm");

        assert!(matches!(
            locate_with(None, &program),
            Err(LocateError::NotFound { tried }) if tried.len() == 2
        ));

        write_file(&libexec.join(EXECUTABLE_NAME), 0o755)?;
        assert_eq!(locate_with(None, &program)?, libexec.join(EXECUTABLE_NAME));

        // Not executable: skipped.
        write_file(&bin.join(EXECUTABLE_NAME), 0o644)?;
        assert_eq!(locate_with(None, &program)?, libexec.join(EXECUTABLE_NAME));

        fs::set_permissions(bin.join(EXECUTABLE_NAME), fs::Permissions::from_mode(0o755))?;
        assert_eq!(locate_with(None, &program)?, bin.join(EXECUTABLE_NAME));
        Ok(())
    }

    #[test]
    fn a_folder_of_that_name_is_not_a_worker() -> std::io::Result<()> {
        let root = tempfile::tempdir()?;
        fs::create_dir(root.path().join(EXECUTABLE_NAME))?;
        assert!(matches!(
            locate_with(None, &root.path().join("my-cm")),
            Err(LocateError::NotFound { .. })
        ));
        Ok(())
    }

    #[test]
    fn a_relative_program_path_is_refused() {
        assert!(matches!(
            locate_with(None, Path::new("bin/my-cm")),
            Err(LocateError::NotAbsolute)
        ));
    }
}
