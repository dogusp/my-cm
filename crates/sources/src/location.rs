//! Where the default source lives: `$XDG_DATA_HOME/my-cm/connections`, that is
//! `~/.local/share/my-cm/connections` by default (ARCHITECTURE section 3, DESIGN `settings.png`).

use std::ffi::OsString;
use std::io;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};

use rustix::fs::{CWD, FileType, Mode, OFlags};

/// my-cm's folder in the data directory, which holds the default source and the vault.
const APP_DIR: &str = "my-cm";
/// The default source's folder in it.
const DEFAULT_SOURCE_DIR: &str = "connections";

/// The default source's folder for this user, from the environment (`XDG_DATA_HOME`, else
/// `HOME`). `None` when neither gives an absolute path.
pub fn default_location() -> Option<PathBuf> {
    default_location_from(std::env::var_os("XDG_DATA_HOME"), std::env::var_os("HOME"))
}

/// [`default_location`] from given values. Per the XDG Base Directory specification, an
/// `XDG_DATA_HOME` that is empty or not absolute is ignored and `$HOME/.local/share` is used.
pub fn default_location_from(
    xdg_data_home: Option<OsString>,
    home: Option<OsString>,
) -> Option<PathBuf> {
    let absolute =
        |value: Option<OsString>| value.map(PathBuf::from).filter(|path| path.is_absolute());
    let data =
        absolute(xdg_data_home).or_else(|| absolute(home).map(|home| home.join(".local/share")))?;
    Some(data.join(APP_DIR).join(DEFAULT_SOURCE_DIR))
}

/// Makes the default source's folder at first start (and any missing folder above it), and makes
/// sure it and my-cm's own folder above it (`<data>/my-cm`, where the vault lives too) are private
/// (mode 0700): new folders are made so, and existing ones lose any group and other permissions
/// they have. Permissions are only ever taken away, never added, and no other folder is touched.
/// `location` is the one [`default_location`] gives.
pub fn create_default_source(location: &Path) -> io::Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true).mode(0o700);
    builder.create(location)?;
    make_private(location)?;
    if let Some(app_dir) = location
        .parent()
        .filter(|parent| parent.file_name().is_some_and(|name| name == APP_DIR))
    {
        make_private(app_dir)?;
    }
    Ok(())
}

/// Takes the group and other permissions off the folder at `path` (not through a symbolic link at
/// its end), keeping the owner's.
fn make_private(path: &Path) -> io::Result<()> {
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let dir = rustix::fs::openat(CWD, path, flags, Mode::empty())?;
    let stat = rustix::fs::fstat(&dir)?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::Directory {
        return Err(io::ErrorKind::NotADirectory.into());
    }
    let mode = stat.st_mode & 0o7777;
    if mode & 0o077 != 0 {
        rustix::fs::fchmod(&dir, Mode::from_raw_mode(mode & !0o077))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    #[test]
    fn xdg_data_home_wins_when_absolute() {
        let at = |xdg: Option<&str>, home: Option<&str>| {
            default_location_from(xdg.map(OsString::from), home.map(OsString::from))
        };
        assert_eq!(
            at(Some("/data"), Some("/home/u")),
            Some(PathBuf::from("/data/my-cm/connections"))
        );
        assert_eq!(
            at(Some(""), Some("/home/u")),
            Some(PathBuf::from("/home/u/.local/share/my-cm/connections"))
        );
        assert_eq!(
            at(Some("relative"), Some("/home/u")),
            Some(PathBuf::from("/home/u/.local/share/my-cm/connections"))
        );
        assert_eq!(at(None, Some("relative")), None);
        assert_eq!(at(None, None), None);
    }

    #[test]
    fn the_default_source_is_created_private() {
        let dir = tempfile::tempdir().unwrap();
        let location = default_location_from(Some(dir.path().into()), None).unwrap();
        create_default_source(&location).unwrap();
        create_default_source(&location).unwrap();
        let mode = std::fs::metadata(&location).unwrap().permissions().mode();
        assert_eq!(mode & 0o077, 0);
        let parent = std::fs::metadata(location.parent().unwrap())
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(parent & 0o077, 0);
    }

    #[test]
    fn existing_folders_are_made_private_and_nothing_else_is_touched() {
        let dir = tempfile::tempdir().unwrap();
        let set = |path: &Path, mode: u32| {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o7777;
        let location = default_location_from(Some(dir.path().into()), None).unwrap();
        let app_dir = location.parent().unwrap().to_path_buf();
        std::fs::create_dir_all(&location).unwrap();
        set(dir.path(), 0o755);
        set(&app_dir, 0o755);
        set(&location, 0o750);
        create_default_source(&location).unwrap();
        assert_eq!(mode(&app_dir), 0o700);
        assert_eq!(mode(&location), 0o700);
        // The data folder above is not ours.
        assert_eq!(mode(dir.path()), 0o755);
        // Never loosened: an owner without write keeps it so.
        set(&location, 0o500);
        create_default_source(&location).unwrap();
        assert_eq!(mode(&location), 0o500);
        set(&location, 0o700);
        // Another location's parent is not my-cm's folder and is left alone.
        let other = dir.path().join("elsewhere/connections");
        std::fs::create_dir_all(&other).unwrap();
        set(other.parent().unwrap(), 0o755);
        create_default_source(&other).unwrap();
        assert_eq!(mode(other.parent().unwrap()), 0o755);
        assert_eq!(mode(&other), 0o700);
    }
}
