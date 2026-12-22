//! The QML tests: Qt Quick Test runs every `tests/qml/tst_*.qml` against the `MyCm` module
//! compiled into this executable (keyboard, focus and accessible names of our controls and of
//! the window's regions). Headless (`offscreen`) unless `QT_QPA_PLATFORM` says otherwise.

// The library holds the QML module and the Rust side of its QObjects; nothing here calls it by
// name, so it is linked in explicitly.
extern crate my_cm;

use std::ffi::{CStr, CString, c_char, c_int};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use my_cm::library::{KEPT_FILE_NAME, Kept, Library, Sink, SourceConfig};
use my_cm::view::appearance::Theme;
use my_cm::view::snapshot::{Availability, SourceSnapshot};
use my_cm_model::{Connection, Folder, Host, Name, Protocol};
use my_cm_sources::{ItemPath, Source};

unsafe extern "C" {
    /// `cpp/quicktest.cpp`: `quick_test_main` on `source_dir`; returns the number of failures.
    fn my_cm_run_quick_tests(source_dir: *const c_char) -> c_int;
}

/// `TestDesktop.setDark` (cpp/quicktest.cpp): the desktop's preference changes, delivered to the
/// live `Shell` the way the program delivers the Settings portal's changes (queued to the Qt
/// thread), so a test waits for it with `tryCompare`.
#[unsafe(no_mangle)]
pub extern "C" fn my_cm_test_set_desktop_dark(dark: bool) {
    let theme = if dark { Theme::Dark } else { Theme::Light };
    if let Some(shell) = my_cm::bridge::shell::shell_thread() {
        // A test that sees no change fails on its own; nothing to add here.
        let _ = shell.queue(move |shell| shell.set_desktop_theme(theme));
    }
}

/// The sources `TestLibrary` gives the tree: (name, folder under the temporary folder, whether
/// the folder is made). The third one's folder is missing, so it is offline.
const SOURCES: [(&str, &str, bool); 3] = [
    ("My connections", "mine", true),
    ("Team", "team", true),
    ("Customer A", "customer", false),
];

/// The library the tree is attached to, and the folder its sources are in.
struct Sources {
    library: Library,
    dir: tempfile::TempDir,
}

/// The runtime the sources' tasks run on; `None` if it could not be made (the hooks then
/// report failure, and the test that called them fails).
fn runtime() -> Option<&'static tokio::runtime::Runtime> {
    static RUNTIME: OnceLock<Option<tokio::runtime::Runtime>> = OnceLock::new();
    RUNTIME
        .get_or_init(|| {
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .ok()
        })
        .as_ref()
}

fn sources() -> &'static Mutex<Option<Sources>> {
    static SOURCES_NOW: Mutex<Option<Sources>> = Mutex::new(None);
    &SOURCES_NOW
}

/// The folder of source `source` in the current test's sources.
fn source_root(source: c_int) -> Option<PathBuf> {
    let index = usize::try_from(source).ok()?;
    let (_, folder, _) = SOURCES.get(index)?;
    let guard = sources().lock().ok()?;
    Some(guard.as_ref()?.dir.path().join(folder))
}

/// # Safety
/// `text` is null or a NUL-terminated string.
unsafe fn text(text: *const c_char) -> Option<String> {
    if text.is_null() {
        return None;
    }
    // SAFETY: the caller's promise above.
    let text = unsafe { CStr::from_ptr(text) };
    text.to_str().ok().map(str::to_owned)
}

/// `TestLibrary.reset` (cpp/quicktest.cpp): the previous sources are closed (their pending
/// deletes made final) and fresh, empty ones are read by a new library attached to the live
/// `Tree`, as the program does at start. Runs on the Qt thread; the tree changes when the queued
/// calls run, so a test waits with `tryCompare`.
#[unsafe(no_mangle)]
pub extern "C" fn my_cm_test_sources_reset() -> bool {
    let (Some(tree), Some(runtime)) = (my_cm::bridge::tree::tree_thread(), runtime()) else {
        return false;
    };
    let Ok(mut guard) = sources().lock() else {
        return false;
    };
    if let Some(previous) = guard.take()
        && !runtime.block_on(previous.library.shutdown(Duration::from_secs(10)))
    {
        return false;
    }
    let Ok(dir) = tempfile::tempdir() else {
        return false;
    };
    let mut configs = Vec::new();
    let mut shown = Vec::new();
    for (name, folder, made) in SOURCES {
        let root = dir.path().join(folder);
        if made && std::fs::create_dir(&root).is_err() {
            return false;
        }
        configs.push(SourceConfig {
            name: name.to_owned(),
            root,
            default: false,
        });
        shown.push(SourceSnapshot::empty(
            name.to_owned(),
            Availability::Reading,
        ));
    }
    if tree.queue(move |tree| tree.set_sources(shown)).is_err() {
        return false;
    }
    let sink: Sink = {
        let tree = tree.clone();
        Arc::new(move |event| tree.queue(move |tree| tree.handle_event(event)).is_ok())
    };
    let kept = Kept::new(dir.path().join(KEPT_FILE_NAME));
    let library = Library::start(runtime.handle(), configs, Some(kept), sink);
    let client = library.client();
    if tree.queue(move |tree| tree.attach(client)).is_err() {
        return false;
    }
    *guard = Some(Sources { library, dir });
    true
}

/// `TestLibrary.addConnection`: another writer saves a connection in `folder` of `source`.
///
/// # Safety
/// The strings are null or NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn my_cm_test_add_connection(
    source: c_int,
    folder: *const c_char,
    name: *const c_char,
    protocol: *const c_char,
    host: *const c_char,
) -> bool {
    // SAFETY: the caller's promise above, for each string.
    let (folder, name, protocol, host) =
        unsafe { (text(folder), text(name), text(protocol), text(host)) };
    let (Some(root), Some(folder), Some(name), Some(protocol), Some(host)) =
        (source_root(source), folder, name, protocol, host)
    else {
        return false;
    };
    let protocol = match protocol.as_str() {
        "ssh" => Protocol::Ssh,
        "rdp" => Protocol::Rdp,
        "vnc" => Protocol::Vnc,
        _ => return false,
    };
    let (Ok(name), Ok(host), Some(folder)) = (
        Name::new(name),
        Host::parse(&host),
        ItemPath::parse(&folder),
    ) else {
        return false;
    };
    let mut other = Source::open(root);
    other
        .create_connection(&folder, &Connection::new(name, host, protocol))
        .is_ok()
}

/// `TestLibrary.addFolder`: another writer makes a folder in `parent` of `source`.
///
/// # Safety
/// The strings are null or NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn my_cm_test_add_folder(
    source: c_int,
    parent: *const c_char,
    name: *const c_char,
) -> bool {
    // SAFETY: the caller's promise above, for each string.
    let (parent, name) = unsafe { (text(parent), text(name)) };
    let (Some(root), Some(parent), Some(name)) = (source_root(source), parent, name) else {
        return false;
    };
    let (Some(parent), Ok(name)) = (ItemPath::parse(&parent), Name::new(name)) else {
        return false;
    };
    let mut other = Source::open(root);
    other.create_folder(&parent, &Folder::new(name)).is_ok()
}

/// `TestLibrary.exists`: whether `path` (relative to the source's folder) is there.
///
/// # Safety
/// `path` is null or NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn my_cm_test_exists(source: c_int, path: *const c_char) -> bool {
    // SAFETY: the caller's promise above.
    let path = unsafe { text(path) };
    match (source_root(source), path) {
        (Some(root), Some(path)) => root.join(path).exists(),
        _ => false,
    }
}

fn main() -> ExitCode {
    let Ok(dir) = CString::new(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/qml")) else {
        return ExitCode::FAILURE;
    };
    // SAFETY: `dir` is a NUL-terminated string that outlives the call; the function only reads
    // it, and runs Qt on this (the main) thread as Qt requires.
    let failures = unsafe { my_cm_run_quick_tests(dir.as_ptr()) };
    // Pending deletes of the last test are made final and its folder removed.
    if let Ok(mut guard) = sources().lock()
        && let Some(last) = guard.take()
        && let Some(runtime) = runtime()
    {
        let _ = runtime.block_on(last.library.shutdown(Duration::from_secs(10)));
    }
    if failures == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
