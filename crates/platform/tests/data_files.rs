//! The desktop files in `data/` agree with [`APP_ID`]: renaming the application is one change
//! of the constant and of the file names, and this test catches a file left behind.

use std::collections::HashMap;
use std::path::PathBuf;

use my_cm_platform::APP_ID;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn data_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../data")
}

/// The keys of the `[Desktop Entry]` group (no localised keys are used).
fn desktop_entry(text: &str) -> Result<HashMap<String, String>, String> {
    let mut keys = HashMap::new();
    let mut in_entry = false;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') {
            in_entry = line == "[Desktop Entry]";
            continue;
        }
        if in_entry {
            let (key, value) = line
                .split_once('=')
                .ok_or_else(|| format!("not a key: {line}"))?;
            if keys
                .insert(key.trim().to_owned(), value.trim().to_owned())
                .is_some()
            {
                return Err(format!("{key} appears twice"));
            }
        }
    }
    Ok(keys)
}

#[test]
fn every_data_file_is_named_after_the_app_id() -> TestResult {
    let mut names = Vec::new();
    for entry in std::fs::read_dir(data_dir())? {
        let entry = entry?;
        // Only the files at the top: icons come later in their own folders.
        if !entry.file_type()?.is_file() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        assert!(
            name.starts_with(&format!("{APP_ID}.")),
            "data/{name} is not named after {APP_ID}"
        );
        names.push(name);
    }
    assert!(names.contains(&format!("{APP_ID}.desktop")), "{names:?}");
    Ok(())
}

#[test]
fn the_desktop_entry_matches_the_app_id_and_the_instance() -> TestResult {
    let text = std::fs::read_to_string(data_dir().join(format!("{APP_ID}.desktop")))?;
    let entry = desktop_entry(&text)?;
    let get = |key: &str| entry.get(key).map(String::as_str);
    assert_eq!(get("Type"), Some("Application"));
    assert_eq!(get("Name"), Some("my-cm"));
    assert_eq!(get("GenericName"), Some("Connection Manager"));
    // The window carries the app ID as its WM_CLASS class on X11 (Wayland uses the file name).
    assert_eq!(get("StartupWMClass"), Some(APP_ID));
    assert_eq!(get("StartupNotify"), Some("true"));
    assert_eq!(get("SingleMainWindow"), Some("true"));
    // Links arrive only once the entry declares the URL schemes (M7) and takes them (%U).
    assert_eq!(get("MimeType"), None);
    assert!(get("Exec").is_some_and(|exec| !exec.contains('%')));
    // D-Bus activation needs the service file that starts the same program.
    if get("DBusActivatable") == Some("true") {
        let service = data_dir().join(format!("{APP_ID}.service"));
        let service = std::fs::read_to_string(service)?;
        assert!(service.lines().any(|line| line == format!("Name={APP_ID}")));
    }
    Ok(())
}
