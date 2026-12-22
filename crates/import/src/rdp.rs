//! Microsoft Remote Desktop files (`.rdp`), one connection per file, named after the file.
//!
//! A file is UTF-16 (little endian, with its byte order mark, as Windows writes it) or UTF-8;
//! each line is `name:type:value` with type `s` (text), `i` (number) or `b` (binary), names
//! compared without case, as Microsoft documents them ("Supported RDP properties") and FreeRDP
//! reads them (`client/common/file.c`). A setting given twice takes its last value, as FreeRDP
//! does, and is reported.
//!
//! Carried: `full address` (and `alternate full address` when it is missing), `server port`,
//! `username`, `domain`, the gateway (`gatewayhostname` with `gatewayusagemethod` 1 or 2; FreeRDP
//! does not use it for 0, 3 or 4), the screen (`screen mode id`, `desktopwidth` and
//! `desktopheight`, `dynamic resolution`, `smart sizing`), `use multimon`, `redirectclipboard`,
//! `audiomode`, `redirectprinters`, `redirectsmartcards`, and drives (`drivestoredirect`,
//! `redirectdrives`) as a folder chosen when connecting. Reported: a saved password (`password
//! 51`, encrypted for one Windows account), commands (`alternate shell`, `shell working
//! directory`, RemoteApp programs), the redirections my-cm does not have, a signature, and every
//! setting it does not know. Display and performance settings (`session bpp`, `compression`…)
//! are my-cm's own and are passed over with one note.

use std::collections::HashMap;

use my_cm_model::{
    Domain, Field, Host, Port, Protocol, RdpGateway, RdpScreen, ScreenSize, Settings,
};

use crate::build::{Builder, Draft};
use crate::error::ImportError;
use crate::limits::{MAX_FILE_BYTES, MAX_KEYS, MAX_VALUE_BYTES};
use crate::report::{
    Adjustment, CredentialProblem, CredentialRole, FileNote, FileProblem, Label, NotCarriedReason,
    Note, SkipReason,
};
use crate::text::{check_files, decode, flag, int, split_host_port};
use crate::{Import, InputFile};

/// The display and performance settings my-cm decides itself.
const APPEARANCE: &[&str] = &[
    "allow desktop composition",
    "allow font smoothing",
    "autoreconnect max retries",
    "autoreconnection enabled",
    "bandwidthautodetect",
    "bitmapcachepersistenable",
    "bitmapcachesize",
    "compression",
    "connection type",
    "desktop size id",
    "desktopscalefactor",
    "devicescalefactor",
    "disable cursor setting",
    "disable full window drag",
    "disable menu anims",
    "disable themes",
    "disable wallpaper",
    "disableconnectionsharing",
    "displayconnectionbar",
    "enableworkspacereconnect",
    "keyboardhook",
    "maximizetocurrentdisplays",
    "networkautodetect",
    "pinconnectionbar",
    "selectedmonitors",
    "session bpp",
    "singlemoninwindowedmode",
    "videoplaybackmode",
    "winposstr",
];

/// Settings that are understood and need no note: what the carried ones depend on, and those
/// whose only effect my-cm has anyway.
const HANDLED: &[&str] = &[
    "full address",
    "alternate full address",
    "server port",
    "username",
    "domain",
    "gatewayhostname",
    "gatewayusagemethod",
    "gatewaycredentialssource",
    "gatewayprofileusagemethod",
    "gatewaybrokeringtype",
    "promptcredentialonce",
    "prompt for credentials",
    "prompt for credentials on client",
    "screen mode id",
    "desktopwidth",
    "desktopheight",
    "dynamic resolution",
    "smart sizing",
    "use multimon",
    "redirectclipboard",
    "audiomode",
    "redirectprinters",
    "redirectsmartcards",
    "drivestoredirect",
    "redirectdrives",
    "password 51",
    "signature",
    "signscope",
    "alternate shell",
    "shell working directory",
    "remoteapplicationmode",
    "remoteapplicationprogram",
    "remoteapplicationcmdline",
    "remoteapplicationname",
    "remoteapplicationfile",
    "remoteapplicationicon",
    "remoteapplicationexpandcmdline",
    "remoteapplicationexpandworkingdir",
    "authentication level",
    "negotiate security layer",
    "enablecredsspsupport",
    "use redirection server name",
    "redirectposdevices",
    "redirectcomports",
    "redirectlocation",
    "redirectwebauthn",
    "audiocapturemode",
    "camerastoredirect",
    "devicestoredirect",
    "usbdevicestoredirect",
    "encode redirected video capture",
    "redirected video capture encoding quality",
    "kdcproxyname",
    "rdgiskdcproxy",
    "loadbalanceinfo",
    "enablerdsaadauth",
    "targetisaadjoined",
    "gatewayaccesstoken",
    "keyboard layout",
];

/// One file's settings, by lower-case name.
struct FileSettings {
    values: HashMap<String, String>,
    repeated: Vec<String>,
}

impl FileSettings {
    fn get(&self, key: &str) -> Option<&str> {
        self.values
            .get(key)
            .map(|v| v.trim())
            .filter(|v| !v.is_empty())
    }

    fn number(&self, key: &str) -> Option<i64> {
        self.get(key).and_then(int)
    }

    fn on(&self, key: &str) -> Option<bool> {
        self.get(key).and_then(flag)
    }
}

/// Reads a file's lines; the count of lines that are not settings.
fn read(text: &str) -> Result<(FileSettings, usize), FileProblem> {
    let mut settings = FileSettings {
        values: HashMap::new(),
        repeated: Vec::new(),
    };
    let mut unreadable = 0;
    for line in text.split(['\r', '\n']) {
        if line.trim().is_empty() {
            continue;
        }
        let mut parts = line.splitn(3, ':');
        let (Some(name), Some(kind), Some(value)) = (parts.next(), parts.next(), parts.next())
        else {
            unreadable += 1;
            continue;
        };
        if !matches!(kind.trim(), "s" | "i" | "b") || name.trim().is_empty() {
            unreadable += 1;
            continue;
        }
        if value.len() > MAX_VALUE_BYTES {
            return Err(FileProblem::TooBig);
        }
        let name = name.trim().to_ascii_lowercase();
        if settings.values.len() >= MAX_KEYS && !settings.values.contains_key(&name) {
            return Err(FileProblem::TooBig);
        }
        if settings
            .values
            .insert(name.clone(), value.to_owned())
            .is_some()
            && !settings.repeated.contains(&name)
        {
            settings.repeated.push(name);
        }
    }
    if settings.values.is_empty() {
        return Err(FileProblem::NotTheFormat);
    }
    Ok((settings, unreadable))
}

/// Reads `.rdp` files, one connection each.
///
/// # Errors
/// [`ImportError::Empty`] or [`ImportError::TooManyFiles`]; a file that cannot be read is
/// skipped with its reason.
pub fn import(files: &[InputFile<'_>]) -> Result<Import, ImportError> {
    check_files(files)?;
    let mut builder = Builder::new();
    for file in files {
        if let Err(reason) = import_file(&mut builder, file) {
            builder.skip(file.name, reason);
        }
    }
    Ok(builder.finish())
}

/// The connection's name: the file's name without `.rdp`.
fn name_of(file_name: &str) -> &str {
    let len = file_name.len();
    if len > 4
        && file_name
            .get(len - 4..)
            .is_some_and(|e| e.eq_ignore_ascii_case(".rdp"))
    {
        file_name.get(..len - 4).unwrap_or(file_name)
    } else {
        file_name
    }
}

fn import_file(builder: &mut Builder, file: &InputFile<'_>) -> Result<(), SkipReason> {
    let file_problem = |problem| SkipReason::File { problem };
    if file.bytes.is_empty() {
        return Err(file_problem(FileProblem::Empty));
    }
    if file.bytes.len() > MAX_FILE_BYTES {
        return Err(file_problem(FileProblem::TooLarge));
    }
    let text = decode(file.bytes).map_err(|_| file_problem(FileProblem::NotText))?;
    let (settings, unreadable) = read(&text).map_err(file_problem)?;
    if unreadable > 0 {
        builder.file_note(FileNote::UnreadableLines { count: unreadable });
    }
    if settings.get("signature").is_some() {
        builder.file_note(FileNote::SignatureNotChecked);
    }
    let address = settings
        .get("full address")
        .or_else(|| settings.get("alternate full address"))
        .ok_or(SkipReason::NoHost)?;
    let (host, port) = split_host_port(address);
    let mut draft = builder.draft(Protocol::Rdp, None, name_of(file.name), host)?;
    match port {
        Some(port) => draft.set_port_text(port)?,
        None => {
            if let Some(port) = settings.get("server port") {
                draft.set_port_text(port)?;
            }
        }
    }
    if let Some(user) = settings.get("username") {
        draft.set_user(user);
    }
    let domain = settings
        .get("domain")
        .and_then(|d| draft.typed(Field::RdpDomain, d, Domain::new));
    let gateway = gateway(&settings, &mut draft);
    let screen = screen(&settings);
    for name in &settings.repeated {
        draft.note(Note::Repeated {
            setting: Label::new(name),
        });
    }
    report(&settings, &mut draft);
    if let Settings::Rdp(rdp) = &mut draft.settings {
        rdp.domain = domain;
        rdp.gateway = gateway;
        rdp.screen = screen;
        rdp.all_monitors = settings.on("use multimon").unwrap_or(false);
        if let Some(on) = settings.on("redirectclipboard") {
            rdp.share.clipboard = on;
        }
        rdp.share.sound = matches!(settings.number("audiomode"), None | Some(0));
        rdp.share.printers = settings.on("redirectprinters").unwrap_or(false);
        rdp.share.smart_cards = settings.on("redirectsmartcards").unwrap_or(false);
        rdp.share.folder = settings.get("drivestoredirect").is_some()
            || settings.on("redirectdrives").unwrap_or(false);
    }
    if settings.number("audiomode") == Some(1) {
        draft.note(Note::Adjusted(Adjustment::SoundOnRemoteOff));
    }
    if settings.get("drivestoredirect").is_some() || settings.on("redirectdrives") == Some(true) {
        draft.note(Note::Adjusted(Adjustment::DrivesAsFolder));
    }
    builder.add(draft);
    Ok(())
}

/// The gateway, when the file uses one (`gatewayusagemethod` 1, or 2 with a note).
fn gateway(settings: &FileSettings, draft: &mut Draft) -> Option<RdpGateway> {
    let method = settings.number("gatewayusagemethod")?;
    if !matches!(method, 1 | 2) {
        return None;
    }
    let address = settings.get("gatewayhostname")?;
    let (host, port) = split_host_port(address);
    let host = match Host::parse(host) {
        Ok(host) => host,
        Err(problem) => {
            draft.note(Note::Dropped {
                field: Field::RdpGatewayHost,
                problem,
                value: Label::new(address),
            });
            return None;
        }
    };
    let port = match port.map(|p| p.trim().parse::<u16>().ok().and_then(|n| Port::new(n).ok())) {
        None => None,
        Some(Some(port)) => (port != Port::HTTPS).then_some(port),
        Some(None) => {
            draft.note(Note::Dropped {
                field: Field::RdpGatewayPort,
                problem: my_cm_model::FieldProblem::PortOutOfRange,
                value: Label::new(address),
            });
            return None;
        }
    };
    if method == 2 {
        draft.note(Note::Adjusted(Adjustment::GatewayAlways));
    }
    Some(RdpGateway {
        host,
        port,
        credential: None,
    })
}

/// The screen: full screen, a fixed size, or fitted to the window.
fn screen(settings: &FileSettings) -> RdpScreen {
    if settings.number("screen mode id") == Some(2) {
        return RdpScreen::FullScreen;
    }
    if settings.on("dynamic resolution") == Some(true) || settings.on("smart sizing") == Some(true)
    {
        return RdpScreen::FitWindow;
    }
    let side = |key| settings.number(key).and_then(|n| u16::try_from(n).ok());
    match (side("desktopwidth"), side("desktopheight")) {
        (Some(width), Some(height)) => ScreenSize::new(width, height)
            .map(RdpScreen::Fixed)
            .unwrap_or(RdpScreen::FitWindow),
        _ => RdpScreen::FitWindow,
    }
}

/// Notes what is not carried.
fn report(settings: &FileSettings, draft: &mut Draft) {
    use NotCarriedReason::{AlwaysChecked, Command, NotSupported, Unknown};
    if settings.get("password 51").is_some() {
        draft.credential_not_imported(CredentialRole::SignIn, CredentialProblem::WindowsAccount);
    }
    for key in [
        "alternate shell",
        "shell working directory",
        "remoteapplicationprogram",
        "remoteapplicationcmdline",
    ] {
        if settings.get(key).is_some() {
            draft.not_carried(key, Command);
        }
    }
    if settings.on("remoteapplicationmode") == Some(true) {
        draft.note(Note::Adjusted(Adjustment::RemoteAppAsDesktop));
    }
    if settings.number("authentication level") == Some(0) {
        draft.not_carried("authentication level", AlwaysChecked);
    }
    for key in [
        "redirectposdevices",
        "redirectcomports",
        "redirectlocation",
        "redirectwebauthn",
        "audiocapturemode",
        "encode redirected video capture",
        "enablerdsaadauth",
    ] {
        if settings.on(key) == Some(true) {
            draft.not_carried(key, NotSupported);
        }
    }
    for key in [
        "camerastoredirect",
        "devicestoredirect",
        "usbdevicestoredirect",
        "kdcproxyname",
        "loadbalanceinfo",
        "gatewayaccesstoken",
    ] {
        if settings.get(key).is_some() {
            draft.not_carried(key, NotSupported);
        }
    }
    let mut keys: Vec<&String> = settings.values.keys().collect();
    keys.sort();
    let mut appearance = false;
    for key in keys {
        if APPEARANCE.contains(&key.as_str()) {
            appearance = true;
        } else if !HANDLED.contains(&key.as_str()) {
            draft.not_carried(key, Unknown);
        }
    }
    if appearance {
        draft.not_carried(
            "display and performance settings",
            NotCarriedReason::Appearance,
        );
    }
}

#[cfg(test)]
mod tests {
    use my_cm_model::{FieldProblem, RdpShare};
    use proptest::prelude::*;

    use super::*;
    use crate::Skipped;

    fn utf16(text: &str) -> Vec<u8> {
        let mut bytes = vec![0xFF, 0xFE];
        for unit in text.encode_utf16() {
            bytes.extend_from_slice(&unit.to_le_bytes());
        }
        bytes
    }

    fn one(name: &str, bytes: &[u8]) -> Import {
        import(&[InputFile { name, bytes }]).unwrap()
    }

    fn rdp(import: &Import) -> &my_cm_model::RdpSettings {
        match &import.connections[0].connection.settings {
            Settings::Rdp(rdp) => rdp,
            other => panic!("not RDP: {other:?}"),
        }
    }

    #[test]
    fn a_windows_file_is_read() {
        let text = "screen mode id:i:1\r\nuse multimon:i:0\r\ndesktopwidth:i:1920\r\n\
                    desktopheight:i:1080\r\nsession bpp:i:32\r\nfull address:s:desk.example.com:3390\r\n\
                    audiomode:i:0\r\nredirectprinters:i:1\r\nredirectclipboard:i:1\r\n\
                    username:s:EXAMPLE\\alice\r\ndomain:s:EXAMPLE\r\n\
                    gatewayhostname:s:gw.example.com\r\ngatewayusagemethod:i:1\r\n\
                    gatewaycredentialssource:i:4\r\nprompt for credentials:i:0\r\n";
        let import = one("Desk 01.RDP", &utf16(text));
        let c = &import.connections[0].connection;
        assert_eq!(c.name.as_str(), "Desk 01");
        assert_eq!(c.host, Host::parse("desk.example.com").unwrap());
        assert_eq!(c.port, Some(Port::new(3390).unwrap()));
        assert_eq!(c.user.as_ref().unwrap().as_str(), "EXAMPLE\\alice");
        let rdp = rdp(&import);
        assert_eq!(rdp.domain.as_ref().unwrap().as_str(), "EXAMPLE");
        assert_eq!(
            rdp.screen,
            RdpScreen::Fixed(ScreenSize::new(1920, 1080).unwrap())
        );
        assert_eq!(
            rdp.share,
            RdpShare {
                clipboard: true,
                sound: true,
                folder: false,
                printers: true,
                smart_cards: false
            }
        );
        let gateway = rdp.gateway.as_ref().unwrap();
        assert_eq!(gateway.host, Host::parse("gw.example.com").unwrap());
        assert_eq!(gateway.port, None);
        assert_eq!(
            import.connections[0].notes,
            [Note::NotCarried {
                setting: Label::new("display and performance settings"),
                reason: NotCarriedReason::Appearance
            }]
        );
    }

    #[test]
    fn utf8_files_and_the_alternate_address_are_read() {
        let import = one(
            "x.rdp",
            b"\xEF\xBB\xBFalternate full address:s:[2001:db8::7]:3391\nscreen mode id:i:2\n",
        );
        let c = &import.connections[0].connection;
        assert_eq!(c.host, Host::parse("2001:db8::7").unwrap());
        assert_eq!(c.port, Some(Port::new(3391).unwrap()));
        assert_eq!(rdp(&import).screen, RdpScreen::FullScreen);
    }

    #[test]
    fn what_is_not_carried_is_reported() {
        let import = one(
            "x.rdp",
            b"full address:s:192.0.2.1\npassword 51:b:01000000D08C9DDF\n\
              alternate shell:s:cmd.exe /c calc\nredirectcomports:i:1\naudiomode:i:1\n\
              drivestoredirect:s:*\ngatewayhostname:s:gw.example.com\ngatewayusagemethod:i:2\n\
              authentication level:i:0\nsignature:s:AAAA\nfull address:s:192.0.2.2\n\
              made up setting:i:1\nnot a setting\n",
        );
        let notes = &import.connections[0].notes;
        let has = |n: Note| notes.contains(&n);
        assert!(has(Note::CredentialNotImported {
            role: CredentialRole::SignIn,
            problem: CredentialProblem::WindowsAccount
        }));
        assert!(has(Note::NotCarried {
            setting: Label::new("alternate shell"),
            reason: NotCarriedReason::Command
        }));
        assert!(has(Note::NotCarried {
            setting: Label::new("redirectcomports"),
            reason: NotCarriedReason::NotSupported
        }));
        assert!(has(Note::NotCarried {
            setting: Label::new("made up setting"),
            reason: NotCarriedReason::Unknown
        }));
        assert!(has(Note::NotCarried {
            setting: Label::new("authentication level"),
            reason: NotCarriedReason::AlwaysChecked
        }));
        assert!(has(Note::Adjusted(Adjustment::SoundOnRemoteOff)));
        assert!(has(Note::Adjusted(Adjustment::DrivesAsFolder)));
        assert!(has(Note::Adjusted(Adjustment::GatewayAlways)));
        assert!(has(Note::Repeated {
            setting: Label::new("full address")
        }));
        assert_eq!(
            import.connections[0].connection.host,
            Host::parse("192.0.2.2").unwrap(),
            "the last value is used"
        );
        assert!(!rdp(&import).share.sound);
        assert!(rdp(&import).share.folder);
        assert!(import.file_notes.contains(&FileNote::SignatureNotChecked));
        assert!(
            import
                .file_notes
                .contains(&FileNote::UnreadableLines { count: 1 })
        );
        assert!(import.secrets.is_empty());
        let shown = format!("{import:?}");
        assert!(!shown.contains("D08C9DDF"));
    }

    #[test]
    fn a_gateway_not_used_is_not_imported() {
        for method in ["0", "3", "4"] {
            let text = format!(
                "full address:s:192.0.2.1\ngatewayhostname:s:gw.example.com\ngatewayusagemethod:i:{method}\n"
            );
            assert_eq!(rdp(&one("x.rdp", text.as_bytes())).gateway, None);
        }
    }

    #[test]
    fn bad_files_are_skipped_one_by_one() {
        let import = import(&[
            InputFile {
                name: "empty.rdp",
                bytes: b"",
            },
            InputFile {
                name: "binary.rdp",
                bytes: b"\xFF\xFE\x00",
            },
            InputFile {
                name: "nothing.rdp",
                bytes: b"hello\n",
            },
            InputFile {
                name: "nohost.rdp",
                bytes: b"username:s:alice\n",
            },
            InputFile {
                name: "badhost.rdp",
                bytes: b"full address:s:-oProxyCommand=x\n",
            },
            InputFile {
                name: "good.rdp",
                bytes: b"full address:s:192.0.2.9\n",
            },
        ])
        .unwrap();
        assert_eq!(import.connections.len(), 1);
        let reasons: Vec<&SkipReason> =
            import.skipped.iter().map(|s: &Skipped| &s.reason).collect();
        assert_eq!(
            reasons[0],
            &SkipReason::File {
                problem: FileProblem::Empty
            }
        );
        assert_eq!(
            reasons[1],
            &SkipReason::File {
                problem: FileProblem::NotText
            }
        );
        assert_eq!(
            reasons[2],
            &SkipReason::File {
                problem: FileProblem::NotTheFormat
            }
        );
        assert_eq!(reasons[3], &SkipReason::NoHost);
        assert!(matches!(
            reasons[4],
            SkipReason::Host {
                problem: FieldProblem::InvalidHostLabel,
                ..
            }
        ));
        assert_eq!(import.skipped[0].item.as_str(), "empty.rdp");
    }

    #[test]
    fn two_files_of_one_name_get_two_names() {
        let import = import(&[
            InputFile {
                name: "desk.rdp",
                bytes: b"full address:s:192.0.2.1\n",
            },
            InputFile {
                name: "DESK.rdp",
                bytes: b"full address:s:192.0.2.2\n",
            },
        ])
        .unwrap();
        assert_eq!(import.connections[1].connection.name.as_str(), "DESK (2)");
    }

    #[test]
    fn bounds_hold() {
        let many: String = (0..=MAX_KEYS).map(|i| format!("k{i}:i:1\n")).collect();
        let import = one(
            "x.rdp",
            format!("full address:s:192.0.2.1\n{many}").as_bytes(),
        );
        assert_eq!(
            import.skipped[0].reason,
            SkipReason::File {
                problem: FileProblem::TooBig
            }
        );
        assert_eq!(import_err(&[]), ImportError::Empty);
    }

    fn import_err(files: &[InputFile<'_>]) -> ImportError {
        import(files).unwrap_err()
    }

    proptest! {
        #[test]
        fn any_bytes_are_read_or_skipped(bytes in proptest::collection::vec(any::<u8>(), 0..256)) {
            let import = import(&[InputFile { name: "x.rdp", bytes: &bytes }]).unwrap();
            prop_assert_eq!(import.connections.len() + import.skipped.len(), 1);
        }

        #[test]
        fn rdp_like_text_is_read(lines in proptest::collection::vec(
            "(full address|username|domain|gatewayhostname|gatewayusagemethod|desktopwidth|desktopheight|screen mode id|audiomode|x):(s|i|b|q):[a-z0-9.:\\[\\] -]{0,12}", 0..12)) {
            let text = lines.join("\r\n");
            let import = import(&[InputFile { name: "x.rdp", bytes: text.as_bytes() }]).unwrap();
            prop_assert_eq!(import.check(), Ok(()));
        }
    }
}
