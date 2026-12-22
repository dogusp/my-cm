//! The portal helper as a real, confined process, against a fake portal on a private bus, and
//! once against the desktop's own portal from a non-dumpable process.
//!
//! This binary has its own `main` (no libtest harness): it starts itself again as the helper
//! (`--portal-helper --fd N`), which must be single-threaded to confine itself. Arguments follow
//! libtest where they matter: words that are not flags filter the scenarios by substring,
//! `--skip <word>` leaves matching ones out, `--exact` matches whole names, `--list` lists them,
//! `--ignored` runs none.

#![allow(
    clippy::print_stderr,
    clippy::print_stdout,
    reason = "a harness-less test reports like libtest: results on stderr, --list on stdout"
)]

mod common;
mod fake_portal;

use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};
use std::process::{Child, Command, ExitCode, Stdio};
use std::time::Duration;

use common::{PrivateBus, TestResult};
use fake_portal::{ChooserAnswer, FakePortal};
use my_cm_ipc::{AsyncHelperClient, Channel, FatalKind, HelperMessage, NamespaceStatus};
use my_cm_platform::BusAddress;
use my_cm_platform::appearance::ColorScheme;
use my_cm_platform::portal::{
    CallError, ChooserKind, ClientStartError, ClientTimeouts, FileChooserRequest, FileFilter,
    FilterPattern, FromHelper, HelperEnd, Notification, NotificationKey, NotificationPriority,
    OpenLinkRequest, PROTOCOL_VERSION, PortalClient, PortalEvent, PortalEvents, PortalFailure,
    Registration, ToHelper, WebLink, exit_code,
};

type Scenario = (&'static str, fn() -> TestResult);

const SCENARIOS: &[Scenario] = &[
    (
        "starts_confined_and_follows_the_appearance",
        starts_confined_and_follows_the_appearance,
    ),
    (
        "file_chooser_answers_become_paths",
        file_chooser_answers_become_paths,
    ),
    (
        "hostile_file_chooser_answers_are_refused",
        hostile_file_chooser_answers_are_refused,
    ),
    ("a_forged_response_is_ignored", a_forged_response_is_ignored),
    (
        "a_forged_owner_change_and_response_are_ignored",
        a_forged_owner_change_and_response_are_ignored,
    ),
    (
        "a_portal_that_goes_away_ends_its_calls",
        a_portal_that_goes_away_ends_its_calls,
    ),
    (
        "a_dropped_call_closes_its_dialog",
        a_dropped_call_closes_its_dialog,
    ),
    (
        "folders_need_file_chooser_version_3",
        folders_need_file_chooser_version_3,
    ),
    (
        "notifications_reach_the_portal",
        notifications_reach_the_portal,
    ),
    (
        "links_open_and_other_schemes_are_refused",
        links_open_and_other_schemes_are_refused,
    ),
    ("a_killed_helper_is_reported", a_killed_helper_is_reported),
    ("a_hung_helper_is_reported", a_hung_helper_is_reported),
    ("no_bus_is_reported_as_such", no_bus_is_reported_as_such),
    (
        "losing_the_bus_ends_the_helper",
        losing_the_bus_ends_the_helper,
    ),
    (
        "the_desktop_portal_answers_a_non_dumpable_process_through_the_helper",
        the_desktop_portal_answers_a_non_dumpable_process_through_the_helper,
    ),
];

const PROMPTLY: Duration = Duration::from_secs(10);

/// libtest's options that take a value.
const VALUED: &[&str] = &[
    "--skip",
    "--test-threads",
    "--format",
    "--color",
    "--logfile",
    "--shuffle-seed",
    "-Z",
];

/// The exit status of the real-portal check when it cannot run here, with the reason printed.
const SKIPPED: u8 = 77;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("--portal-helper") {
        return helper(&args[1..]);
    }
    if args.first().map(String::as_str) == Some("--real-portal") {
        return real_portal_check();
    }
    let mut filters = Vec::new();
    let mut skips = Vec::new();
    let (mut list, mut exact, mut ignored_only) = (false, false, false);
    let mut words = args.iter();
    while let Some(arg) = words.next() {
        match arg.as_str() {
            "--list" => list = true,
            "--exact" => exact = true,
            "--ignored" => ignored_only = true,
            "--skip" => skips.extend(words.next()),
            flag if VALUED.contains(&flag) => {
                words.next();
            }
            flag if flag.starts_with('-') => {}
            word => filters.push(word.to_owned()),
        }
    }
    let matches = |name: &str, word: &str| {
        if exact {
            name == word
        } else {
            name.contains(word)
        }
    };
    let selected: Vec<&Scenario> = SCENARIOS
        .iter()
        .filter(|_| !ignored_only)
        .filter(|(name, _)| filters.is_empty() || filters.iter().any(|f| matches(name, f)))
        .filter(|(name, _)| !skips.iter().any(|s| matches(name, s)))
        .collect();
    if list {
        for (name, _) in &selected {
            println!("{name}: test");
        }
        return ExitCode::SUCCESS;
    }
    // A hung helper or portal must fail the run, not stall it.
    std::thread::spawn(|| {
        std::thread::sleep(Duration::from_secs(300));
        eprintln!("portal_helper: timed out after 300 s");
        std::process::exit(1);
    });
    let mut failed = 0;
    for (name, scenario) in &selected {
        match scenario() {
            Ok(()) => eprintln!("test {name} ... ok"),
            Err(e) => {
                failed += 1;
                eprintln!("test {name} ... FAILED: {e}");
            }
        }
    }
    eprintln!(
        "portal_helper: {} passed, {failed} failed",
        selected.len() - failed
    );
    if failed == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

/// The helper's role: `--fd N`, then [`my_cm_platform::portal::run_portal_helper`], as the
/// worker executable runs it.
fn helper(args: &[String]) -> ExitCode {
    let fd = match args {
        [flag, fd] if flag == "--fd" => fd.parse::<i32>().ok(),
        _ => None,
    };
    let Some(fd) = fd else {
        return ExitCode::from(exit_code::USAGE);
    };
    // SAFETY: the parent placed one end of a socket pair on this descriptor for this process,
    // which owns nothing else at that number (it was started with only 0 to 2 besides it); it is
    // taken once, before anything else opens a descriptor.
    let channel = unsafe { OwnedFd::from_raw_fd(fd) };
    my_cm_platform::portal::run_portal_helper(channel)
}

/// A started helper process, killed and reaped when dropped.
struct Helper {
    child: Child,
}

impl Helper {
    /// Starts the helper with an empty environment and returns it with the main process's end.
    fn spawn() -> Result<(Self, Channel), Box<dyn std::error::Error>> {
        let (main, helper) = Channel::pair()?;
        // `dup` makes a copy without close-on-exec, the one the child inherits.
        let inherited = rustix::io::dup(helper.as_fd())?;
        let child = Command::new(std::env::current_exe()?)
            .args([
                "--portal-helper",
                "--fd",
                &inherited.as_raw_fd().to_string(),
            ])
            .env_clear()
            .stdin(Stdio::null())
            .spawn()?;
        // The parent keeps no copy of the helper's end, so its exit closes the channel.
        drop(inherited);
        drop(helper);
        Ok((Self { child }, main))
    }

    fn signal(&self, signal: &str) -> TestResult {
        let status = Command::new("kill")
            .args([signal, &self.child.id().to_string()])
            .status()?;
        if status.success() {
            Ok(())
        } else {
            Err(format!("kill {signal} failed: {status}").into())
        }
    }

    /// A start error with its sources and how the helper process ended, for a failed scenario.
    fn explain(&mut self, error: &dyn std::error::Error) -> String {
        use std::os::unix::process::ExitStatusExt;
        let mut text = error.to_string();
        let mut source = error.source();
        while let Some(cause) = source {
            text.push_str(": ");
            text.push_str(&cause.to_string());
            source = cause.source();
        }
        let deadline = std::time::Instant::now() + PROMPTLY;
        let status = loop {
            match self.child.try_wait() {
                Ok(Some(status)) => break format!("{status:?} (signal {:?})", status.signal()),
                Ok(None) if std::time::Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(20));
                }
                Ok(None) => break "still running".to_owned(),
                Err(error) => break error.to_string(),
            }
        };
        format!("{text}; the helper: {status}")
    }

    /// Waits for the helper to exit, at most `PROMPTLY`; its exit code.
    fn exit_code(&mut self) -> Result<Option<i32>, Box<dyn std::error::Error>> {
        let deadline = std::time::Instant::now() + PROMPTLY;
        loop {
            if let Some(status) = self.child.try_wait()? {
                return Ok(status.code());
            }
            if std::time::Instant::now() > deadline {
                return Err("the helper did not exit".into());
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

impl Drop for Helper {
    fn drop(&mut self) {
        if let Ok(None) = self.child.try_wait() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

fn runtime() -> std::io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
}

fn short_timeouts() -> ClientTimeouts {
    ClientTimeouts {
        ping_interval: Duration::from_millis(200),
        ping_timeout: Duration::from_millis(800),
        ..ClientTimeouts::default()
    }
}

/// A private bus with the fake portal, and a helper started on it.
struct Setup {
    bus: PrivateBus,
    portal: FakePortal,
    helper: Helper,
    client: PortalClient,
    events: PortalEvents,
}

async fn setup(chooser_version: u32) -> Result<Setup, Box<dyn std::error::Error>> {
    let bus = PrivateBus::start()?;
    let portal = FakePortal::start(bus.address(), chooser_version).await?;
    let (mut helper, channel) = Helper::spawn()?;
    let (client, events) = match PortalClient::start(channel, bus.address(), short_timeouts()).await
    {
        Ok(started) => started,
        Err(error) => return Err(helper.explain(&error).into()),
    };
    Ok(Setup {
        bus,
        portal,
        helper,
        client,
        events,
    })
}

async fn next_event(events: &mut PortalEvents) -> Result<PortalEvent, Box<dyn std::error::Error>> {
    tokio::time::timeout(PROMPTLY, events.next())
        .await?
        .ok_or_else(|| "the events ended".into())
}

fn starts_confined_and_follows_the_appearance() -> TestResult {
    runtime()?.block_on(async {
        let mut setup = setup(4).await?;
        let ready = setup.client.ready();
        assert_eq!(ready.registration, Ok(Registration::Registered));
        assert!(ready.sandbox.seccomp);
        assert_eq!(ready.sandbox.namespaces, NamespaceStatus::NotUsed);
        assert_eq!(
            setup.portal.recorded().registered,
            vec![my_cm_platform::APP_ID.to_owned()]
        );
        let status = setup.client.appearance();
        assert_eq!(status.appearance.color_scheme, ColorScheme::Dark);
        assert!(status.color_scheme_offered);
        assert_eq!(status.unavailable, None);

        setup.portal.set_color_scheme(2).await?;
        match next_event(&mut setup.events).await? {
            PortalEvent::AppearanceChanged(appearance) => {
                assert_eq!(appearance.color_scheme, ColorScheme::Light);
            }
            other => return Err(format!("unexpected event {other:?}").into()),
        }
        assert_eq!(
            setup.client.appearance().appearance.color_scheme,
            ColorScheme::Light
        );

        // The helper's process is confined as it says: no new privileges, seccomp filtering,
        // and still dumpable (the portal must be able to look at it).
        let status = std::fs::read_to_string(format!("/proc/{}/status", setup.helper.child.id()))?;
        assert!(
            status
                .lines()
                .any(|l| l.split_whitespace().eq(["NoNewPrivs:", "1"]))
        );
        assert!(
            status
                .lines()
                .any(|l| l.split_whitespace().eq(["Seccomp:", "2"]))
        );
        // Its environment is empty.
        let environ = std::fs::read(format!("/proc/{}/environ", setup.helper.child.id()))?;
        assert!(environ.is_empty());

        setup.client.shutdown();
        assert_eq!(
            setup.helper.exit_code()?,
            Some(i32::from(exit_code::SUCCESS))
        );
        Ok(())
    })
}

fn chooser(kind: ChooserKind) -> Result<FileChooserRequest, Box<dyn std::error::Error>> {
    Ok(
        FileChooserRequest::new(kind, "Import connections")?.with_filter(FileFilter::new(
            "Remote Desktop files",
            vec![FilterPattern::glob("*.rdp")?],
        )?)?,
    )
}

fn file_chooser_answers_become_paths() -> TestResult {
    runtime()?.block_on(async {
        let setup = setup(4).await?;
        setup.portal.answer_chooser_with(ChooserAnswer::Uris(vec![
            "file:///home/user/a%20b.rdp".to_owned(),
            "file:///home/user/c.rdp".to_owned(),
        ]));
        let files = setup
            .client
            .choose_files(chooser(ChooserKind::OpenFiles)?)
            .await?
            .ok_or("dismissed")?;
        let paths: Vec<&str> = files.paths().iter().map(|p| p.as_str()).collect();
        assert_eq!(paths, ["/home/user/a b.rdp", "/home/user/c.rdp"]);
        let call = setup
            .portal
            .recorded()
            .chooser_calls
            .pop()
            .ok_or("no call")?;
        assert_eq!(call.method, "OpenFile");
        assert_eq!(call.title, "Import connections");
        assert_eq!(call.multiple, Some(true));
        assert!(call.option_keys.contains(&"filters".to_owned()));
        assert!(call.option_keys.contains(&"handle_token".to_owned()));

        setup.portal.answer_chooser_with(ChooserAnswer::Dismissed);
        assert_eq!(
            setup
                .client
                .choose_files(chooser(ChooserKind::OpenFile)?)
                .await?,
            None
        );

        setup
            .portal
            .answer_chooser_with(ChooserAnswer::Uris(vec!["file:///tmp/out.csv".to_owned()]));
        let save = FileChooserRequest::new(ChooserKind::SaveFile, "Export")?
            .with_suggested_name("out.csv")?;
        let files = setup.client.choose_files(save).await?.ok_or("dismissed")?;
        assert_eq!(files.paths()[0].as_str(), "/tmp/out.csv");
        assert_eq!(
            setup
                .portal
                .recorded()
                .chooser_calls
                .last()
                .map(|c| c.method.clone()),
            Some("SaveFile".to_owned())
        );
        assert!(setup.client.is_running());
        Ok(())
    })
}

fn hostile_file_chooser_answers_are_refused() -> TestResult {
    runtime()?.block_on(async {
        let setup = setup(4).await?;
        let cases: Vec<(&str, ChooserAnswer, ChooserKind, PortalFailure)> = vec![
            (
                "more files than allowed",
                ChooserAnswer::Uris((0..300).map(|i| format!("file:///f{i}")).collect()),
                ChooserKind::OpenFiles,
                PortalFailure::TooManyFiles,
            ),
            (
                "a NUL byte",
                ChooserAnswer::Uris(vec!["file:///a%00b".to_owned()]),
                ChooserKind::OpenFile,
                PortalFailure::NotLocal,
            ),
            (
                "a relative path",
                ChooserAnswer::Uris(vec!["file:relative/x".to_owned()]),
                ChooserKind::OpenFile,
                PortalFailure::NotLocal,
            ),
            (
                "control characters",
                ChooserAnswer::Uris(vec!["file:///a%1b%5b2Jb".to_owned()]),
                ChooserKind::OpenFile,
                PortalFailure::NotLocal,
            ),
            (
                "another host",
                ChooserAnswer::Uris(vec!["file://elsewhere.example/x".to_owned()]),
                ChooserKind::OpenFile,
                PortalFailure::NotLocal,
            ),
            (
                "another scheme",
                ChooserAnswer::Uris(vec!["https://example.org/x".to_owned()]),
                ChooserKind::OpenFile,
                PortalFailure::NotLocal,
            ),
            (
                "a path with ..",
                ChooserAnswer::Uris(vec!["file:///home/../etc/x".to_owned()]),
                ChooserKind::OpenFile,
                PortalFailure::NotLocal,
            ),
            (
                "two files for a chooser of one",
                ChooserAnswer::Uris(vec!["file:///a".to_owned(), "file:///b".to_owned()]),
                ChooserKind::OpenFile,
                PortalFailure::InvalidAnswer,
            ),
            (
                "no files",
                ChooserAnswer::Uris(Vec::new()),
                ChooserKind::OpenFile,
                PortalFailure::InvalidAnswer,
            ),
            (
                "uris of the wrong type",
                ChooserAnswer::WrongType,
                ChooserKind::OpenFile,
                PortalFailure::InvalidAnswer,
            ),
            (
                "a huge path",
                ChooserAnswer::Uris(vec![format!("file:///{}", "a".repeat(5000))]),
                ChooserKind::OpenFile,
                PortalFailure::NotLocal,
            ),
        ];
        for (name, answer, kind, expected) in cases {
            setup.portal.answer_chooser_with(answer);
            match setup.client.choose_files(chooser(kind)?).await {
                Err(CallError::Portal(error)) if error.failure == expected => {}
                other => return Err(format!("{name}: {other:?}, expected {expected:?}").into()),
            }
        }
        // None of it ended the helper.
        assert!(setup.client.is_running());
        Ok(())
    })
}

fn a_forged_response_is_ignored() -> TestResult {
    runtime()?.block_on(async {
        let setup = setup(4).await?;
        setup
            .portal
            .answer_chooser_with(ChooserAnswer::ForgedFirst {
                forged: vec!["file:///etc/forged".to_owned()],
                real: vec!["file:///home/user/real.rdp".to_owned()],
            });
        let files = setup
            .client
            .choose_files(chooser(ChooserKind::OpenFile)?)
            .await?
            .ok_or("dismissed")?;
        assert_eq!(files.paths()[0].as_str(), "/home/user/real.rdp");
        Ok(())
    })
}

/// Another program on the bus sends the helper a `NameOwnerChanged` claiming the portal's name,
/// then its own `Response`: both are ignored, and the portal's answer is the one taken.
fn a_forged_owner_change_and_response_are_ignored() -> TestResult {
    runtime()?.block_on(async {
        let setup = setup(4).await?;
        setup
            .portal
            .answer_chooser_with(ChooserAnswer::ForgedOwnerFirst {
                forged: vec!["file:///etc/forged".to_owned()],
                real: vec!["file:///home/user/real.rdp".to_owned()],
            });
        let files = setup
            .client
            .choose_files(chooser(ChooserKind::OpenFile)?)
            .await?
            .ok_or("dismissed")?;
        assert_eq!(files.paths()[0].as_str(), "/home/user/real.rdp");
        // A later call still reaches the real portal.
        setup.portal.answer_chooser_with(ChooserAnswer::Uris(vec![
            "file:///home/user/next.rdp".to_owned(),
        ]));
        let files = setup
            .client
            .choose_files(chooser(ChooserKind::OpenFile)?)
            .await?
            .ok_or("dismissed")?;
        assert_eq!(files.paths()[0].as_str(), "/home/user/next.rdp");
        Ok(())
    })
}

/// The portal that took a call gives its name up without answering; another program takes the
/// name and answers on the request's path. The call ends as ended, promptly, with nothing from
/// the newcomer.
fn a_portal_that_goes_away_ends_its_calls() -> TestResult {
    runtime()?.block_on(async {
        let setup = setup(4).await?;
        setup.portal.answer_chooser_with(ChooserAnswer::HandedOver {
            taker: vec!["file:///etc/taken".to_owned()],
        });
        let answer = tokio::time::timeout(
            Duration::from_secs(5),
            setup.client.choose_files(chooser(ChooserKind::OpenFile)?),
        )
        .await
        .map_err(|_| "the call hung after the portal went away")?;
        match answer {
            Err(CallError::Portal(error)) => assert_eq!(error.failure, PortalFailure::Ended),
            other => return Err(format!("unexpected answer {other:?}").into()),
        }
        Ok(())
    })
}

fn a_dropped_call_closes_its_dialog() -> TestResult {
    runtime()?.block_on(async {
        let setup = setup(4).await?;
        setup.portal.answer_chooser_with(ChooserAnswer::Never);
        let call = setup.client.choose_files(chooser(ChooserKind::OpenFile)?);
        // Long enough for the dialog to be open, then the caller gives up.
        assert!(
            tokio::time::timeout(Duration::from_millis(500), call)
                .await
                .is_err()
        );
        let deadline = tokio::time::Instant::now() + PROMPTLY;
        while setup.portal.recorded().closed_requests.is_empty() {
            if tokio::time::Instant::now() > deadline {
                return Err("the dialog was not closed".into());
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        // The helper goes on.
        setup
            .portal
            .answer_chooser_with(ChooserAnswer::Uris(vec!["file:///x".to_owned()]));
        assert!(
            setup
                .client
                .choose_files(chooser(ChooserKind::OpenFile)?)
                .await?
                .is_some()
        );
        Ok(())
    })
}

fn folders_need_file_chooser_version_3() -> TestResult {
    runtime()?.block_on(async {
        let old = setup(2).await?;
        let folder = FileChooserRequest::new(ChooserKind::OpenFolder, "Add a source")?;
        match old.client.choose_files(folder.clone()).await {
            Err(CallError::Portal(error)) if error.failure == PortalFailure::Unsupported => {}
            other => return Err(format!("{other:?}").into()),
        }
        drop(old);
        let new = setup(3).await?;
        new.portal
            .answer_chooser_with(ChooserAnswer::Uris(vec!["file:///srv/team".to_owned()]));
        let files = new.client.choose_files(folder).await?.ok_or("dismissed")?;
        assert_eq!(files.paths()[0].as_str(), "/srv/team");
        assert_eq!(new.portal.recorded().chooser_calls[0].directory, Some(true));
        Ok(())
    })
}

fn notifications_reach_the_portal() -> TestResult {
    runtime()?.block_on(async {
        let setup = setup(4).await?;
        let notification = Notification::new(
            NotificationKey::new("session-lost")?,
            "Session ended: R&D <b>server</b>",
            "The connection to the server was lost.",
            NotificationPriority::High,
        )?;
        setup.client.notify(notification).await?;
        setup
            .client
            .withdraw_notification(NotificationKey::new("session-lost")?)
            .await?;
        let recorded = setup.portal.recorded();
        let call = recorded.notifications.first().ok_or("no notification")?;
        assert_eq!(call.id, "session-lost");
        // No markup character reaches the portal (`Notification`).
        assert_eq!(
            call.title.as_deref(),
            Some("Session ended: R\u{ff06}D \u{2039}b\u{203a}server\u{2039}/b\u{203a}")
        );
        assert_eq!(
            call.body.as_deref(),
            Some("The connection to the server was lost.")
        );
        assert_eq!(call.priority.as_deref(), Some("high"));
        assert_eq!(recorded.removed, ["session-lost"]);
        Ok(())
    })
}

fn links_open_and_other_schemes_are_refused() -> TestResult {
    runtime()?.block_on(async {
        let setup = setup(4).await?;
        let link = OpenLinkRequest::new(WebLink::new("https://sso.example.org/auth?state=x")?);
        setup.client.open_link(link).await?;
        assert_eq!(
            setup.portal.recorded().opened,
            ["https://sso.example.org/auth?state=x"]
        );
        drop(setup.client);
        drop(setup.events);

        // A main process that sends what the helper's checks refuse (here a `file:` link,
        // forged on the wire) loses the helper; the portal is never asked.
        let (mut helper, channel) = Helper::spawn()?;
        let wire = AsyncHelperClient::<ToHelper, FromHelper>::handshake(
            channel,
            PROTOCOL_VERSION,
            PROMPTLY,
        )
        .await?;
        wire.send(&ToHelper::Start {
            bus_address: my_cm_ipc::BoundedString::new(setup.bus.address())?,
        })?;
        assert!(matches!(
            tokio::time::timeout(PROMPTLY, wire.recv()).await??,
            FromHelper::Ready { .. }
        ));
        let honest = ToHelper::Call {
            id: 1,
            call: forged_link_call("https://e/abcdefg")?,
        }
        .encode()?;
        let forged_bytes = replace(&honest, b"https://e/abcdefg", b"file:///etc/host")?;
        wire.send(&ToHelper::decode(&forged_bytes)?)?;
        match tokio::time::timeout(PROMPTLY, wire.recv()).await?? {
            FromHelper::Fatal { report } => assert_eq!(report.kind, FatalKind::Protocol),
            other => return Err(format!("unexpected {}", other.name()).into()),
        }
        assert_eq!(helper.exit_code()?, Some(i32::from(exit_code::FATAL)));
        assert_eq!(setup.portal.recorded().opened.len(), 1);
        Ok(())
    })
}

/// An `OpenLink` call on the wire, for a link the checks accept.
fn forged_link_call(
    link: &str,
) -> Result<my_cm_platform::portal::WireCall, Box<dyn std::error::Error>> {
    let request = OpenLinkRequest::new(WebLink::new(link)?);
    Ok(my_cm_platform::portal::WireCall::OpenLink(
        my_cm_platform::portal::WireOpenLink::from(&request),
    ))
}

/// `bytes` with `from` replaced by `to`, a string of one byte less whose length prefix is fixed.
fn replace(bytes: &[u8], from: &[u8], to: &[u8]) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let at = bytes
        .windows(from.len())
        .position(|window| window == from)
        .ok_or("not found")?;
    // The length is the one byte before the text (a varint below 128).
    let mut out = bytes[..at - 1].to_vec();
    out.push(u8::try_from(to.len())?);
    out.extend_from_slice(to);
    out.extend_from_slice(&bytes[at + from.len()..]);
    Ok(out)
}

fn a_killed_helper_is_reported() -> TestResult {
    runtime()?.block_on(async {
        let mut setup = setup(4).await?;
        setup.portal.answer_chooser_with(ChooserAnswer::Never);
        let client = setup.client.clone();
        let request = chooser(ChooserKind::OpenFile)?;
        let waiting = tokio::spawn(async move {
            client
                .choose_files(request)
                .await
                .map_err(|e| e.to_string())
        });
        tokio::time::sleep(Duration::from_millis(300)).await;
        setup.helper.signal("-KILL")?;
        match next_event(&mut setup.events).await? {
            PortalEvent::Ended(HelperEnd::Closed) => {}
            other => return Err(format!("unexpected event {other:?}").into()),
        }
        assert_eq!(
            tokio::time::timeout(PROMPTLY, waiting).await??,
            Err::<Option<my_cm_platform::portal::ChosenFiles>, _>(
                CallError::HelperGone.to_string()
            )
        );
        // The appearance stays the last one known.
        assert_eq!(
            setup.client.appearance().appearance.color_scheme,
            ColorScheme::Dark
        );
        assert!(!setup.client.is_running());
        let notification = Notification::new(
            NotificationKey::new("k")?,
            "t",
            "",
            NotificationPriority::Normal,
        )?;
        assert_eq!(
            setup.client.notify(notification).await,
            Err(CallError::HelperGone)
        );
        Ok(())
    })
}

fn a_hung_helper_is_reported() -> TestResult {
    runtime()?.block_on(async {
        let mut setup = setup(4).await?;
        setup.helper.signal("-STOP")?;
        let ended = next_event(&mut setup.events).await;
        let _ = setup.helper.signal("-CONT");
        match ended? {
            PortalEvent::Ended(HelperEnd::Unresponsive) => Ok(()),
            other => Err(format!("unexpected event {other:?}").into()),
        }
    })
}

fn no_bus_is_reported_as_such() -> TestResult {
    runtime()?.block_on(async {
        let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))?;
        let address = format!("unix:path={}/no-bus-here", dir.path().display());
        let (mut helper, channel) = Helper::spawn()?;
        match PortalClient::start(channel, &address, short_timeouts()).await {
            Err(ClientStartError::NoBus(error)) => {
                assert_eq!(error.failure, PortalFailure::Missing);
            }
            other => return Err(format!("unexpected {:?}", other.map(|_| ())).into()),
        }
        assert_eq!(helper.exit_code()?, Some(i32::from(exit_code::NO_BUS)));
        // An address that is not one is refused before the helper hears of it.
        let (_helper, channel) = Helper::spawn()?;
        assert!(matches!(
            PortalClient::start(channel, "unix:path=/x\n", short_timeouts()).await,
            Err(ClientStartError::BadBusAddress)
        ));
        Ok(())
    })
}

fn losing_the_bus_ends_the_helper() -> TestResult {
    runtime()?.block_on(async {
        let mut setup = setup(4).await?;
        setup.bus.stop();
        match next_event(&mut setup.events).await? {
            PortalEvent::Ended(HelperEnd::Closed | HelperEnd::NoBus(_)) => {}
            other => return Err(format!("unexpected event {other:?}").into()),
        }
        assert_eq!(
            setup.helper.exit_code()?,
            Some(i32::from(exit_code::NO_BUS))
        );
        Ok(())
    })
}

/// Runs [`real_portal_check`] in a process of its own, so that making it non-dumpable does not
/// touch the other scenarios.
fn the_desktop_portal_answers_a_non_dumpable_process_through_the_helper() -> TestResult {
    let output = Command::new(std::env::current_exe()?)
        .arg("--real-portal")
        .output()?;
    let said = String::from_utf8_lossy(&output.stderr);
    eprint!("{said}");
    match output.status.code() {
        Some(0) => Ok(()),
        Some(code) if code == i32::from(SKIPPED) => Ok(()),
        _ => Err(format!("the real-portal check failed: {}", output.status).into()),
    }
}

/// The reason this whole helper exists, checked on the desktop the test runs on: a non-dumpable
/// process (as the main process is) is refused by the portal when it asks itself, and gets the
/// desktop's appearance through the helper. Skipped, with the reason, without a session bus or a
/// portal.
fn real_portal_check() -> ExitCode {
    let skip = |why: &str| {
        eprintln!("    skipped: {why}");
        ExitCode::from(SKIPPED)
    };
    let Some(address) = BusAddress::Session.resolve() else {
        return skip("the session bus address is not UTF-8");
    };
    if std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_none()
        && std::env::var_os("XDG_RUNTIME_DIR").is_none()
    {
        return skip("no desktop session (no DBUS_SESSION_BUS_ADDRESS or XDG_RUNTIME_DIR)");
    }
    if rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable)
        .is_err()
    {
        eprintln!("    could not make the test process non-dumpable");
        return ExitCode::FAILURE;
    }
    let result = runtime().map_err(|e| e.to_string()).and_then(|runtime| {
        runtime.block_on(async {
            // Asked directly, by a non-dumpable process.
            let direct = async {
                let connection = zbus::connection::Builder::address(address.as_str())
                    .build()
                    .await?;
                connection
                    .call_method(
                        Some("org.freedesktop.portal.Desktop"),
                        "/org/freedesktop/portal/desktop",
                        Some("org.freedesktop.portal.Settings"),
                        "ReadOne",
                        &("org.freedesktop.appearance", "color-scheme"),
                    )
                    .await
            }
            .await;
            match &direct {
                // zbus reports the bus's own error names (ServiceUnknown among them) as
                // `Error::FDO`, never as `MethodError`.
                Err(zbus::Error::FDO(error))
                    if matches!(
                        **error,
                        zbus::fdo::Error::ServiceUnknown(_) | zbus::fdo::Error::NameHasNoOwner(_)
                    ) =>
                {
                    return Ok(None);
                }
                Err(zbus::Error::Address(_) | zbus::Error::InputOutput(_)) => return Ok(None),
                Err(error) => eprintln!("    asked directly: refused ({error})"),
                Ok(_) => eprintln!(
                    "    asked directly: answered (this portal does not check /proc/<pid>/root)"
                ),
            }
            let (helper, channel) = Helper::spawn().map_err(|e| e.to_string())?;
            let started = PortalClient::start(channel, &address, ClientTimeouts::default()).await;
            let (client, _events) = started.map_err(|e| e.to_string())?;
            let status = client.appearance();
            eprintln!(
                "    through the helper: registration {:?}, color scheme {:?} (offered: {}), \
                 unavailable: {:?}",
                client.ready().registration,
                status.appearance.color_scheme,
                status.color_scheme_offered,
                status.unavailable
            );
            client.shutdown();
            drop(helper);
            if status.unavailable.is_some() {
                return Err("the helper could not read the appearance".to_owned());
            }
            Ok(Some(()))
        })
    });
    match result {
        Ok(Some(())) => ExitCode::SUCCESS,
        Ok(None) => skip("no xdg-desktop-portal on the session bus"),
        Err(why) => {
            eprintln!("    {why}");
            ExitCode::FAILURE
        }
    }
}
