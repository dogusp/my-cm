//! The main process's [`PortalClient`] against a hostile helper: a thread that speaks the
//! protocol and sends what a compromised helper could. Every such message ends the helper's use
//! and fails the waiting calls; nothing it sent reaches the caller.

use std::time::Duration;

use my_cm_ipc::{
    BoundedString, BoundedVec, Channel, FatalKind, FatalReport, HelperEndpoint, LandlockStatus,
    NamespaceStatus, SandboxReport,
};
use my_cm_platform::appearance::{ColorScheme, Contrast};
use my_cm_platform::portal::{
    CallError, ChooserKind, ClientStartError, ClientTimeouts, FileChooserRequest, FromHelper,
    HelperEnd, Notification, NotificationKey, NotificationPriority, PROTOCOL_VERSION, PortalClient,
    PortalEvent, PortalEvents, Registration, ToHelper, WireAnswer, WireAppearance,
    WireAppearanceStart,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const PROMPTLY: Duration = Duration::from_secs(10);

const SANDBOX: SandboxReport = SandboxReport {
    landlock: LandlockStatus::Enforced { abi: 6 },
    seccomp: true,
    namespaces: NamespaceStatus::NotUsed,
};

const DARK: WireAppearance = WireAppearance {
    color_scheme: ColorScheme::Dark,
    contrast: Contrast::Normal,
    color_scheme_offered: true,
    contrast_offered: false,
};

type FakeEnd = HelperEndpoint<ToHelper, FromHelper>;

/// The fake helper's thread: its script's result.
type FakeThread = std::thread::JoinHandle<Result<(), String>>;

/// Runs `script` as the helper on a thread of its own: it gets the endpoint after the
/// handshake and `Start`.
fn fake_helper(
    script: impl FnOnce(FakeEnd) -> Result<(), String> + Send + 'static,
) -> Result<(Channel, FakeThread), Box<dyn std::error::Error>> {
    let (main, helper) = Channel::pair()?;
    let thread = std::thread::spawn(move || {
        let endpoint = FakeEnd::handshake(helper, PROTOCOL_VERSION).map_err(|e| e.to_string())?;
        match endpoint.recv().map_err(|e| e.to_string())? {
            ToHelper::Start { .. } => {}
            other => return Err(format!("{other:?} before Start")),
        }
        script(endpoint)
    });
    Ok((main, thread))
}

fn ready() -> FromHelper {
    FromHelper::Ready {
        sandbox: SANDBOX,
        registration: Ok(Registration::Registered),
        appearance: WireAppearanceStart::Known(DARK),
    }
}

fn timeouts() -> ClientTimeouts {
    ClientTimeouts {
        ping_interval: Duration::from_millis(100),
        ping_timeout: Duration::from_millis(500),
        ..ClientTimeouts::default()
    }
}

async fn start(channel: Channel) -> Result<(PortalClient, PortalEvents), ClientStartError> {
    PortalClient::start(channel, "unix:path=/run/user/1000/bus", timeouts()).await
}

async fn ended(events: &mut PortalEvents) -> Result<HelperEnd, Box<dyn std::error::Error>> {
    loop {
        match tokio::time::timeout(PROMPTLY, events.next()).await? {
            Some(PortalEvent::Ended(end)) => return Ok(end),
            Some(_) => {}
            None => return Err("the events ended without an end".into()),
        }
    }
}

/// Answers the first call with `answer` (and every ping), then waits for the channel to close.
fn answer_first_call(answer: WireAnswer) -> impl FnOnce(FakeEnd) -> Result<(), String> + Send {
    move |endpoint| {
        endpoint.send(&ready()).map_err(|e| e.to_string())?;
        let mut answer = Some(answer);
        loop {
            match endpoint.recv() {
                Ok(ToHelper::Call { id, .. }) => {
                    if let Some(answer) = answer.take() {
                        let _ = endpoint.send(&FromHelper::Answer { id, answer });
                    }
                }
                Ok(ToHelper::Ping { nonce }) => {
                    let _ = endpoint.send(&FromHelper::Pong { nonce });
                }
                Ok(_) => {}
                Err(_) => return Ok(()),
            }
        }
    }
}

fn path_answer(paths: &[&str]) -> Result<WireAnswer, Box<dyn std::error::Error>> {
    let paths = paths
        .iter()
        .map(|path| BoundedString::new(*path))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(WireAnswer::Files(BoundedVec::new(paths)?))
}

#[tokio::test]
async fn hostile_answers_end_the_helper() -> TestResult {
    let open_file = || FileChooserRequest::new(ChooserKind::OpenFile, "Open");
    let cases: Vec<(&str, WireAnswer)> = vec![
        ("a relative path", path_answer(&["relative/x"])?),
        ("a NUL byte", path_answer(&["/a\0b"])?),
        ("an escape sequence", path_answer(&["/a\u{1b}[2Jb"])?),
        ("a bidi override", path_answer(&["/a\u{202e}b"])?),
        ("a path with ..", path_answer(&["/a/../b"])?),
        (
            "two paths for a chooser of one",
            path_answer(&["/a", "/b"])?,
        ),
        ("done for a file chooser", WireAnswer::Done),
    ];
    for (name, answer) in cases {
        let (channel, thread) = fake_helper(answer_first_call(answer))?;
        let (client, mut events) = start(channel).await?;
        let result = client.choose_files(open_file()?).await;
        assert_eq!(result, Err(CallError::HelperGone), "{name}");
        assert!(
            matches!(ended(&mut events).await?, HelperEnd::ProtocolViolation(_)),
            "{name}"
        );
        drop(client);
        thread.join().map_err(|_| "the fake helper panicked")??;
    }
    Ok(())
}

#[tokio::test]
async fn files_for_a_notification_end_the_helper() -> TestResult {
    let (channel, thread) = fake_helper(answer_first_call(path_answer(&["/etc/x"])?))?;
    let (client, mut events) = start(channel).await?;
    let notification = Notification::new(
        NotificationKey::new("k")?,
        "Title",
        "",
        NotificationPriority::Normal,
    )?;
    assert_eq!(
        client.notify(notification).await,
        Err(CallError::HelperGone)
    );
    assert!(matches!(
        ended(&mut events).await?,
        HelperEnd::ProtocolViolation(_)
    ));
    drop(client);
    thread.join().map_err(|_| "the fake helper panicked")??;
    Ok(())
}

#[tokio::test]
async fn unasked_messages_end_the_helper() -> TestResult {
    let unasked = [
        FromHelper::Answer {
            id: 99,
            answer: WireAnswer::Done,
        },
        FromHelper::Pong { nonce: 12345 },
        ready(),
    ];
    for message in unasked {
        let (channel, thread) = fake_helper(move |endpoint| {
            endpoint.send(&ready()).map_err(|e| e.to_string())?;
            endpoint.send(&message).map_err(|e| e.to_string())?;
            while endpoint.recv().is_ok() {}
            Ok(())
        })?;
        let (client, mut events) = start(channel).await?;
        assert!(matches!(
            ended(&mut events).await?,
            HelperEnd::ProtocolViolation(_)
        ));
        drop(client);
        thread.join().map_err(|_| "the fake helper panicked")??;
    }
    Ok(())
}

#[tokio::test]
async fn a_fatal_report_is_shown_escaped() -> TestResult {
    let (channel, thread) = fake_helper(|endpoint| {
        endpoint.send(&ready()).map_err(|e| e.to_string())?;
        endpoint
            .send(&FromHelper::Fatal {
                report: FatalReport {
                    kind: FatalKind::Internal,
                    detail: BoundedString::truncating("broke \u{1b}[2J\u{202e} here"),
                },
            })
            .map_err(|e| e.to_string())?;
        Ok(())
    })?;
    let (_client, mut events) = start(channel).await?;
    match ended(&mut events).await? {
        HelperEnd::Fatal(fatal) => {
            assert_eq!(fatal.kind, FatalKind::Internal);
            let detail = fatal.detail();
            assert!(
                !detail.contains('\u{1b}') && !detail.contains('\u{202e}'),
                "{detail:?}"
            );
        }
        other => return Err(format!("unexpected end {other:?}").into()),
    }
    thread.join().map_err(|_| "the fake helper panicked")??;
    Ok(())
}

#[tokio::test]
async fn a_helper_that_stops_answering_pings_is_unresponsive() -> TestResult {
    let (release, wait) = std::sync::mpsc::channel::<()>();
    let (channel, thread) = fake_helper(move |endpoint| {
        endpoint.send(&ready()).map_err(|e| e.to_string())?;
        // Reads nothing more, answers nothing, until the test lets go.
        let _ = wait.recv();
        Ok(())
    })?;
    let (client, mut events) = start(channel).await?;
    assert_eq!(ended(&mut events).await?, HelperEnd::Unresponsive);
    assert!(!client.is_running());
    // The appearance stays the last one known.
    assert_eq!(
        client.appearance().appearance.color_scheme,
        ColorScheme::Dark
    );
    let _ = release.send(());
    thread.join().map_err(|_| "the fake helper panicked")??;
    Ok(())
}

#[tokio::test]
async fn a_helper_that_never_gets_ready_times_out() -> TestResult {
    let (release, wait) = std::sync::mpsc::channel::<()>();
    let (channel, thread) = fake_helper(move |_endpoint| {
        let _ = wait.recv();
        Ok(())
    })?;
    let timeouts = ClientTimeouts {
        ready: Duration::from_millis(300),
        ..timeouts()
    };
    let started = PortalClient::start(channel, "unix:path=/run/user/1000/bus", timeouts).await;
    assert!(matches!(started, Err(ClientStartError::TimedOut(_))));
    let _ = release.send(());
    thread.join().map_err(|_| "the fake helper panicked")??;
    Ok(())
}

#[tokio::test]
async fn another_version_is_refused() -> TestResult {
    let (main, helper) = Channel::pair()?;
    let thread = std::thread::spawn(move || FakeEnd::handshake(helper, PROTOCOL_VERSION + 1));
    let started = PortalClient::start(main, "unix:path=/run/user/1000/bus", timeouts()).await;
    assert!(matches!(
        started,
        Err(ClientStartError::Ended(
            my_cm_ipc::Error::VersionMismatch { .. }
        ))
    ));
    assert!(
        thread
            .join()
            .map_err(|_| "the fake helper panicked")?
            .is_err()
    );
    Ok(())
}

#[tokio::test]
async fn appearance_changes_and_a_clean_end_are_delivered() -> TestResult {
    let (channel, thread) = fake_helper(|endpoint| {
        endpoint.send(&ready()).map_err(|e| e.to_string())?;
        let light = WireAppearance {
            color_scheme: ColorScheme::Light,
            ..DARK
        };
        endpoint
            .send(&FromHelper::AppearanceChanged { appearance: light })
            .map_err(|e| e.to_string())?;
        // Then exits: the channel closes.
        Ok(())
    })?;
    let (client, mut events) = start(channel).await?;
    match tokio::time::timeout(PROMPTLY, events.next()).await? {
        Some(PortalEvent::AppearanceChanged(appearance)) => {
            assert_eq!(appearance.color_scheme, ColorScheme::Light);
        }
        other => return Err(format!("unexpected {other:?}").into()),
    }
    assert_eq!(ended(&mut events).await?, HelperEnd::Closed);
    assert_eq!(tokio::time::timeout(PROMPTLY, events.next()).await?, None);
    assert_eq!(
        client.appearance().appearance.color_scheme,
        ColorScheme::Light
    );
    thread.join().map_err(|_| "the fake helper panicked")??;
    Ok(())
}
