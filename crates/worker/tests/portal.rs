//! The portal role: the main process's [`PortalHelper`] keeps the real `my-cm-worker` running as
//! the portal helper against a fake portal on a private bus, starts it again when it ends, and
//! gives up only when there is no bus; a bus address it cannot pass on starts nothing.

// Failing loudly at the line that failed is the point.
#![allow(clippy::expect_used, clippy::panic)]

#[path = "../../platform/tests/common/mod.rs"]
mod bus;
mod common;
#[path = "../../platform/tests/fake_portal/mod.rs"]
mod fake_portal;

use std::time::Duration;

use bus::PrivateBus;
use fake_portal::{ChooserAnswer, FakePortal};
use my_cm_core::{
    ConfigError, PortalHelper, PortalHelperConfig, PortalHelperError, PortalHelperEvent,
};
use my_cm_platform::appearance::ColorScheme;
use my_cm_platform::portal::{
    ChooserKind, ClientTimeouts, FileChooserRequest, HelperEnd, Registration,
};
use tokio::sync::mpsc;

const PROMPTLY: Duration = Duration::from_secs(20);

fn config() -> PortalHelperConfig {
    PortalHelperConfig {
        client: ClientTimeouts {
            ping_interval: Duration::from_millis(200),
            ping_timeout: Duration::from_secs(2),
            ..ClientTimeouts::default()
        },
        first_retry: Duration::from_millis(100),
        max_retry: Duration::from_millis(400),
        healthy_after: Duration::from_secs(60),
        shutdown_grace: Duration::from_secs(2),
    }
}

fn program() -> my_cm_sandbox::WorkerProgram {
    my_cm_sandbox::WorkerProgram::open(common::worker_program()).expect("the worker program opens")
}

async fn next(events: &mut mpsc::Receiver<PortalHelperEvent>) -> PortalHelperEvent {
    tokio::time::timeout(PROMPTLY, events.recv())
        .await
        .expect("an event in time")
        .expect("the events go on")
}

/// The next `Started`, after any `Stopped`; its pid.
async fn started(events: &mut mpsc::Receiver<PortalHelperEvent>) -> u32 {
    loop {
        match next(events).await {
            PortalHelperEvent::Started { pid, .. } => return pid,
            PortalHelperEvent::Stopped { .. } | PortalHelperEvent::AppearanceChanged(_) => {}
            other => panic!("unexpected event {other:?}"),
        }
    }
}

fn kill(pid: u32) {
    let status = std::process::Command::new("kill")
        .args(["-KILL", &pid.to_string()])
        .status()
        .expect("kill runs");
    assert!(status.success());
}

fn gone(pid: u32) -> bool {
    // A collected process has no /proc entry; a zombie's status says so.
    std::fs::read_to_string(format!("/proc/{pid}/status")).map_or(true, |status| {
        status.lines().any(|l| l.starts_with("State:\tZ"))
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_worker_serves_the_portals_and_is_started_again() {
    let bus = PrivateBus::start().expect("a private bus");
    let portal = FakePortal::start(bus.address(), 4)
        .await
        .expect("the fake portal");
    let (helper, mut events) = PortalHelper::start(program(), bus.address().to_owned(), config())
        .expect("the configuration is valid");

    let pid = match next(&mut events).await {
        PortalHelperEvent::Started {
            pid,
            isolation: _,
            ready,
            appearance,
        } => {
            assert_eq!(ready.registration, Ok(Registration::Registered));
            assert_eq!(appearance.appearance.color_scheme, ColorScheme::Dark);
            // Confined as it says, and dumpable: the portal must be able to look at it.
            assert_eq!(common::status_field(pid, "Seccomp"), "2");
            assert_eq!(common::status_field(pid, "NoNewPrivs"), "1");
            let dumpable = std::fs::metadata(format!("/proc/{pid}/mem"))
                .map(|m| std::os::unix::fs::MetadataExt::uid(&m))
                .expect("its /proc entry");
            assert_eq!(dumpable, rustix::process::getuid().as_raw(), "dumpable");
            pid
        }
        other => panic!("unexpected event {other:?}"),
    };

    // Calls go through the worker executable.
    portal.answer_chooser_with(ChooserAnswer::Uris(vec!["file:///srv/a.rdp".to_owned()]));
    let client = helper.client().expect("a running helper");
    let files = client
        .choose_files(FileChooserRequest::new(ChooserKind::OpenFile, "Import").expect("valid"))
        .await
        .expect("an answer")
        .expect("not dismissed");
    assert_eq!(files.paths()[0].as_str(), "/srv/a.rdp");

    portal
        .set_color_scheme(2)
        .await
        .expect("the change is sent");
    match next(&mut events).await {
        PortalHelperEvent::AppearanceChanged(appearance) => {
            assert_eq!(appearance.color_scheme, ColorScheme::Light);
        }
        other => panic!("unexpected event {other:?}"),
    }
    assert_eq!(
        helper.appearance().appearance.color_scheme,
        ColorScheme::Light
    );

    // Killed: reported, collected, started again after the first pause, then a longer one.
    kill(pid);
    match next(&mut events).await {
        PortalHelperEvent::Stopped { end, retry_in, .. } => {
            assert_eq!(end, Some(HelperEnd::Closed));
            assert_eq!(retry_in, Duration::from_millis(100));
        }
        other => panic!("unexpected event {other:?}"),
    }
    assert!(gone(pid));
    // The appearance stays the last one known while none runs.
    assert_eq!(
        helper.appearance().appearance.color_scheme,
        ColorScheme::Light
    );
    let second = started(&mut events).await;
    assert_ne!(second, pid);
    kill(second);
    match next(&mut events).await {
        PortalHelperEvent::Stopped { retry_in, .. } => {
            assert_eq!(retry_in, Duration::from_millis(200));
        }
        other => panic!("unexpected event {other:?}"),
    }
    let third = started(&mut events).await;
    assert!(helper.client().is_some());

    // Dropping the keeper stops the helper.
    drop(client);
    drop(helper);
    let deadline = tokio::time::Instant::now() + PROMPTLY;
    while !gone(third) {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the helper outlived its keeper"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test]
async fn without_a_bus_it_gives_up() {
    let folder = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("a folder");
    let address = format!("unix:path={}/no-bus", folder.path().display());
    let (helper, mut events) =
        PortalHelper::start(program(), address, config()).expect("the configuration is valid");
    match next(&mut events).await {
        PortalHelperEvent::Unavailable { reason } => assert!(!reason.is_empty()),
        other => panic!("unexpected event {other:?}"),
    }
    assert!(helper.client().is_none());
    assert_eq!(
        helper.appearance().appearance,
        my_cm_platform::appearance::Appearance::FALLBACK
    );
    // Nothing follows.
    assert!(events.recv().await.is_none());
}

#[tokio::test]
async fn an_address_that_cannot_be_passed_on_starts_nothing() {
    // A control character: refused before any helper is spawned.
    assert_eq!(
        PortalHelper::start(program(), "unix:path=/x\n".to_owned(), config()).err(),
        Some(PortalHelperError::BadBusAddress)
    );
    assert_eq!(
        PortalHelper::start(program(), String::new(), config()).err(),
        Some(PortalHelperError::BadBusAddress)
    );
}

#[tokio::test]
async fn a_configuration_with_a_zero_or_overlong_duration_is_refused() {
    let zero = PortalHelperConfig {
        first_retry: Duration::ZERO,
        ..config()
    };
    assert_eq!(
        PortalHelper::start(program(), "unix:path=/x".to_owned(), zero).err(),
        Some(PortalHelperError::Config(ConfigError::ZeroDuration {
            which: "portal helper first_retry"
        }))
    );
    let spins = PortalHelperConfig {
        client: ClientTimeouts {
            ping_interval: Duration::ZERO,
            ..ClientTimeouts::default()
        },
        ..config()
    };
    assert_eq!(
        PortalHelper::start(program(), "unix:path=/x".to_owned(), spins).err(),
        Some(PortalHelperError::Config(ConfigError::ZeroDuration {
            which: "ping_interval"
        }))
    );
    let overflows = PortalHelperConfig {
        client: ClientTimeouts {
            ping_timeout: Duration::MAX,
            ..ClientTimeouts::default()
        },
        ..config()
    };
    assert_eq!(
        PortalHelper::start(program(), "unix:path=/x".to_owned(), overflows).err(),
        Some(PortalHelperError::Config(ConfigError::TooLong {
            which: "ping_timeout"
        }))
    );
    let backwards = PortalHelperConfig {
        first_retry: Duration::from_secs(2),
        max_retry: Duration::from_secs(1),
        ..config()
    };
    assert_eq!(
        PortalHelper::start(program(), "unix:path=/x".to_owned(), backwards).err(),
        Some(PortalHelperError::RetryOrder)
    );
    assert!(PortalHelper::start(program(), "unix:path=/x".to_owned(), config()).is_ok());
}
