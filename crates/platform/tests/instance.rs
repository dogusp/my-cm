//! Single instance against a private session bus: forwarding, tokens, hung, quitting, vanished
//! and foreign owners, hostile answers, limits, and no bus at all.

mod common;

use std::time::Duration;

use common::{PrivateBus, TestResult, foreign_name_owner, hung_name_owner};
use my_cm_platform::instance::{
    self, ActivationRequest, Claim, ClaimOptions, InstanceError, InstanceEvent, PlatformData,
    Primary, REQUEST_QUEUE_LEN, Request, UntrustedLink,
};
use my_cm_platform::{APP_ID, BusAddress, BusError, OBJECT_PATH, SessionBus};

/// How long a test waits for something that should come at once.
const PROMPTLY: Duration = Duration::from_secs(10);

type AnyResult<T> = Result<T, Box<dyn std::error::Error>>;

async fn connect(bus: &PrivateBus) -> Result<SessionBus, BusError> {
    SessionBus::connect(&BusAddress::Address(bus.address().to_owned())).await
}

async fn raw_connection(bus: &PrivateBus) -> zbus::Result<zbus::Connection> {
    zbus::connection::Builder::address(bus.address())
        .build()
        .await
}

async fn become_primary(bus: &SessionBus) -> AnyResult<Primary> {
    match instance::claim(bus, &activate(None), &ClaimOptions::default()).await? {
        Claim::Primary(primary) => Ok(primary),
        Claim::Forwarded => Err("the start did not become the instance".into()),
    }
}

fn activate(token: Option<&str>) -> ActivationRequest {
    ActivationRequest {
        request: Request::Activate,
        platform_data: PlatformData {
            activation_token: token.map(str::to_owned),
            startup_id: None,
        },
    }
}

async fn next(primary: &mut Primary) -> AnyResult<Option<InstanceEvent>> {
    Ok(tokio::time::timeout(PROMPTLY, primary.next_event()).await?)
}

fn has_no_raw_controls(text: &str) -> bool {
    !text.contains('\u{1b}') && !text.contains('\u{202e}')
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_second_start_hands_its_requests_and_tokens_to_the_first() -> TestResult {
    let bus = PrivateBus::start()?;
    let first = connect(&bus).await?;
    let mut primary = become_primary(&first).await?;

    let requests = [
        ActivationRequest {
            request: Request::Activate,
            platform_data: PlatformData {
                activation_token: Some("wayland-token-1".to_owned()),
                startup_id: Some("x11-startup_TIME42".to_owned()),
            },
        },
        ActivationRequest {
            request: Request::Open(vec![
                UntrustedLink::new("ssh://user@example.org:2222")?,
                UntrustedLink::new("vnc://example.org")?,
            ]),
            platform_data: PlatformData {
                activation_token: Some("wayland-token-2".to_owned()),
                startup_id: None,
            },
        },
    ];
    for request in &requests {
        let second = connect(&bus).await?;
        let claim = instance::claim(&second, request, &ClaimOptions::default()).await?;
        assert!(matches!(claim, Claim::Forwarded), "{claim:?}");
        assert_eq!(
            next(&mut primary).await?,
            Some(InstanceEvent::Request(request.clone()))
        );
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn starts_at_the_same_moment_settle_on_one_instance() -> TestResult {
    const STARTS: usize = 8;
    let bus = PrivateBus::start()?;
    let mut tasks = Vec::new();
    for index in 0..STARTS {
        let address = bus.address().to_owned();
        tasks.push(tokio::spawn(async move {
            let session = SessionBus::connect(&BusAddress::Address(address)).await?;
            let token = format!("token-{index}");
            let claim =
                instance::claim(&session, &activate(Some(&token)), &ClaimOptions::default())
                    .await?;
            Ok::<_, Box<dyn std::error::Error + Send + Sync>>((claim, token))
        }));
    }
    let mut primaries = Vec::new();
    let mut forwarded = Vec::new();
    for task in tasks {
        let (claim, token) = task.await?.map_err(|e| e.to_string())?;
        match claim {
            Claim::Primary(primary) => primaries.push(primary),
            Claim::Forwarded => forwarded.push(token),
        }
    }
    assert_eq!(primaries.len(), 1, "exactly one start becomes the instance");
    assert_eq!(forwarded.len(), STARTS - 1);
    let mut primary = primaries.remove(0);
    let mut received = Vec::new();
    for _ in 0..forwarded.len() {
        match next(&mut primary).await? {
            Some(InstanceEvent::Request(request)) => {
                received.push(request.platform_data.activation_token.unwrap_or_default());
            }
            other => return Err(format!("unexpected event {other:?}").into()),
        }
    }
    received.sort();
    forwarded.sort();
    assert_eq!(received, forwarded, "every forwarded start arrived once");
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hung_instance_times_out_cleanly() -> TestResult {
    let bus = PrivateBus::start()?;
    // A process that owns the name but never answers, like a my-cm that hangs.
    let hung = hung_name_owner(bus.address(), APP_ID)?;
    let second = connect(&bus).await?;
    let options = ClaimOptions::default().with_forward_timeout(Duration::from_millis(500));
    let started = std::time::Instant::now();
    let result = instance::claim(&second, &activate(None), &options).await;
    let elapsed = started.elapsed();
    match result {
        Err(InstanceError::NotResponding { waited }) => assert_eq!(waited, options.forward_timeout),
        other => return Err(format!("expected NotResponding, got {other:?}").into()),
    }
    assert!(elapsed >= options.forward_timeout);
    assert!(
        elapsed < PROMPTLY,
        "gave up promptly after the timeout: {elapsed:?}"
    );
    hung.release()?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_a_session_bus_my_cm_runs_alone() -> TestResult {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))?;
    let missing = format!("unix:path={}", dir.path().join("no-bus-here").display());
    match SessionBus::connect(&BusAddress::Address(missing)).await {
        Err(error @ BusError::Unavailable { .. }) => {
            assert!(error.to_string().contains("there is no D-Bus session bus"));
            assert!(std::error::Error::source(&error).is_some());
        }
        other => return Err(format!("expected Unavailable, got {other:?}").into()),
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_bus_that_never_answers_times_out() -> TestResult {
    // A socket that accepts the connection but never speaks D-Bus.
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))?;
    let path = dir.path().join("silent");
    let _listener = std::os::unix::net::UnixListener::bind(&path)?;
    let address = BusAddress::Address(format!("unix:path={}", path.display()));
    let timeout = Duration::from_millis(300);
    match SessionBus::connect_with_timeout(&address, timeout).await {
        Err(BusError::TimedOut { waited }) => assert_eq!(waited, timeout),
        other => return Err(format!("expected TimedOut, got {other:?}").into()),
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn losing_the_bus_is_reported_once_and_ends_the_events() -> TestResult {
    let mut bus = PrivateBus::start()?;
    let first = connect(&bus).await?;
    let mut primary = become_primary(&first).await?;
    bus.stop();
    assert_eq!(next(&mut primary).await?, Some(InstanceEvent::NameLost));
    assert_eq!(next(&mut primary).await?, None);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_name_released_through_the_bus_is_reported_as_lost() -> TestResult {
    let bus = PrivateBus::start()?;
    let raw = raw_connection(&bus).await?;
    let first = SessionBus::from(raw.clone());
    let mut primary = become_primary(&first).await?;
    // Released behind zbus's back, through the bus: the bus answers with `NameLost`.
    zbus::fdo::DBusProxy::new(&raw)
        .await?
        .release_name(APP_ID.try_into()?)
        .await?;
    assert_eq!(next(&mut primary).await?, Some(InstanceEvent::NameLost));
    assert_eq!(next(&mut primary).await?, None);
    // The next start becomes the instance.
    let second = connect(&bus).await?;
    let _second = become_primary(&second).await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn after_release_the_next_start_becomes_the_instance() -> TestResult {
    let bus = PrivateBus::start()?;
    let first = connect(&bus).await?;
    let primary = become_primary(&first).await?;
    assert_eq!(primary.release().await?, Vec::new());

    let second = connect(&bus).await?;
    let _primary = become_primary(&second).await?;
    // Claiming twice on the connection that is the instance is refused, not shared.
    assert!(matches!(
        instance::claim(&second, &activate(None), &ClaimOptions::default()).await,
        Err(InstanceError::AlreadyClaimed)
    ));
    // The first connection still lives, and still is not the instance.
    let claim = instance::claim(&first, &activate(None), &ClaimOptions::default()).await?;
    assert!(matches!(claim, Claim::Forwarded), "{claim:?}");
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn release_hands_back_requests_that_were_accepted_but_not_read() -> TestResult {
    let bus = PrivateBus::start()?;
    let first = connect(&bus).await?;
    let primary = become_primary(&first).await?;
    let second = connect(&bus).await?;
    let request = activate(Some("accepted-token"));
    let claim = instance::claim(&second, &request, &ClaimOptions::default()).await?;
    assert!(matches!(claim, Claim::Forwarded));
    // Accepted, never read: not lost, handed back.
    assert_eq!(primary.release().await?, vec![request]);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dropped_instance_hands_over_to_the_next_start() -> TestResult {
    let bus = PrivateBus::start()?;
    let first = connect(&bus).await?;
    let primary = become_primary(&first).await?;
    // Dropped without release, while its connection lives on.
    drop(primary);
    let second = connect(&bus).await?;
    match instance::claim(&second, &activate(None), &ClaimOptions::default()).await {
        // A dropped instance answers only "quitting", so the next start must become the
        // instance; `Forwarded` would mean the request went to the dropped one and was lost.
        Ok(Claim::Primary(_)) => {}
        Ok(Claim::Forwarded) => {
            return Err("the request was forwarded to a dropped instance".into());
        }
        Err(error) => return Err(format!("a later start failed: {error:?}").into()),
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_full_queue_refuses_more_requests_as_busy() -> TestResult {
    let bus = PrivateBus::start()?;
    let first = connect(&bus).await?;
    let mut primary = become_primary(&first).await?;
    let second = connect(&bus).await?;
    // Nobody reads the requests: the queue fills, then the next one is refused, not lost.
    for _ in 0..REQUEST_QUEUE_LEN {
        let claim = instance::claim(&second, &activate(None), &ClaimOptions::default()).await?;
        assert!(matches!(claim, Claim::Forwarded));
    }
    assert!(matches!(
        instance::claim(&second, &activate(None), &ClaimOptions::default()).await,
        Err(InstanceError::Busy)
    ));
    for _ in 0..REQUEST_QUEUE_LEN {
        assert!(matches!(
            next(&mut primary).await?,
            Some(InstanceEvent::Request(_))
        ));
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invalid_requests_are_refused_on_both_sides() -> TestResult {
    let bus = PrivateBus::start()?;
    let first = connect(&bus).await?;
    let mut primary = become_primary(&first).await?;
    let second = connect(&bus).await?;

    // This side checks before it sends.
    assert!(UntrustedLink::new("ssh://a b").is_err());
    let link = UntrustedLink::new("ssh://a")?;
    let bad = ActivationRequest {
        request: Request::Open(vec![link; instance::MAX_URIS + 1]),
        platform_data: PlatformData::default(),
    };
    assert!(matches!(
        instance::claim(&second, &bad, &ClaimOptions::default()).await,
        Err(InstanceError::InvalidRequest(_))
    ));

    // The instance checks what any program on the bus sends it.
    let raw = raw_connection(&bus).await?;
    let proxy: zbus::Proxy<'_> = zbus::proxy::Builder::new(&raw)
        .destination(APP_ID)
        .path(OBJECT_PATH)
        .interface(instance::APPLICATION_INTERFACE)
        .cache_properties(zbus::proxy::CacheProperties::No)
        .build()
        .await?;
    let empty = std::collections::HashMap::<&str, zbus::Variant<'_>>::new();
    let no_parameter = Vec::<zbus::Variant<'_>>::new();
    let calls: Vec<Result<(), zbus::Error>> = vec![
        proxy.call("Open", &(Vec::<String>::new(), &empty)).await,
        proxy
            .call("Open", &(vec!["ssh://a\u{7}b".to_owned()], &empty))
            .await,
        proxy
            .call(
                "Open",
                &(vec!["ssh://\u{202e}gro.elpmaxe".to_owned()], &empty),
            )
            .await,
        // An action that is not on the allow-list (none is, today).
        proxy
            .call("ActivateAction", &("open-source", &no_parameter, &empty))
            .await,
        proxy
            .call(
                "ActivateAction",
                &(
                    "connect",
                    vec![zbus::Variant::from(1_u32), zbus::Variant::from(2_u32)],
                    &empty,
                ),
            )
            .await,
    ];
    for result in calls {
        match result {
            Err(zbus::Error::FDO(error)) => {
                assert!(
                    matches!(*error, zbus::fdo::Error::InvalidArgs(_)),
                    "{error:?}"
                );
            }
            other => return Err(format!("expected InvalidArgs, got {other:?}").into()),
        }
    }
    // A wrongly typed or invalid token is ignored, not passed on; the request itself is fine.
    let mut data = std::collections::HashMap::new();
    data.insert("activation-token", zbus::Variant::from(5_u32));
    data.insert("desktop-startup-id", zbus::Variant::from("ok_TIME1"));
    data.insert("cwd", zbus::Variant::from("/somewhere"));
    proxy.call::<_, _, ()>("Activate", &(data,)).await?;
    assert_eq!(
        next(&mut primary).await?,
        Some(InstanceEvent::Request(ActivationRequest {
            request: Request::Activate,
            platform_data: PlatformData {
                activation_token: None,
                startup_id: Some("ok_TIME1".to_owned()),
            },
        }))
    );
    Ok(())
}

/// An owner of the name that answers `Activate` with an error of its choosing.
struct FakeApplication {
    answer: FakeAnswer,
}

#[derive(Clone, Copy)]
enum FakeAnswer {
    /// Lets the name go, then answers as a vanished owner would.
    Vanish,
    /// Answers "quitting", then lets the name go a moment later.
    Quit,
    /// Answers a hostile error: 1 MiB of escape sequences and bidi overrides.
    Hostile,
}

/// The fake owner's answers. `Quitting` is the running instance's real error name; `Evil` is
/// an error name my-cm does not know.
#[derive(Debug, zbus::DBusError)]
#[zbus(prefix = "io.github.dogusp.MyCm.Error")]
enum FakeError {
    #[zbus(error)]
    ZBus(zbus::Error),
    Quitting(String),
    Evil(String),
}

fn hostile_text() -> String {
    "\u{1b}[2J\u{1b}]52;c;cm0gLXJmIH4=\u{7}\u{202e}".repeat(1024 * 1024 / 24)
}

#[zbus::interface(name = "org.freedesktop.Application")]
impl FakeApplication {
    async fn activate(
        &self,
        _platform_data: std::collections::HashMap<String, zbus::OwnedVariant>,
        #[zbus(connection)] connection: &zbus::Connection,
    ) -> Result<(), FakeError> {
        match self.answer {
            FakeAnswer::Vanish => {
                connection.release_name(APP_ID).await?;
                Err(FakeError::ZBus(zbus::Error::FDO(Box::new(
                    zbus::fdo::Error::ServiceUnknown("gone".to_owned()),
                ))))
            }
            FakeAnswer::Quit => {
                let connection = connection.clone();
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    let _ = connection.release_name(APP_ID).await;
                });
                Err(FakeError::Quitting("quitting".to_owned()))
            }
            FakeAnswer::Hostile => Err(FakeError::Evil(hostile_text())),
        }
    }
}

async fn fake_owner(bus: &PrivateBus, answer: FakeAnswer) -> zbus::Result<zbus::Connection> {
    zbus::connection::Builder::address(bus.address())
        .serve_at(OBJECT_PATH, FakeApplication { answer })
        .name(APP_ID)
        .build()
        .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_owner_that_vanishes_mid_call_is_replaced_by_the_next_start() -> TestResult {
    let bus = PrivateBus::start()?;
    let _owner = fake_owner(&bus, FakeAnswer::Vanish).await?;
    let second = connect(&bus).await?;
    let claim = instance::claim(&second, &activate(None), &ClaimOptions::default()).await?;
    assert!(matches!(claim, Claim::Primary(_)), "{claim:?}");
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_quitting_owner_is_waited_for_and_replaced() -> TestResult {
    let bus = PrivateBus::start()?;
    let _owner = fake_owner(&bus, FakeAnswer::Quit).await?;
    let second = connect(&bus).await?;
    let claim = instance::claim(&second, &activate(None), &ClaimOptions::default()).await?;
    assert!(matches!(claim, Claim::Primary(_)), "{claim:?}");
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hostile_owners_words_never_reach_the_error() -> TestResult {
    let bus = PrivateBus::start()?;
    let _owner = fake_owner(&bus, FakeAnswer::Hostile).await?;
    let second = connect(&bus).await?;
    match instance::claim(&second, &activate(None), &ClaimOptions::default()).await {
        Err(error @ InstanceError::Rejected) => {
            let text = error.to_string();
            assert!(has_no_raw_controls(&text));
            assert!(text.len() < 200, "{} bytes", text.len());
        }
        other => return Err(format!("expected Rejected, got {other:?}").into()),
    }
    Ok(())
}

/// Something at another path; nothing at my-cm's.
struct Elsewhere;

#[zbus::interface(name = "org.example.Elsewhere")]
impl Elsewhere {
    fn ping(&self) {}
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_owner_without_my_cms_interface_is_reported() -> TestResult {
    let bus = PrivateBus::start()?;
    let _owner = zbus::connection::Builder::address(bus.address())
        .serve_at("/org/example/Elsewhere", Elsewhere)
        .name(APP_ID)
        .build()
        .await?;
    let second = connect(&bus).await?;
    match instance::claim(&second, &activate(None), &ClaimOptions::default()).await {
        Err(error @ InstanceError::NameHeldByOther) => {
            assert!(error.to_string().contains("is not my-cm"));
        }
        other => return Err(format!("expected NameHeldByOther, got {other:?}").into()),
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn another_program_holding_the_name_is_sent_nothing() -> TestResult {
    let bus = PrivateBus::start()?;
    let owner = foreign_name_owner(bus.address(), APP_ID)?;
    let second = connect(&bus).await?;
    let started = std::time::Instant::now();
    match instance::claim(
        &second,
        &activate(Some("secret-ish-token")),
        &ClaimOptions::default(),
    )
    .await
    {
        Err(InstanceError::NameHeldByAnotherProgram { pid }) => assert_eq!(pid, owner.pid()),
        other => return Err(format!("expected NameHeldByAnotherProgram, got {other:?}").into()),
    }
    // Refused before any call: the owner never answers, so a call would have timed out.
    assert!(started.elapsed() < Duration::from_secs(5));
    Ok(())
}
