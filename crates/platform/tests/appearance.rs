//! The Settings portal against a fake `org.freedesktop.portal.Desktop` on a private bus:
//! reading, both read methods, change signals, missing keys, a missing or hung portal.

mod common;

use std::collections::HashMap;
use std::time::Duration;

use common::{PrivateBus, TestResult, hung_name_owner};
use my_cm_platform::appearance::{
    Appearance, AppearanceError, AppearanceWatch, ColorScheme, Contrast, Theme,
};
use my_cm_platform::instance::{self, ActivationRequest, Claim, ClaimOptions, InstanceEvent};
use my_cm_platform::{APP_ID, BusAddress, MAX_FAILURE_TEXT, SessionBus};
use zbus::object_server::SignalEmitter;
use zbus::{OwnedVariant, Variant};

const PORTAL_NAME: &str = "org.freedesktop.portal.Desktop";
const PORTAL_PATH: &str = "/org/freedesktop/portal/desktop";
const APPEARANCE: &str = "org.freedesktop.appearance";
const PROMPTLY: Duration = Duration::from_secs(10);

#[derive(Debug, zbus::DBusError)]
#[zbus(prefix = "org.freedesktop.portal.Error")]
enum PortalError {
    #[zbus(error)]
    ZBus(zbus::Error),
    NotFound(String),
    /// Not a real portal error: what a hostile portal could answer.
    Failed(String),
}

/// The Settings portal as xdg-desktop-portal serves it.
struct FakeSettings {
    version: u32,
    values: HashMap<(String, String), OwnedVariant>,
    /// Answers every read with 1 MiB of escape sequences and bidi overrides.
    hostile: bool,
}

impl FakeSettings {
    fn value(&self, namespace: &str, key: &str) -> Result<OwnedVariant, PortalError> {
        if self.hostile {
            return Err(PortalError::Failed(
                "\u{1b}[2J\u{202e}\u{1b}]8;;http://evil\u{7}".repeat(1024 * 1024 / 24),
            ));
        }
        self.values
            .get(&(namespace.to_owned(), key.to_owned()))
            .cloned()
            .ok_or_else(|| PortalError::NotFound("Requested setting not found".to_owned()))
    }
}

#[zbus::interface(name = "org.freedesktop.portal.Settings")]
impl FakeSettings {
    #[zbus(property, name = "version")]
    fn version(&self) -> u32 {
        self.version
    }

    fn read_all(&self, namespaces: Vec<String>) -> HashMap<String, HashMap<String, OwnedVariant>> {
        let mut all: HashMap<String, HashMap<String, OwnedVariant>> = HashMap::new();
        for ((namespace, key), value) in &self.values {
            if namespaces.is_empty() || namespaces.contains(namespace) {
                all.entry(namespace.clone())
                    .or_default()
                    .insert(key.clone(), value.clone());
            }
        }
        all
    }

    /// The deprecated method: the value inside two layers of variant, as the real portal does.
    fn read(&self, namespace: &str, key: &str) -> Result<OwnedVariant, PortalError> {
        let value = self.value(namespace, key)?;
        OwnedVariant::try_from(Variant::Variant(Box::new(Variant::from(value))))
            .map_err(PortalError::ZBus)
    }

    fn read_one(&self, namespace: &str, key: &str) -> Result<OwnedVariant, PortalError> {
        if self.version < 2 {
            return Err(PortalError::ZBus(zbus::Error::FDO(Box::new(
                zbus::fdo::Error::UnknownMethod("ReadOne is version 2".to_owned()),
            ))));
        }
        self.value(namespace, key)
    }

    #[zbus(signal)]
    async fn setting_changed(
        emitter: &SignalEmitter<'_>,
        namespace: &str,
        key: &str,
        value: Variant<'_>,
    ) -> zbus::Result<()>;
}

/// A fake portal on its own connection, like the real one in its own process.
struct FakePortal {
    connection: zbus::Connection,
}

impl FakePortal {
    async fn start(
        bus: &PrivateBus,
        version: u32,
        values: &[(&str, &str, OwnedVariant)],
    ) -> zbus::Result<Self> {
        Self::start_with(bus, version, values, false).await
    }

    async fn start_with(
        bus: &PrivateBus,
        version: u32,
        values: &[(&str, &str, OwnedVariant)],
        hostile: bool,
    ) -> zbus::Result<Self> {
        let settings = FakeSettings {
            hostile,
            version,
            values: values
                .iter()
                .map(|(namespace, key, value)| {
                    (((*namespace).to_owned(), (*key).to_owned()), value.clone())
                })
                .collect(),
        };
        let connection = zbus::connection::Builder::address(bus.address())
            .serve_at(PORTAL_PATH, settings)
            .name(PORTAL_NAME)
            .build()
            .await?;
        Ok(Self { connection })
    }

    async fn change(&self, namespace: &str, key: &str, value: Variant<'_>) -> zbus::Result<()> {
        let settings = self
            .connection
            .object_server()
            .interface::<_, FakeSettings>(PORTAL_PATH)
            .await?;
        FakeSettings::setting_changed(settings.signal_emitter(), namespace, key, value).await
    }
}

async fn connect(bus: &PrivateBus) -> Result<SessionBus, Box<dyn std::error::Error>> {
    Ok(SessionBus::connect(&BusAddress::Address(bus.address().to_owned())).await?)
}

async fn watch(bus: &PrivateBus) -> Result<AppearanceWatch, Box<dyn std::error::Error>> {
    Ok(AppearanceWatch::start(&connect(bus).await?, PROMPTLY).await?)
}

async fn next(
    watch: &mut AppearanceWatch,
) -> Result<Option<Appearance>, Box<dyn std::error::Error>> {
    Ok(tokio::time::timeout(PROMPTLY, watch.next_change()).await?)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reads_dark_and_high_contrast_with_read_one() -> TestResult {
    let bus = PrivateBus::start()?;
    let _portal = FakePortal::start(
        &bus,
        2,
        &[
            (APPEARANCE, "color-scheme", OwnedVariant::from(1_u32)),
            (APPEARANCE, "contrast", OwnedVariant::from(1_u32)),
        ],
    )
    .await?;
    let watch = watch(&bus).await?;
    assert_eq!(
        watch.current(),
        Appearance {
            color_scheme: ColorScheme::Dark,
            contrast: Contrast::High,
        }
    );
    assert!(watch.color_scheme_offered());
    assert!(watch.contrast_offered());
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reads_light_from_a_version_1_portal_through_read() -> TestResult {
    let bus = PrivateBus::start()?;
    let _portal = FakePortal::start(
        &bus,
        1,
        &[
            (APPEARANCE, "color-scheme", OwnedVariant::from(2_u32)),
            (APPEARANCE, "contrast", OwnedVariant::from(0_u32)),
        ],
    )
    .await?;
    let watch = watch(&bus).await?;
    assert_eq!(watch.current().color_scheme, ColorScheme::Light);
    assert_eq!(watch.current().contrast, Contrast::Normal);
    assert_eq!(watch.current().theme(), Theme::Light);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn follows_changes_and_ignores_other_settings() -> TestResult {
    let bus = PrivateBus::start()?;
    let portal = FakePortal::start(
        &bus,
        2,
        &[
            (APPEARANCE, "color-scheme", OwnedVariant::from(0_u32)),
            (APPEARANCE, "contrast", OwnedVariant::from(0_u32)),
        ],
    )
    .await?;
    let mut watch = watch(&bus).await?;
    assert_eq!(watch.current(), Appearance::FALLBACK);
    assert_eq!(watch.current().theme(), Theme::DEFAULT);

    portal
        .change(APPEARANCE, "color-scheme", Variant::from(2_u32))
        .await?;
    assert_eq!(
        next(&mut watch).await?.map(|a| a.color_scheme),
        Some(ColorScheme::Light)
    );

    // None of these changes the appearance: another namespace, another key, a value of the
    // wrong type, and the value it already has. The contrast change after them comes through.
    portal
        .change("org.example.other", "color-scheme", Variant::from(1_u32))
        .await?;
    portal
        .change(APPEARANCE, "accent-color", Variant::from(0.5_f64))
        .await?;
    portal
        .change(APPEARANCE, "color-scheme", Variant::from("dark"))
        .await?;
    portal
        .change(APPEARANCE, "color-scheme", Variant::from(2_u32))
        .await?;
    portal
        .change(APPEARANCE, "contrast", Variant::from(1_u32))
        .await?;
    assert_eq!(
        next(&mut watch).await?,
        Some(Appearance {
            color_scheme: ColorScheme::Light,
            contrast: Contrast::High,
        })
    );

    // An unknown value counts as no preference, as the portal documentation says.
    portal
        .change(APPEARANCE, "color-scheme", Variant::from(7_u32))
        .await?;
    assert_eq!(
        next(&mut watch).await?.map(|a| a.color_scheme),
        Some(ColorScheme::NoPreference)
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_key_the_portal_does_not_offer_keeps_its_fallback() -> TestResult {
    let bus = PrivateBus::start()?;
    let portal = FakePortal::start(
        &bus,
        2,
        &[(APPEARANCE, "color-scheme", OwnedVariant::from(1_u32))],
    )
    .await?;
    let mut watch = watch(&bus).await?;
    assert_eq!(watch.current().color_scheme, ColorScheme::Dark);
    assert_eq!(watch.current().contrast, Contrast::Normal);
    assert!(watch.color_scheme_offered());
    assert!(!watch.contrast_offered());

    // A key that appears later is followed from then on.
    portal
        .change(APPEARANCE, "contrast", Variant::from(1_u32))
        .await?;
    assert_eq!(
        next(&mut watch).await?.map(|a| a.contrast),
        Some(Contrast::High)
    );
    assert!(watch.contrast_offered());
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_portal_with_no_appearance_keys_gives_the_default() -> TestResult {
    let bus = PrivateBus::start()?;
    let _portal = FakePortal::start(&bus, 2, &[]).await?;
    let watch = watch(&bus).await?;
    assert_eq!(watch.current(), Appearance::FALLBACK);
    assert_eq!(watch.current().theme(), Theme::Dark);
    assert!(!watch.color_scheme_offered());
    assert!(!watch.contrast_offered());
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_portal_on_the_bus_is_reported() -> TestResult {
    let bus = PrivateBus::start()?;
    match AppearanceWatch::start(&connect(&bus).await?, PROMPTLY).await {
        Err(error @ AppearanceError::PortalMissing { .. }) => {
            assert!(error.to_string().contains("no settings portal"));
        }
        other => return Err(format!("expected PortalMissing, got {other:?}").into()),
    }
    Ok(())
}

/// The portal's name is owned, but its object has no Settings interface (a portal frontend
/// without it).
struct NotSettings;

#[zbus::interface(name = "org.freedesktop.portal.OpenURI")]
impl NotSettings {
    #[zbus(property, name = "version")]
    fn version(&self) -> u32 {
        4
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_portal_without_the_settings_interface_is_reported() -> TestResult {
    let bus = PrivateBus::start()?;
    let _portal = zbus::connection::Builder::address(bus.address())
        .serve_at(PORTAL_PATH, NotSettings)
        .name(PORTAL_NAME)
        .build()
        .await?;
    match AppearanceWatch::start(&connect(&bus).await?, PROMPTLY).await {
        Err(AppearanceError::PortalMissing { .. }) => {}
        other => return Err(format!("expected PortalMissing, got {other:?}").into()),
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hung_portal_times_out() -> TestResult {
    let bus = PrivateBus::start()?;
    let hung = hung_name_owner(bus.address(), PORTAL_NAME)?;
    let timeout = Duration::from_millis(500);
    match AppearanceWatch::start(&connect(&bus).await?, timeout).await {
        Err(AppearanceError::TimedOut { waited }) => assert_eq!(waited, timeout),
        other => return Err(format!("expected TimedOut, got {other:?}").into()),
    }
    hung.release()?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn changes_end_when_the_bus_goes_away() -> TestResult {
    let mut bus = PrivateBus::start()?;
    let _portal = FakePortal::start(
        &bus,
        2,
        &[(APPEARANCE, "color-scheme", OwnedVariant::from(2_u32))],
    )
    .await?;
    let mut watch = watch(&bus).await?;
    bus.stop();
    assert_eq!(next(&mut watch).await?, None);
    assert_eq!(watch.current().color_scheme, ColorScheme::Light);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_version_1_portal_without_a_key_answers_not_found_through_read() -> TestResult {
    let bus = PrivateBus::start()?;
    let _portal = FakePortal::start(
        &bus,
        1,
        &[(APPEARANCE, "color-scheme", OwnedVariant::from(1_u32))],
    )
    .await?;
    let watch = watch(&bus).await?;
    assert_eq!(watch.current().color_scheme, ColorScheme::Dark);
    assert!(watch.color_scheme_offered());
    assert!(!watch.contrast_offered());
    assert_eq!(watch.current().contrast, Contrast::Normal);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hostile_portals_words_reach_the_error_only_escaped_and_cut() -> TestResult {
    let bus = PrivateBus::start()?;
    let _portal = FakePortal::start_with(&bus, 2, &[], true).await?;
    match AppearanceWatch::start(&connect(&bus).await?, PROMPTLY).await {
        Err(error @ AppearanceError::Failed { .. }) => {
            let mut chain = vec![error.to_string()];
            let mut source = std::error::Error::source(&error);
            while let Some(next) = source {
                chain.push(next.to_string());
                source = next.source();
            }
            assert_eq!(chain.len(), 2, "{chain:?}");
            for text in &chain {
                assert!(!text.contains('\u{1b}') && !text.contains('\u{202e}'));
                assert!(text.len() <= MAX_FAILURE_TEXT + 3, "{} bytes", text.len());
            }
            assert!(chain[1].contains("\\u{1b}"), "escaped, not dropped");
            // The Debug form, as `?error` in a log line prints it, is bounded as well.
            let debug = format!("{error:?}");
            assert!(
                debug.len() <= 2 * MAX_FAILURE_TEXT,
                "{} bytes of Debug",
                debug.len()
            );
        }
        other => return Err(format!("expected Failed, got {other:?}").into()),
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forged_signals_neither_stall_the_instance_nor_change_the_appearance() -> TestResult {
    const FORGED: usize = 200;
    let bus = PrivateBus::start()?;
    let _portal = FakePortal::start(
        &bus,
        2,
        &[(APPEARANCE, "color-scheme", OwnedVariant::from(2_u32))],
    )
    .await?;
    let app = connect(&bus).await?;
    let request = ActivationRequest::activate_from_environment();
    let Claim::Primary(mut primary) =
        instance::claim(&app, &request, &ClaimOptions::default()).await?
    else {
        return Err("the first start did not become the instance".into());
    };
    // Held, never read while the signals come.
    let watch = AppearanceWatch::start(&app, PROMPTLY).await?;

    // Another program sends the instance forged portal signals, straight to its unique name.
    let evil = zbus::connection::Builder::address(bus.address())
        .build()
        .await?;
    let owner = zbus::fdo::DBusProxy::new(&evil)
        .await?
        .get_name_owner(APP_ID.try_into()?)
        .await?;
    for _ in 0..FORGED {
        let signal = zbus::message::Message::signal(
            PORTAL_PATH,
            "org.freedesktop.portal.Settings",
            "SettingChanged",
        )
        .destination(owner.as_str())
        .build(&(APPEARANCE, "color-scheme", Variant::from(1_u32)))?;
        evil.send(&signal).await?;
    }

    // The instance still answers a later start.
    let later = connect(&bus).await?;
    let options = ClaimOptions::default().with_forward_timeout(Duration::from_secs(2));
    let claim = instance::claim(&later, &request, &options).await?;
    assert!(matches!(claim, Claim::Forwarded), "{claim:?}");
    assert!(matches!(
        tokio::time::timeout(PROMPTLY, primary.next_event()).await?,
        Some(InstanceEvent::Request(_))
    ));
    // And the forged signals, not from the portal, changed nothing.
    assert_eq!(watch.current().color_scheme, ColorScheme::Light);
    Ok(())
}
