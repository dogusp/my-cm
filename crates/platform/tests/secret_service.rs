//! The Secret Service client against a fake Secret Service on a private bus: storing, reading,
//! replacing and deleting a token; locked keyrings, prompts accepted, dismissed and never
//! answered; a keyring without a default collection; no keyring at all; and answers the
//! specification does not allow.

mod common;

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use common::{PrivateBus, TestResult};
use my_cm_platform::secret_service::{
    SERVICE_NAME, SecretKey, SecretService, SecretServiceError, VAULT_TOKEN_SCHEMA,
};
use my_cm_platform::{BusAddress, SessionBus};
use zbus::{OwnedObjectPath, OwnedVariant, Variant};

const COLLECTION_PATH: &str = "/org/freedesktop/secrets/collection/login";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PromptAnswer {
    Accept,
    Dismiss,
    Never,
}

#[derive(Debug, Clone)]
struct Item {
    path: String,
    label: String,
    attributes: HashMap<String, String>,
    secret: Vec<u8>,
    content_type: String,
}

#[derive(Debug)]
struct State {
    items: Vec<Item>,
    next: u32,
    locked: bool,
    default_alias: bool,
    prompt: PromptAnswer,
    prompts_shown: u32,
    algorithms: Vec<String>,
    /// The session the fake names in its secrets; empty: the caller's.
    answer_session: Option<String>,
    /// Bytes added to every secret read back.
    pad_secret: usize,
}

type Shared = Arc<Mutex<State>>;

fn lock(state: &Shared) -> std::sync::MutexGuard<'_, State> {
    state.lock().unwrap_or_else(PoisonError::into_inner)
}

fn path(text: &str) -> zbus::fdo::Result<OwnedObjectPath> {
    OwnedObjectPath::try_from(text.to_owned()).map_err(|e| zbus::fdo::Error::Failed(e.to_string()))
}

fn locked_error() -> zbus::fdo::Error {
    zbus::fdo::Error::AccessDenied("org.freedesktop.Secret.Error.IsLocked".to_owned())
}

struct FakeService(Shared);

#[zbus::interface(name = "org.freedesktop.Secret.Service")]
impl FakeService {
    async fn open_session(
        &self,
        algorithm: &str,
        _input: OwnedVariant,
        #[zbus(object_server)] server: &zbus::ObjectServer,
    ) -> zbus::fdo::Result<(OwnedVariant, OwnedObjectPath)> {
        let number = {
            let mut state = lock(&self.0);
            state.algorithms.push(algorithm.to_owned());
            state.next += 1;
            state.next
        };
        if algorithm != "plain" {
            return Err(zbus::fdo::Error::NotSupported(algorithm.to_owned()));
        }
        let session = format!("/org/freedesktop/secrets/session/s{number}");
        server
            .at(session.as_str(), FakeSession)
            .await
            .map_err(|e| zbus::fdo::Error::Failed(e.to_string()))?;
        let output = OwnedVariant::try_from(Variant::from(""))
            .map_err(|e| zbus::fdo::Error::Failed(e.to_string()))?;
        Ok((output, path(&session)?))
    }

    fn search_items(
        &self,
        attributes: HashMap<String, String>,
    ) -> zbus::fdo::Result<(Vec<OwnedObjectPath>, Vec<OwnedObjectPath>)> {
        let state = lock(&self.0);
        let found: Vec<OwnedObjectPath> = state
            .items
            .iter()
            .filter(|item| {
                attributes
                    .iter()
                    .all(|(name, value)| item.attributes.get(name) == Some(value))
            })
            .filter_map(|item| path(&item.path).ok())
            .collect();
        Ok(if state.locked {
            (Vec::new(), found)
        } else {
            (found, Vec::new())
        })
    }

    async fn unlock(
        &self,
        objects: Vec<OwnedObjectPath>,
        #[zbus(object_server)] server: &zbus::ObjectServer,
    ) -> zbus::fdo::Result<(Vec<OwnedObjectPath>, OwnedObjectPath)> {
        let number = {
            let mut state = lock(&self.0);
            if !state.locked {
                return Ok((objects, path("/")?));
            }
            state.next += 1;
            state.next
        };
        let prompt = format!("/org/freedesktop/secrets/prompt/p{number}");
        server
            .at(
                prompt.as_str(),
                FakePrompt(Arc::clone(&self.0), prompt.clone()),
            )
            .await
            .map_err(|e| zbus::fdo::Error::Failed(e.to_string()))?;
        Ok((Vec::new(), path(&prompt)?))
    }

    fn read_alias(&self, name: &str) -> zbus::fdo::Result<OwnedObjectPath> {
        let state = lock(&self.0);
        if name == "default" && state.default_alias {
            path(COLLECTION_PATH)
        } else {
            path("/")
        }
    }
}

struct FakeSession;

#[zbus::interface(name = "org.freedesktop.Secret.Session")]
impl FakeSession {
    fn close(&self) {}
}

struct FakePrompt(Shared, String);

#[zbus::interface(name = "org.freedesktop.Secret.Prompt")]
impl FakePrompt {
    fn prompt(&self, _window_id: &str, #[zbus(connection)] connection: &zbus::Connection) {
        let answer = {
            let mut state = lock(&self.0);
            state.prompts_shown += 1;
            state.prompt
        };
        if answer == PromptAnswer::Never {
            return;
        }
        let state = Arc::clone(&self.0);
        let connection = connection.clone();
        let prompt = self.1.clone();
        tokio::spawn(async move {
            // After the method's reply, as a real prompt answers after the user did.
            tokio::time::sleep(Duration::from_millis(30)).await;
            let dismissed = answer == PromptAnswer::Dismiss;
            if !dismissed {
                lock(&state).locked = false;
            }
            let _ = connection
                .emit_signal(
                    None::<&str>,
                    prompt.as_str(),
                    "org.freedesktop.Secret.Prompt",
                    "Completed",
                    &(dismissed, Variant::from("")),
                )
                .await;
        });
    }

    fn dismiss(&self) {}
}

struct FakeCollection(Shared);

type WireSecret = (OwnedObjectPath, Vec<u8>, Vec<u8>, String);

#[zbus::interface(name = "org.freedesktop.Secret.Collection")]
impl FakeCollection {
    async fn create_item(
        &self,
        properties: HashMap<String, OwnedVariant>,
        secret: WireSecret,
        replace: bool,
        #[zbus(object_server)] server: &zbus::ObjectServer,
    ) -> zbus::fdo::Result<(OwnedObjectPath, OwnedObjectPath)> {
        let label = properties
            .get("org.freedesktop.Secret.Item.Label")
            .and_then(|v| String::try_from(v.clone()).ok())
            .unwrap_or_default();
        let attributes = properties
            .get("org.freedesktop.Secret.Item.Attributes")
            .and_then(|v| HashMap::<String, String>::try_from(v.clone()).ok())
            .ok_or_else(|| zbus::fdo::Error::InvalidArgs("attributes".to_owned()))?;
        let item_path = {
            let mut state = lock(&self.0);
            if state.locked {
                return Err(locked_error());
            }
            if replace {
                state.items.retain(|item| item.attributes != attributes);
            }
            state.next += 1;
            let item_path = format!("{COLLECTION_PATH}/i{}", state.next);
            state.items.push(Item {
                path: item_path.clone(),
                label,
                attributes,
                secret: secret.2,
                content_type: secret.3,
            });
            item_path
        };
        server
            .at(
                item_path.as_str(),
                FakeItem(Arc::clone(&self.0), item_path.clone()),
            )
            .await
            .map_err(|e| zbus::fdo::Error::Failed(e.to_string()))?;
        Ok((path(&item_path)?, path("/")?))
    }
}

struct FakeItem(Shared, String);

#[zbus::interface(name = "org.freedesktop.Secret.Item")]
impl FakeItem {
    fn get_secret(&self, session: OwnedObjectPath) -> zbus::fdo::Result<WireSecret> {
        let state = lock(&self.0);
        if state.locked {
            return Err(locked_error());
        }
        let item = state
            .items
            .iter()
            .find(|item| item.path == self.1)
            .ok_or_else(|| zbus::fdo::Error::UnknownObject(self.1.clone()))?;
        let mut secret = item.secret.clone();
        secret.extend(std::iter::repeat_n(b'x', state.pad_secret));
        let session = match &state.answer_session {
            Some(other) => path(other)?,
            None => session,
        };
        Ok((session, Vec::new(), secret, item.content_type.clone()))
    }

    fn delete(&self) -> zbus::fdo::Result<OwnedObjectPath> {
        let mut state = lock(&self.0);
        if state.locked {
            return Err(locked_error());
        }
        state.items.retain(|item| item.path != self.1);
        path("/")
    }
}

/// A fake Secret Service on its own connection to `bus`.
async fn fake_service(
    bus: &PrivateBus,
) -> Result<(zbus::Connection, Shared), Box<dyn std::error::Error>> {
    let state = Arc::new(Mutex::new(State {
        items: Vec::new(),
        next: 0,
        locked: false,
        default_alias: true,
        prompt: PromptAnswer::Accept,
        prompts_shown: 0,
        algorithms: Vec::new(),
        answer_session: None,
        pad_secret: 0,
    }));
    let connection = zbus::connection::Builder::address(bus.address())
        .serve_at("/org/freedesktop/secrets", FakeService(Arc::clone(&state)))
        .serve_at(COLLECTION_PATH, FakeCollection(Arc::clone(&state)))
        .name(SERVICE_NAME)
        .build()
        .await?;
    Ok((connection, state))
}

async fn client_bus(bus: &PrivateBus) -> Result<SessionBus, Box<dyn std::error::Error>> {
    Ok(SessionBus::connect(&BusAddress::Address(bus.address().to_owned())).await?)
}

fn key() -> SecretKey {
    SecretKey::vault_token("https://vault.example:8200", Some("team"))
}

#[tokio::test]
async fn a_token_is_stored_read_replaced_and_deleted() -> TestResult {
    let bus = PrivateBus::start()?;
    let (_service, state) = fake_service(&bus).await?;
    let secrets = SecretService::open(&client_bus(&bus).await?).await?;

    assert!(secrets.load(&key()).await?.is_none());
    secrets.store(&key(), "Vault token", b"hvs.first").await?;
    assert_eq!(
        secrets.load(&key()).await?.as_deref().map(Vec::as_slice),
        Some(&b"hvs.first"[..])
    );
    {
        let state = lock(&state);
        assert_eq!(state.algorithms, ["plain"]);
        assert_eq!(state.items.len(), 1);
        let item = &state.items[0];
        assert_eq!(item.label, "Vault token");
        assert_eq!(item.content_type, "text/plain");
        let mut attributes: Vec<(&str, &str)> = item
            .attributes
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        attributes.sort_unstable();
        assert_eq!(
            attributes,
            [
                ("namespace", "team"),
                ("server", "https://vault.example:8200"),
                ("xdg:schema", VAULT_TOKEN_SCHEMA),
            ]
        );
    }

    // The same key replaces; another key is another item.
    secrets.store(&key(), "Vault token", b"hvs.second").await?;
    let other = SecretKey::vault_token("https://vault.example:8200", None);
    secrets.store(&other, "Vault token", b"hvs.root").await?;
    assert_eq!(lock(&state).items.len(), 2);
    assert_eq!(
        secrets.load(&key()).await?.as_deref().map(Vec::as_slice),
        Some(&b"hvs.second"[..])
    );

    assert!(secrets.delete(&key()).await?);
    assert!(!secrets.delete(&key()).await?);
    assert!(secrets.load(&key()).await?.is_none());
    assert_eq!(
        secrets.load(&other).await?.as_deref().map(Vec::as_slice),
        Some(&b"hvs.root"[..])
    );
    Ok(())
}

#[tokio::test]
async fn a_locked_keyring_is_unlocked_through_its_prompt() -> TestResult {
    let bus = PrivateBus::start()?;
    let (_service, state) = fake_service(&bus).await?;
    let secrets = SecretService::open(&client_bus(&bus).await?).await?;
    lock(&state).locked = true;
    secrets.store(&key(), "Vault token", b"hvs.token").await?;
    assert_eq!(lock(&state).prompts_shown, 1);

    // Locked again: reading prompts again, and a dismissed prompt is the user's no.
    {
        let mut state = lock(&state);
        state.locked = true;
        state.prompt = PromptAnswer::Dismiss;
    }
    assert!(matches!(
        secrets.load(&key()).await,
        Err(SecretServiceError::Dismissed)
    ));
    assert!(matches!(
        secrets.delete(&key()).await,
        Err(SecretServiceError::Dismissed)
    ));
    assert!(matches!(
        secrets.store(&key(), "Vault token", b"x").await,
        Err(SecretServiceError::Dismissed)
    ));
    lock(&state).prompt = PromptAnswer::Accept;
    assert_eq!(
        secrets.load(&key()).await?.as_deref().map(Vec::as_slice),
        Some(&b"hvs.token"[..])
    );
    Ok(())
}

#[tokio::test]
async fn a_prompt_nobody_answers_times_out() -> TestResult {
    let bus = PrivateBus::start()?;
    let (_service, state) = fake_service(&bus).await?;
    let secrets = SecretService::open_with_prompt_timeout(
        &client_bus(&bus).await?,
        Duration::from_millis(300),
    )
    .await?;
    {
        let mut state = lock(&state);
        state.locked = true;
        state.prompt = PromptAnswer::Never;
    }
    assert!(matches!(
        secrets.store(&key(), "Vault token", b"x").await,
        Err(SecretServiceError::TimedOut)
    ));
    Ok(())
}

#[tokio::test]
async fn a_keyring_without_a_default_collection_is_named() -> TestResult {
    let bus = PrivateBus::start()?;
    let (_service, state) = fake_service(&bus).await?;
    lock(&state).default_alias = false;
    let secrets = SecretService::open(&client_bus(&bus).await?).await?;
    assert!(matches!(
        secrets.store(&key(), "Vault token", b"x").await,
        Err(SecretServiceError::NoDefaultCollection)
    ));
    Ok(())
}

#[tokio::test]
async fn without_a_keyring_the_error_says_so() -> TestResult {
    let bus = PrivateBus::start()?;
    let error = SecretService::open(&client_bus(&bus).await?).await.err();
    assert!(
        matches!(error, Some(SecretServiceError::Unavailable)),
        "{error:?}"
    );
    Ok(())
}

#[tokio::test]
async fn answers_the_specification_does_not_allow_are_refused() -> TestResult {
    let bus = PrivateBus::start()?;
    let (_service, state) = fake_service(&bus).await?;
    let secrets = SecretService::open(&client_bus(&bus).await?).await?;
    secrets.store(&key(), "Vault token", b"hvs.token").await?;

    // A secret larger than any token, and one in another session's name.
    lock(&state).pad_secret = my_cm_platform::secret_service::MAX_SECRET_BYTES;
    assert!(matches!(
        secrets.load(&key()).await,
        Err(SecretServiceError::TooLarge)
    ));
    {
        let mut state = lock(&state);
        state.pad_secret = 0;
        state.answer_session = Some("/org/freedesktop/secrets/session/other".to_owned());
    }
    assert!(matches!(
        secrets.load(&key()).await,
        Err(SecretServiceError::InvalidAnswer)
    ));
    // Errors never carry the secret.
    let text = format!(
        "{:?} {}",
        secrets.load(&key()).await.err(),
        SecretServiceError::InvalidAnswer
    );
    assert!(!text.contains("hvs.token"));
    Ok(())
}
