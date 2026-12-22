//! The freedesktop Secret Service (`org.freedesktop.secrets`, Secret Service API 0.2): where
//! my-cm keeps what must outlive the process and is not in its own vault, such as a Vault or
//! OpenBao token (ARCHITECTURE sections 4.5 and 6). GNOME Keyring, KWallet (5.97 and later),
//! KeePassXC and `oo7-daemon` serve it on the session bus.
//!
//! The smallest client the specification allows, written on zbus (the session bus connection
//! the crate already has), not a keyring library: `oo7`, the maintained Rust client, brings its
//! own Diffie-Hellman and AES stacks and a file-keyring path for Flatpak that the main process
//! does not need (decision 2026-12-22, ARCHITECTURE section 6).
//!
//! - **Session**: `OpenSession("plain")`. The specification requires every service to offer
//!   it; the secret crosses the bus unencrypted, which only programs of the same user can see
//!   (a bus monitor of the same user, out of scope as ARCHITECTURE section 10.4 says: such a
//!   program can read the keyring's files and the user's memory anyway).
//! - **Items** are found by attributes only ([`SecretKey`]): `xdg:schema` names the kind of
//!   secret (as libsecret does, so a keyring manager groups them), then the kind's own
//!   attributes. Attributes are stored unencrypted by every service: they hold names, never
//!   secrets. Labels are shown to the user in keyring managers.
//! - **Writes** go to the `default` collection (`ReadAlias("default")`), replacing an item with
//!   the same attributes (`CreateItem(replace = true)`). A locked collection or item is
//!   unlocked first; when the service needs the user's word it returns a prompt, which is shown
//!   (`Prompt("")`) and waited for (`Completed`), for at most [`PROMPT_TIMEOUT`].
//! - **Reads and deletes** search the attributes in every collection.
//! - **Bounds and text**: a secret read back is at most [`MAX_SECRET_BYTES`]; errors keep D-Bus's
//!   text only escaped and cut ([`DbusFailure`]); nothing here logs a secret or an attribute
//!   value.
//!
//! What it cannot do: wipe the bytes zbus serialised into a message buffer, or the reply buffer
//! a secret was read from; they are freed when the message is dropped, right after the call.
//! The secret itself is handed in and out only as wiped memory ([`Zeroizing`]).

use std::collections::HashMap;
use std::fmt;
use std::time::Duration;

use futures_util::StreamExt as _;
use zbus::proxy::CacheProperties;
use zbus::{OwnedObjectPath, OwnedVariant, Variant};
use zeroize::Zeroizing;

use crate::bus::{DbusFailure, SessionBus};

/// The bus name of the Secret Service.
pub const SERVICE_NAME: &str = "org.freedesktop.secrets";
/// Its object path.
const SERVICE_PATH: &str = "/org/freedesktop/secrets";
const SERVICE: &str = "org.freedesktop.Secret.Service";
const COLLECTION: &str = "org.freedesktop.Secret.Collection";
const ITEM: &str = "org.freedesktop.Secret.Item";
const PROMPT: &str = "org.freedesktop.Secret.Prompt";
/// The path the specification uses for "none" (no prompt, no collection).
const NONE: &str = "/";

/// How long a call to the service may take.
pub const CALL_TIMEOUT: Duration = Duration::from_secs(10);
/// How long a prompt may wait for the user (unlocking a keyring, approving an access).
pub const PROMPT_TIMEOUT: Duration = Duration::from_secs(300);
/// The largest secret read back, in bytes.
pub const MAX_SECRET_BYTES: usize = 64 * 1024;
/// The most items a search may find before it is refused.
const MAX_ITEMS: usize = 256;

/// The `xdg:schema` of a Vault or OpenBao token.
pub const VAULT_TOKEN_SCHEMA: &str = "io.github.dogusp.MyCm.VaultToken";

/// Which stored secret: its schema and attributes.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretKey {
    schema: &'static str,
    attributes: Vec<(&'static str, String)>,
}

impl SecretKey {
    /// The token of a Vault or OpenBao server, for one namespace. Attributes (stored
    /// unencrypted, as every attribute is): `xdg:schema` [`VAULT_TOKEN_SCHEMA`], `server` the
    /// server's address as `VAULT_ADDR` writes it, `namespace` the namespace or empty.
    #[must_use]
    pub fn vault_token(server: &str, namespace: Option<&str>) -> Self {
        Self {
            schema: VAULT_TOKEN_SCHEMA,
            attributes: vec![
                ("server", server.to_owned()),
                ("namespace", namespace.unwrap_or_default().to_owned()),
            ],
        }
    }

    /// The attributes as the service gets them, the schema first.
    fn to_map(&self) -> HashMap<&str, &str> {
        let mut map = HashMap::with_capacity(self.attributes.len() + 1);
        map.insert("xdg:schema", self.schema);
        for (name, value) in &self.attributes {
            map.insert(*name, value.as_str());
        }
        map
    }
}

impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The schema only: attribute values name servers, which logs do not need.
        f.debug_struct("SecretKey")
            .field("schema", &self.schema)
            .finish_non_exhaustive()
    }
}

/// Why the Secret Service could not do what was asked.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SecretServiceError {
    /// No program serves the Secret Service on this session bus.
    #[error(
        "no keyring answers on this desktop (the Secret Service): install or start GNOME Keyring, \
         KWallet or KeePassXC with its Secret Service integration"
    )]
    Unavailable,
    /// The service has no default collection to store into.
    #[error("the keyring has no default collection: create or choose one in the keyring manager")]
    NoDefaultCollection,
    /// The user dismissed the keyring's prompt.
    #[error("the keyring was not unlocked")]
    Dismissed,
    /// The keyring did not answer, or the prompt was not answered, in time.
    #[error("the keyring did not answer in time")]
    TimedOut,
    /// The service answered something the specification does not allow.
    #[error("the keyring answered something unexpected")]
    InvalidAnswer,
    /// The secret read back is larger than [`MAX_SECRET_BYTES`].
    #[error("the stored secret is larger than my-cm accepts")]
    TooLarge,
    /// The service refused the call.
    #[error("the keyring refused the request: {source}")]
    Failed {
        /// What D-Bus said, escaped and cut.
        #[source]
        source: DbusFailure,
    },
}

impl SecretServiceError {
    fn from_zbus(error: zbus::Error) -> Self {
        let name = match &error {
            zbus::Error::MethodError(name, _, _) => Some(name.as_str().to_owned()),
            zbus::Error::FDO(fdo) => Some(zbus::DBusError::name(&**fdo).as_str().to_owned()),
            _ => None,
        };
        match name.as_deref() {
            Some(
                "org.freedesktop.DBus.Error.ServiceUnknown"
                | "org.freedesktop.DBus.Error.NameHasNoOwner",
            ) => Self::Unavailable,
            Some("org.freedesktop.Secret.Error.NoSuchObject") => Self::NoDefaultCollection,
            _ => Self::Failed {
                source: DbusFailure::zbus(error),
            },
        }
    }
}

/// An open session with the Secret Service.
pub struct SecretService {
    connection: zbus::Connection,
    session: OwnedObjectPath,
    prompt_timeout: Duration,
}

impl fmt::Debug for SecretService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretService")
            .field("session", &self.session.as_str())
            .finish_non_exhaustive()
    }
}

/// A call with [`CALL_TIMEOUT`].
async fn timed<T>(call: impl Future<Output = zbus::Result<T>>) -> Result<T, SecretServiceError> {
    match tokio::time::timeout(CALL_TIMEOUT, call).await {
        Ok(result) => result.map_err(SecretServiceError::from_zbus),
        Err(_) => Err(SecretServiceError::TimedOut),
    }
}

/// Reads a reply's body as `T`, or the answer is invalid.
fn body<T>(reply: &zbus::message::Message) -> Result<T, SecretServiceError>
where
    T: for<'d> serde::Deserialize<'d> + zbus::zvariant::Type,
{
    reply
        .body()
        .deserialize::<T>()
        .map_err(|_| SecretServiceError::InvalidAnswer)
}

/// The `(oayays)` secret structure, with the value in wiped memory.
type WireSecret = (OwnedObjectPath, Vec<u8>, Vec<u8>, String);

impl SecretService {
    /// Opens a session with the service on `bus`.
    ///
    /// # Errors
    ///
    /// [`SecretServiceError::Unavailable`] when no program serves it; others as their names say.
    pub async fn open(bus: &SessionBus) -> Result<Self, SecretServiceError> {
        Self::open_with_prompt_timeout(bus, PROMPT_TIMEOUT).await
    }

    /// As [`open`](Self::open), waiting at most `prompt_timeout` for a prompt.
    ///
    /// # Errors
    ///
    /// As [`open`](Self::open).
    pub async fn open_with_prompt_timeout(
        bus: &SessionBus,
        prompt_timeout: Duration,
    ) -> Result<Self, SecretServiceError> {
        let connection = bus.connection().clone();
        let service = proxy(&connection, SERVICE_PATH, SERVICE).await?;
        let reply =
            timed(service.call_method("OpenSession", &("plain", Variant::from("")))).await?;
        let (_output, session): (OwnedVariant, OwnedObjectPath) = body(&reply)?;
        if session.as_str() == NONE {
            return Err(SecretServiceError::InvalidAnswer);
        }
        Ok(Self {
            connection,
            session,
            prompt_timeout,
        })
    }

    /// Stores `secret` under `key` in the default collection, replacing what was stored under
    /// the same key; `label` is what keyring managers show.
    ///
    /// # Errors
    ///
    /// [`SecretServiceError::NoDefaultCollection`], [`SecretServiceError::Dismissed`] when the
    /// user did not unlock the keyring; others as their names say.
    pub async fn store(
        &self,
        key: &SecretKey,
        label: &str,
        secret: &[u8],
    ) -> Result<(), SecretServiceError> {
        let service = proxy(&self.connection, SERVICE_PATH, SERVICE).await?;
        let reply = timed(service.call_method("ReadAlias", &("default",))).await?;
        let collection: OwnedObjectPath = body(&reply)?;
        if collection.as_str() == NONE {
            return Err(SecretServiceError::NoDefaultCollection);
        }
        self.unlock(std::slice::from_ref(&collection)).await?;
        let collection = proxy(&self.connection, collection.as_str(), COLLECTION).await?;
        let mut properties: HashMap<&str, Variant<'_>> = HashMap::new();
        properties.insert("org.freedesktop.Secret.Item.Label", Variant::from(label));
        properties.insert(
            "org.freedesktop.Secret.Item.Attributes",
            Variant::from(key.to_map()),
        );
        let wire = (
            self.session.as_ref(),
            Vec::<u8>::new(),
            Zeroizing::new(secret.to_vec()),
            "text/plain",
        );
        let reply = timed(collection.call_method(
            "CreateItem",
            &(
                properties,
                (wire.0, &wire.1, wire.2.as_slice(), wire.3),
                true,
            ),
        ))
        .await?;
        let (_item, prompt): (OwnedObjectPath, OwnedObjectPath) = body(&reply)?;
        self.prompt(&prompt).await
    }

    /// The secret stored under `key`, if any (the first found when several are).
    ///
    /// # Errors
    ///
    /// [`SecretServiceError::Dismissed`] when the user did not unlock it,
    /// [`SecretServiceError::TooLarge`]; others as their names say.
    pub async fn load(
        &self,
        key: &SecretKey,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, SecretServiceError> {
        let Some(item) = self.find(key).await?.into_iter().next() else {
            return Ok(None);
        };
        let item = proxy(&self.connection, item.as_str(), ITEM).await?;
        let reply = timed(item.call_method("GetSecret", &(self.session.as_ref(),))).await?;
        let (session, _parameters, value, _content_type): WireSecret = body(&reply)?;
        let value = Zeroizing::new(value);
        if session != self.session {
            return Err(SecretServiceError::InvalidAnswer);
        }
        if value.len() > MAX_SECRET_BYTES {
            return Err(SecretServiceError::TooLarge);
        }
        Ok(Some(value))
    }

    /// Deletes every secret stored under `key`; whether there was one.
    ///
    /// # Errors
    ///
    /// [`SecretServiceError::Dismissed`] when the user did not unlock it; others as their
    /// names say.
    pub async fn delete(&self, key: &SecretKey) -> Result<bool, SecretServiceError> {
        let items = self.find(key).await?;
        for item in &items {
            let proxy = proxy(&self.connection, item.as_str(), ITEM).await?;
            let reply = timed(proxy.call_method("Delete", &())).await?;
            let prompt: OwnedObjectPath = body(&reply)?;
            self.prompt(&prompt).await?;
        }
        Ok(!items.is_empty())
    }

    /// The items stored under `key`, unlocked.
    async fn find(&self, key: &SecretKey) -> Result<Vec<OwnedObjectPath>, SecretServiceError> {
        let service = proxy(&self.connection, SERVICE_PATH, SERVICE).await?;
        let reply = timed(service.call_method("SearchItems", &(key.to_map(),))).await?;
        let (mut unlocked, locked): (Vec<OwnedObjectPath>, Vec<OwnedObjectPath>) = body(&reply)?;
        if unlocked.len().saturating_add(locked.len()) > MAX_ITEMS {
            return Err(SecretServiceError::InvalidAnswer);
        }
        if !locked.is_empty() {
            self.unlock(&locked).await?;
            unlocked.extend(locked);
        }
        Ok(unlocked)
    }

    /// Unlocks `objects`, prompting the user if the service asks to.
    async fn unlock(&self, objects: &[OwnedObjectPath]) -> Result<(), SecretServiceError> {
        let service = proxy(&self.connection, SERVICE_PATH, SERVICE).await?;
        let paths: Vec<&OwnedObjectPath> = objects.iter().collect();
        let reply = timed(service.call_method("Unlock", &(paths,))).await?;
        let (_unlocked, prompt): (Vec<OwnedObjectPath>, OwnedObjectPath) = body(&reply)?;
        self.prompt(&prompt).await
    }

    /// Shows a prompt the service returned and waits for its `Completed` signal; nothing to do
    /// for the path `/`.
    async fn prompt(&self, prompt: &OwnedObjectPath) -> Result<(), SecretServiceError> {
        if prompt.as_str() == NONE {
            return Ok(());
        }
        let proxy = proxy(&self.connection, prompt.as_str(), PROMPT).await?;
        // Subscribed before the prompt is shown, so its answer cannot be missed.
        let mut completed = timed(proxy.receive_signal("Completed")).await?;
        timed(proxy.call_method("Prompt", &("",))).await?;
        let signal = match tokio::time::timeout(self.prompt_timeout, completed.next()).await {
            Ok(Some(signal)) => signal,
            Ok(None) => return Err(SecretServiceError::InvalidAnswer),
            Err(_) => {
                // Withdraw the prompt the user did not answer.
                let _ = tokio::time::timeout(CALL_TIMEOUT, proxy.call_method("Dismiss", &())).await;
                return Err(SecretServiceError::TimedOut);
            }
        };
        let (dismissed, _result): (bool, OwnedVariant) = body(&signal)?;
        if dismissed {
            Err(SecretServiceError::Dismissed)
        } else {
            Ok(())
        }
    }
}

impl Drop for SecretService {
    fn drop(&mut self) {
        // Closing the session is a courtesy (the service closes it when the connection goes);
        // a drop cannot wait for it, so it is sent without a reply on the runtime, if any.
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let connection = self.connection.clone();
            let session = self.session.clone();
            handle.spawn(async move {
                if let Ok(proxy) = proxy(
                    &connection,
                    session.as_str(),
                    "org.freedesktop.Secret.Session",
                )
                .await
                {
                    let _ =
                        tokio::time::timeout(CALL_TIMEOUT, proxy.call_method("Close", &())).await;
                }
            });
        }
    }
}

/// A proxy without the property cache.
async fn proxy(
    connection: &zbus::Connection,
    path: &str,
    interface: &'static str,
) -> Result<zbus::Proxy<'static>, SecretServiceError> {
    let path = zbus::ObjectPath::try_from(path.to_owned())
        .map_err(|_| SecretServiceError::InvalidAnswer)?;
    timed(
        zbus::proxy::Builder::<zbus::Proxy<'static>>::new(connection)
            .destination(SERVICE_NAME)
            .path(path)
            .interface(interface)
            .cache_properties(CacheProperties::No)
            .build(),
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_vault_token_key_names_its_schema_and_server() {
        let key = SecretKey::vault_token("https://vault.example:8200", Some("team"));
        let map = key.to_map();
        assert_eq!(map.get("xdg:schema"), Some(&VAULT_TOKEN_SCHEMA));
        assert_eq!(map.get("server"), Some(&"https://vault.example:8200"));
        assert_eq!(map.get("namespace"), Some(&"team"));
        let root = SecretKey::vault_token("https://vault.example:8200", None);
        assert_eq!(root.to_map().get("namespace"), Some(&""));
        assert_ne!(key, root);
        // The server's address stays out of logs.
        assert!(!format!("{key:?}").contains("vault.example"));
    }
}
