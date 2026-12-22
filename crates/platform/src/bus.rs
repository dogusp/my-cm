//! The connection to the user's D-Bus session bus.

use std::fmt;
use std::time::Duration;

/// Where the session bus is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BusAddress {
    /// The user's session bus, as the environment says: `DBUS_SESSION_BUS_ADDRESS`, or
    /// `$XDG_RUNTIME_DIR/bus` where that is not set. What the application uses.
    Session,
    /// A bus at this D-Bus address (for example `unix:path=/run/user/1000/bus`). Tests use it
    /// for a private bus, so that they never touch the desktop's own.
    Address(String),
}

impl BusAddress {
    /// The D-Bus address this names, as a text another process can connect to (the portal
    /// helper gets it this way, with an empty environment): `DBUS_SESSION_BUS_ADDRESS` when it
    /// is set and not empty, otherwise `unix:path=` and `$XDG_RUNTIME_DIR/bus` (or
    /// `/run/user/<uid>/bus`), as zbus and libdbus look for the session bus. `None` when the
    /// variable is not UTF-8.
    ///
    /// It reads the environment and never writes it.
    #[must_use]
    pub fn resolve(&self) -> Option<String> {
        match self {
            Self::Address(address) => Some(address.clone()),
            Self::Session => match std::env::var("DBUS_SESSION_BUS_ADDRESS") {
                Ok(address) if !address.is_empty() => Some(address),
                Ok(_) | Err(std::env::VarError::NotPresent) => {
                    let runtime_dir = match std::env::var("XDG_RUNTIME_DIR") {
                        Ok(dir) if !dir.is_empty() => dir,
                        Ok(_) | Err(std::env::VarError::NotPresent) => {
                            format!("/run/user/{}", rustix::process::geteuid().as_raw())
                        }
                        Err(std::env::VarError::NotUnicode(_)) => return None,
                    };
                    Some(format!(
                        "unix:path={}",
                        escape_address_value(&format!("{runtime_dir}/bus"))
                    ))
                }
                Err(std::env::VarError::NotUnicode(_)) => None,
            },
        }
    }
}

/// A value for a D-Bus address: the bytes the specification lets stand as they are
/// (`[-0-9A-Za-z_/.\*]`), every other byte as `%XX`.
fn escape_address_value(value: &str) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'/' | b'.' | b'\\' | b'*')
        {
            out.push(char::from(byte));
        } else {
            let _ = write!(out, "%{byte:02x}");
        }
    }
    out
}

/// The user's session bus, connected.
///
/// Cheap to clone; every clone is the same connection. The connection stays open while any
/// clone, or a [`Primary`](crate::instance::Primary) made from it, is alive.
#[derive(Debug, Clone)]
pub struct SessionBus {
    connection: zbus::Connection,
}

/// How long connecting to the session bus may take before my-cm goes on without it.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Why there is no session bus.
///
/// Without one my-cm runs alone: no single instance, the default look. The `Display` text says
/// so in plain words; the source chain has the technical details for the log.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum BusError {
    /// There is no session bus to connect to, or it refused the connection.
    #[error(
        "there is no D-Bus session bus, so my-cm cannot tell another my-cm that it started and \
         cannot read the desktop's light or dark setting"
    )]
    Unavailable {
        /// What D-Bus said.
        #[source]
        source: DbusFailure,
    },
    /// The session bus did not finish the connection in time.
    #[error(
        "the D-Bus session bus did not answer within {} ms, so my-cm runs without it",
        waited.as_millis()
    )]
    TimedOut {
        /// How long my-cm waited.
        waited: Duration,
    },
}

/// A failure reported by D-Bus or by the program at the other end, for the log.
///
/// Its text is technical; the errors that carry it say what it means for the user. The text
/// may come from another program (the owner of a name, a portal), so it is only ever shown
/// escaped and cut: control, format and separator characters are written as `\u{…}` and the
/// text stops after [`MAX_FAILURE_TEXT`] bytes. For the same reason the original error is kept
/// inside but not handed out as an [`std::error::Error::source`]. Its `Debug` form is the
/// same escaped, cut text, so `{:?}` in a log line is bounded too.
pub struct DbusFailure(Failure);

impl fmt::Debug for DbusFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("DbusFailure")
            .field(&format_args!("{self}"))
            .finish()
    }
}

/// The most bytes of a [`DbusFailure`]'s text that are shown.
pub const MAX_FAILURE_TEXT: usize = 512;

/// What a [`DbusFailure`] holds: the error of zbus, or of ashpd for the portals.
#[derive(Debug)]
enum Failure {
    Zbus(zbus::Error),
    Portal(ashpd::Error),
}

impl DbusFailure {
    pub(crate) fn zbus(error: zbus::Error) -> Self {
        Self(Failure::Zbus(error))
    }

    pub(crate) fn portal(error: ashpd::Error) -> Self {
        Self(Failure::Portal(error))
    }
}

impl fmt::Display for DbusFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match &self.0 {
            Failure::Zbus(error) => error.to_string(),
            Failure::Portal(error) => error.to_string(),
        };
        f.write_str(&crate::text::escape(&text, MAX_FAILURE_TEXT))
    }
}

impl std::error::Error for DbusFailure {}

impl SessionBus {
    /// Connects to the session bus, waiting at most [`DEFAULT_CONNECT_TIMEOUT`].
    ///
    /// # Errors
    ///
    /// [`BusError`] when there is no session bus or it does not answer in time; my-cm then runs
    /// without one.
    pub async fn connect(address: &BusAddress) -> Result<Self, BusError> {
        Self::connect_with_timeout(address, DEFAULT_CONNECT_TIMEOUT).await
    }

    /// Connects to the session bus, waiting at most `timeout`.
    ///
    /// # Errors
    ///
    /// As [`SessionBus::connect`].
    pub async fn connect_with_timeout(
        address: &BusAddress,
        timeout: Duration,
    ) -> Result<Self, BusError> {
        let builder = match address {
            BusAddress::Session => zbus::connection::Builder::session(),
            BusAddress::Address(address) => zbus::connection::Builder::address(address.as_str()),
        };
        match tokio::time::timeout(timeout, builder.build()).await {
            Ok(Ok(connection)) => Ok(Self { connection }),
            Ok(Err(source)) => Err(BusError::Unavailable {
                source: DbusFailure::zbus(source),
            }),
            Err(_elapsed) => Err(BusError::TimedOut { waited: timeout }),
        }
    }

    /// The zbus connection, for the other modules of this crate.
    #[must_use]
    pub(crate) fn connection(&self) -> &zbus::Connection {
        &self.connection
    }
}

/// A connection the program already has (or a test made) becomes the session bus of this
/// crate. The connection must be to a message bus, not peer to peer.
impl From<zbus::Connection> for SessionBus {
    fn from(connection: zbus::Connection) -> Self {
        Self { connection }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_given_address_is_passed_on_as_it_is() {
        let address = "unix:path=/run/user/1000/bus,guid=0123";
        assert_eq!(
            BusAddress::Address(address.to_owned()).resolve().as_deref(),
            Some(address)
        );
    }

    #[test]
    fn address_values_escape_what_the_specification_does_not_allow()
    -> Result<(), Box<dyn std::error::Error>> {
        assert_eq!(
            escape_address_value("/run/user/1000/bus"),
            "/run/user/1000/bus"
        );
        assert_eq!(
            escape_address_value("/tmp/a b,c=d;e"),
            "/tmp/a%20b%2cc%3dd%3be"
        );
        assert_eq!(escape_address_value("/tmp/é"), "/tmp/%c3%a9");
        // What it writes parses back to the same path.
        let address = format!("unix:path={}", escape_address_value("/tmp/a b,c=d;e"));
        let parsed: zbus::Address = address.parse()?;
        let zbus::address::transport::Transport::Unix(unix) = parsed.transport() else {
            return Err("not a Unix address".into());
        };
        let zbus::address::transport::UnixSocket::File(path) = unix.path() else {
            return Err("not a socket file".into());
        };
        assert_eq!(path, std::path::Path::new("/tmp/a b,c=d;e"));
        Ok(())
    }
}
