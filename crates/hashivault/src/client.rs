//! The client: one connection to one Vault or OpenBao server, and the settings it was made with.

use tokio::io::{AsyncRead, AsyncWrite};

use crate::address::{Namespace, VaultAddress};
use crate::error::{Error, ServerErrorKind};
use crate::json::{self, ErrorBody, ParseError};
use crate::text::ServerText;
use crate::tls::Trust;
use crate::transport::{Answer, Call, Timeouts, Transport};

/// Where and how to reach a server.
#[derive(Debug, Clone)]
pub struct ClientConfig {
    /// The server's address.
    pub address: VaultAddress,
    /// The namespace every request is made in (Vault Enterprise, OpenBao), if any.
    pub namespace: Option<Namespace>,
    /// The authorities the server's certificate must chain to (unused for `http://` addresses,
    /// which only reach this computer).
    pub trust: Trust,
    /// How long to wait.
    pub timeouts: Timeouts,
}

/// One HTTP/1.1 connection to a server, over a stream the caller connected.
///
/// The requests are methods in the modules that define them: KV ([`Client::kv_read`],
/// [`Client::kv_metadata`], [`Client::kv_list`]), SSH signing ([`Client::ssh_sign`],
/// [`Client::ssh_ca_public_key`]), sign-in and tokens ([`Client::sign_in_token`],
/// [`Client::sign_in_userpass`], [`Client::sign_in_ldap`], [`Client::lookup_self`],
/// [`Client::renew_self`], [`Client::revoke_self`]) and OIDC ([`Client::oidc_begin`],
/// [`Client::oidc_complete`]). Requests on one client are made one after another; dropping the
/// client closes the connection.
pub struct Client {
    config: ClientConfig,
    transport: Transport,
}

impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Client")
            .field("address", &self.config.address)
            .field("namespace", &self.config.namespace)
            .finish_non_exhaustive()
    }
}

impl Client {
    /// Starts a client on `stream`, a connection to the server of `config.address` that the
    /// caller made (in my-cm, the socket the broker opened). The caller connects to
    /// [`VaultAddress::connect_target`](crate::VaultAddress::connect_target) and nothing else:
    /// in particular it never hands `localhost` to the system resolver, which may ask DNS, and
    /// for a plain `http://` address would send the token to whoever answered. For an `https`
    /// address the TLS handshake runs first, verifying the server's certificate for the
    /// address's host name against `config.trust`.
    ///
    /// # Errors
    /// [`Error::Tls`], [`Error::Timeout`] or [`Error::Connection`].
    pub async fn connect<S>(config: ClientConfig, stream: S) -> Result<Self, Error>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let transport =
            Transport::open(&config.address, &config.trust, config.timeouts, stream).await?;
        Ok(Self { config, transport })
    }

    /// The server's address.
    #[must_use]
    pub fn address(&self) -> &VaultAddress {
        &self.config.address
    }

    pub(crate) async fn send(&mut self, call: Call<'_>) -> Result<Answer, Error> {
        self.transport
            .send(&self.config.address, self.config.namespace.as_ref(), call)
            .await
    }
}

impl ParseError {
    pub(crate) fn into_error(self) -> Error {
        match self {
            Self::TooDeep => Error::TooDeep,
            Self::Malformed(malformed) => Error::Malformed(malformed),
        }
    }
}

impl From<ParseError> for Error {
    fn from(error: ParseError) -> Self {
        error.into_error()
    }
}

/// Turns a status that is not a success into [`Error::Server`], with Vault's messages escaped
/// and bounded. A body that is not Vault's error JSON gives no messages, never its content.
pub(crate) fn check_status(status: u16, body: &[u8]) -> Result<(), Error> {
    if (200..300).contains(&status) {
        return Ok(());
    }
    let messages = json::parse::<ErrorBody<'_>>(body, "an error")
        .map(|parsed| ServerText::from_messages(parsed.errors.iter().map(|m| m.as_ref())))
        .unwrap_or_default();
    Err(Error::Server {
        kind: ServerErrorKind::from_status(status),
        status,
        messages,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_bodies_give_bounded_messages_only() {
        let error = check_status(400, br#"{"errors":["invalid \u001b[2J role"]}"#).unwrap_err();
        let Error::Server { messages, kind, .. } = &error else {
            panic!("{error:?}")
        };
        assert_eq!(*kind, ServerErrorKind::BadRequest);
        assert_eq!(messages.messages(), ["invalid \\u{1b}[2J role"]);
        let error = check_status(502, b"<html>proxy said hunter2</html>").unwrap_err();
        assert!(!error.to_string().contains("hunter2"));
        assert!(check_status(204, b"").is_ok());
    }
}
