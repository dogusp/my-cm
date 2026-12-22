//! HTTP/1.1 over one connected stream, with TLS when the address says `https`.
//!
//! The stream is whatever the caller connected: in my-cm the socket the broker opened and handed
//! to the vault-client helper (ARCHITECTURE section 2.3); in the tests a socket of their own or
//! an in-memory pipe. Nothing here resolves a name or opens a connection.
//!
//! Every request carries `X-Vault-Request: true` (Vault Agent and proxies require it against
//! request forgery), the namespace when there is one, and the token only in `X-Vault-Token`,
//! marked sensitive. Bounds: [`MAX_RESPONSE_BYTES`] per answer (a `Content-Length` above it is
//! refused before the body is read), [`MAX_HEADER_BYTES`] of headers, a timeout around the
//! handshake and one around each request with its whole answer. Redirects are followed at most
//! [`MAX_REDIRECTS`] times and only to the same scheme, host and port and under the address's
//! API root (`/v1`, after its prefix), with the same method and body (307 and 308, which is what
//! Vault's standby nodes send); a target with a dot segment, encoded or not, is refused.

use std::time::Duration;

use bytes::Bytes;
use http::header::{ACCEPT, CONTENT_LENGTH, CONTENT_TYPE, HOST, LOCATION, USER_AGENT};
use http::{HeaderValue, Method, Request, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use rustls_pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncWrite};
use zeroize::Zeroizing;

use crate::address::{
    ApiPath, Host, Namespace, Scheme, VaultAddress, split_host_port, split_scheme,
};
use crate::error::{Error, Stage, TlsError};
use crate::secret::{SecretBuffer, SecretChunk, VaultToken};
use crate::text::ServerText;
use crate::tls::Trust;

/// The largest answer read, in bytes. A KV secret's fields, a list of thousands of names and a
/// signed certificate all fit many times over.
pub const MAX_RESPONSE_BYTES: usize = 1 << 20;
/// The most bytes of response headers hyper buffers.
pub const MAX_HEADER_BYTES: usize = 64 * 1024;
/// The most redirects followed for one request.
pub const MAX_REDIRECTS: usize = 3;
/// The longest redirect target accepted, in bytes.
const MAX_LOCATION_LEN: usize = 8192;

/// How long to wait.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timeouts {
    /// The TLS handshake (default 15 s, as the broker's connect).
    pub handshake: Duration,
    /// One request and its whole answer, redirects included (default 30 s).
    pub request: Duration,
}

impl Default for Timeouts {
    fn default() -> Self {
        Self {
            handshake: Duration::from_secs(15),
            request: Duration::from_secs(30),
        }
    }
}

/// One HTTP/1.1 connection: the sending half; the connection itself runs in a task that ends
/// when this is dropped.
pub(crate) struct Transport {
    sender: http1::SendRequest<Full<SecretChunk>>,
    driver: tokio::task::JoinHandle<()>,
    timeouts: Timeouts,
}

impl Drop for Transport {
    fn drop(&mut self) {
        self.driver.abort();
    }
}

/// A request before it is sent.
pub(crate) struct Call<'a> {
    pub(crate) method: Method,
    pub(crate) path: ApiPath,
    pub(crate) token: Option<&'a VaultToken>,
    pub(crate) body: Option<Body>,
}

/// A request body and its media type.
pub(crate) struct Body {
    pub(crate) bytes: SecretChunk,
    pub(crate) content_type: &'static str,
}

impl Body {
    pub(crate) fn json(bytes: Zeroizing<Vec<u8>>) -> Self {
        Self {
            bytes: SecretChunk::new(bytes),
            content_type: "application/json",
        }
    }
}

/// An answer: its status and its body in wiped memory.
pub(crate) struct Answer {
    pub(crate) status: u16,
    pub(crate) body: Zeroizing<Vec<u8>>,
}

impl Transport {
    /// Starts HTTP/1.1 on `stream`, after a TLS handshake for `https` addresses.
    pub(crate) async fn open<S>(
        address: &VaultAddress,
        trust: &Trust,
        timeouts: Timeouts,
        stream: S,
    ) -> Result<Self, Error>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        match address.scheme() {
            Scheme::Http => Self::handshake_http(TokioIo::new(stream), timeouts).await,
            Scheme::Https => {
                let config = trust.client_config()?;
                let name = server_name(address.host())?;
                let connector = tokio_rustls::TlsConnector::from(config);
                let tls = tokio::time::timeout(timeouts.handshake, connector.connect(name, stream))
                    .await
                    .map_err(|_| Error::Timeout {
                        stage: Stage::Handshake,
                        after: timeouts.handshake,
                    })?
                    .map_err(|error| match TlsError::from_io(&error) {
                        Some(tls) => Error::Tls(tls),
                        None => Error::Connection { kind: error.kind() },
                    })?;
                Self::handshake_http(TokioIo::new(tls), timeouts).await
            }
        }
    }

    async fn handshake_http<I>(io: I, timeouts: Timeouts) -> Result<Self, Error>
    where
        I: hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static,
    {
        let mut builder = http1::Builder::new();
        builder.max_buf_size(MAX_HEADER_BYTES);
        let (sender, connection) = builder.handshake(io).await.map_err(map_hyper)?;
        let driver = tokio::spawn(async move {
            // Its errors reach the sender's next request; nothing to do with them here.
            let _ = connection.await;
        });
        Ok(Self {
            sender,
            driver,
            timeouts,
        })
    }

    /// Sends `call` and reads its whole answer, following same-origin redirects.
    pub(crate) async fn send(
        &mut self,
        address: &VaultAddress,
        namespace: Option<&Namespace>,
        call: Call<'_>,
    ) -> Result<Answer, Error> {
        let limit = self.timeouts.request;
        tokio::time::timeout(limit, self.send_following(address, namespace, call))
            .await
            .map_err(|_| Error::Timeout {
                stage: Stage::Request,
                after: limit,
            })?
    }

    async fn send_following(
        &mut self,
        address: &VaultAddress,
        namespace: Option<&Namespace>,
        call: Call<'_>,
    ) -> Result<Answer, Error> {
        // The path may hold an OIDC code and client nonce in its query: kept in wiped memory.
        let mut target = Zeroizing::new(call.path.as_str().to_owned());
        for _ in 0..=MAX_REDIRECTS {
            let body = call.body.as_ref().map(|body| Body {
                bytes: body.bytes.duplicate(),
                content_type: body.content_type,
            });
            let request =
                build_request(address, namespace, &call.method, &target, call.token, body)?;
            self.sender.ready().await.map_err(map_hyper)?;
            let response = self.sender.send_request(request).await.map_err(map_hyper)?;
            let status = response.status();
            if status.is_redirection() {
                target = Zeroizing::new(redirect_target(
                    address,
                    status,
                    response.headers().get(LOCATION),
                )?);
                // Read and drop the redirect's own body so the connection can carry the next
                // request.
                let _ = read_body(response.into_body(), None).await?;
                continue;
            }
            let expected = response
                .headers()
                .get(CONTENT_LENGTH)
                .and_then(|value| value.to_str().ok())
                .and_then(|value| value.parse::<u64>().ok());
            if let Some(length) = expected
                && length > MAX_RESPONSE_BYTES as u64
            {
                return Err(Error::ResponseTooLarge {
                    limit: MAX_RESPONSE_BYTES,
                });
            }
            let body = read_body(
                response.into_body(),
                expected.and_then(|length| usize::try_from(length).ok()),
            )
            .await?;
            return Ok(Answer {
                status: status.as_u16(),
                body,
            });
        }
        Err(Error::BadRedirect)
    }
}

fn build_request(
    address: &VaultAddress,
    namespace: Option<&Namespace>,
    method: &Method,
    target: &str,
    token: Option<&VaultToken>,
    body: Option<Body>,
) -> Result<Request<Full<SecretChunk>>, Error> {
    let host = HeaderValue::from_str(&address.host_header()).map_err(|_| Error::Http)?;
    let mut builder = Request::builder()
        .method(method.clone())
        .uri(target)
        .header(HOST, host)
        .header(USER_AGENT, concat!("my-cm/", env!("CARGO_PKG_VERSION")))
        .header(ACCEPT, "application/json")
        .header("X-Vault-Request", "true");
    if let Some(namespace) = namespace {
        let value = HeaderValue::from_str(namespace.as_str()).map_err(|_| Error::Http)?;
        builder = builder.header("X-Vault-Namespace", value);
    }
    if let Some(token) = token {
        let mut value = HeaderValue::from_str(token.expose_secret()).map_err(|_| Error::Http)?;
        value.set_sensitive(true);
        builder = builder.header("X-Vault-Token", value);
    }
    let body = match body {
        Some(body) => {
            builder = builder.header(CONTENT_TYPE, body.content_type);
            Full::new(body.bytes)
        }
        None => Full::new(SecretChunk::new(Zeroizing::new(Vec::new()))),
    };
    builder.body(body).map_err(|_| Error::Http)
}

/// The path to request next after a redirect, if it stays on this server.
fn redirect_target(
    address: &VaultAddress,
    status: StatusCode,
    location: Option<&HeaderValue>,
) -> Result<String, Error> {
    let location = location
        .and_then(|value| value.to_str().ok())
        .filter(|value| !value.is_empty() && value.len() <= MAX_LOCATION_LEN)
        .ok_or(Error::BadRedirect)?;
    let path = if location.starts_with('/') && !location.starts_with("//") {
        location
    } else {
        let (scheme, rest) = split_scheme(location).ok_or(Error::BadRedirect)?;
        let (authority, path) = match rest.find(['/', '?', '#']) {
            Some(index) => rest.split_at(index),
            None => (rest, "/"),
        };
        let shown = || {
            ServerText::single(&format!(
                "{}{authority}",
                if scheme == Scheme::Https {
                    "https://"
                } else {
                    "http://"
                }
            ))
        };
        let (host, port) = split_host_port(authority)
            .map_err(|_| Error::RedirectedElsewhere { target: shown() })?;
        let port = port.unwrap_or(match scheme {
            Scheme::Https => 443,
            Scheme::Http => 80,
        });
        if !address.same_origin(scheme, &host, port) {
            return Err(Error::RedirectedElsewhere { target: shown() });
        }
        path
    };
    // Only methods and bodies that stay the same: 307 and 308.
    if status != StatusCode::TEMPORARY_REDIRECT && status != StatusCode::PERMANENT_REDIRECT {
        return Err(Error::BadRedirect);
    }
    let path = path.split('#').next().unwrap_or_default();
    if !path.starts_with('/') || !path.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        return Err(Error::BadRedirect);
    }
    // Only to the API this address names: under `<prefix>/v1/`, with no segment that a server
    // or proxy could read as `.` or `..` (encoded or not), which would leave it.
    let root = address.api_root();
    let route = path.split('?').next().unwrap_or_default();
    let under_root = route
        .strip_prefix(root.as_str())
        .is_some_and(|rest| rest.starts_with('/'));
    let dot_segment = route.split('/').any(|segment| {
        let lowered = segment.to_ascii_lowercase().replace("%2e", ".");
        lowered == "." || lowered == ".."
    });
    // Characters some servers and proxies read as path syntax (`;` path parameters, `\` as
    // `/`), encoded slashes and backslashes, and a double-encoded `%` (`%252e` is `.` to a
    // second decoder): none is in a path this client builds, and each could hide a way out.
    let lowered = route.to_ascii_lowercase();
    let double_encoded = lowered
        .match_indices("%25")
        .any(|(index, _)| lowered[index + 3..].starts_with(|c: char| c.is_ascii_hexdigit()));
    if !under_root
        || dot_segment
        || route.contains([';', '\\'])
        || lowered.contains("%2f")
        || lowered.contains("%5c")
        || double_encoded
    {
        return Err(Error::BadRedirect);
    }
    Ok(path.to_owned())
}

/// Reads a body into wiped memory, refusing more than [`MAX_RESPONSE_BYTES`].
async fn read_body(
    mut body: hyper::body::Incoming,
    expected: Option<usize>,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    let mut buffer = SecretBuffer::new(MAX_RESPONSE_BYTES, expected.unwrap_or(0));
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(map_hyper)?;
        if let Ok(data) = frame.into_data() {
            let data: Bytes = data;
            buffer.extend(&data).map_err(|_| Error::ResponseTooLarge {
                limit: MAX_RESPONSE_BYTES,
            })?;
        }
    }
    Ok(buffer.into_inner())
}

fn server_name(host: &Host) -> Result<ServerName<'static>, Error> {
    match host {
        Host::Ip(ip) => Ok(ServerName::IpAddress((*ip).into())),
        Host::Name(name) => ServerName::try_from(name.clone())
            .map_err(|_| Error::Address(crate::address::AddressError::Host)),
    }
}

/// Classifies a hyper error without keeping its text.
fn map_hyper(error: hyper::Error) -> Error {
    use std::error::Error as _;
    let mut source = error.source();
    while let Some(inner) = source {
        if let Some(io) = inner.downcast_ref::<std::io::Error>() {
            return match TlsError::from_io(io) {
                Some(tls) => Error::Tls(tls),
                None => Error::Connection { kind: io.kind() },
            };
        }
        source = inner.source();
    }
    if error.is_parse() || error.is_parse_status() || error.is_user() {
        Error::Http
    } else if error.is_incomplete_message() || error.is_closed() || error.is_canceled() {
        Error::Connection {
            kind: std::io::ErrorKind::UnexpectedEof,
        }
    } else {
        Error::Http
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn address() -> VaultAddress {
        VaultAddress::parse("https://vault.example.org:8200").unwrap()
    }

    #[test]
    fn redirects_stay_on_the_same_server() {
        let address = address();
        let location = |text: &str| HeaderValue::from_str(text).unwrap();
        assert_eq!(
            redirect_target(
                &address,
                StatusCode::TEMPORARY_REDIRECT,
                Some(&location("/v1/x?y=1"))
            )
            .unwrap(),
            "/v1/x?y=1"
        );
        assert_eq!(
            redirect_target(
                &address,
                StatusCode::PERMANENT_REDIRECT,
                Some(&location("https://VAULT.example.org:8200/v1/x"))
            )
            .unwrap(),
            "/v1/x"
        );
        for elsewhere in [
            "https://evil.example:8200/v1/x",
            "https://vault.example.org:8201/v1/x",
            "http://vault.example.org:8200/v1/x",
        ] {
            assert!(
                matches!(
                    redirect_target(
                        &address,
                        StatusCode::TEMPORARY_REDIRECT,
                        Some(&location(elsewhere))
                    ),
                    Err(Error::RedirectedElsewhere { .. })
                ),
                "{elsewhere}"
            );
        }
        for bad in [
            "//evil.example/v1",
            "v1/relative",
            "ftp://x/y",
            "/",
            "/v1",
            "/v10/x",
            "/ui/",
            "/sys/x",
            "/v1/../ui",
            "/v1/a/%2E%2e/b",
            "/v1/a/./b",
            "/v1/a%2Fb",
            "/v1/..;/ui",
            "/v1/%2e%2e;/ui",
            "/v1/%252e%252e/ui",
            "/v1/..%5cui",
            "/v1/..%5Cui",
            "/v1/..\\ui",
            "/v1/a;b",
            "/v1/a%25aB",
            "https://vault.example.org:8200/other/v1/x",
        ] {
            assert!(
                matches!(
                    redirect_target(
                        &address,
                        StatusCode::TEMPORARY_REDIRECT,
                        Some(&location(bad))
                    ),
                    Err(Error::BadRedirect | Error::RedirectedElsewhere { .. })
                ),
                "{bad}"
            );
        }
        assert!(matches!(
            redirect_target(&address, StatusCode::FOUND, Some(&location("/v1/x"))),
            Err(Error::BadRedirect)
        ));
        assert!(matches!(
            redirect_target(&address, StatusCode::TEMPORARY_REDIRECT, None),
            Err(Error::BadRedirect)
        ));
    }

    #[test]
    fn redirects_stay_under_the_prefix() {
        let address = VaultAddress::parse("https://example.org/vault").unwrap();
        let location = |text: &str| HeaderValue::from_str(text).unwrap();
        let target = |text: &str| {
            redirect_target(
                &address,
                StatusCode::TEMPORARY_REDIRECT,
                Some(&location(text)),
            )
        };
        assert_eq!(
            target("/vault/v1/kv/data/x?version=2").unwrap(),
            "/vault/v1/kv/data/x?version=2"
        );
        for bad in ["/v1/kv/data/x", "/vault/x/v1/y", "/vault/v1/../../v1/x"] {
            assert!(matches!(target(bad), Err(Error::BadRedirect)), "{bad}");
        }
    }

    #[test]
    fn requests_carry_the_vault_headers_and_hide_the_token() {
        let token = VaultToken::new(crate::secret::SecretText::copy_from("hvs.abc")).unwrap();
        let namespace = Namespace::parse("team").unwrap();
        let request = build_request(
            &address(),
            Some(&namespace),
            &Method::GET,
            "/v1/secret/data/x",
            Some(&token),
            None,
        )
        .unwrap();
        let headers = request.headers();
        assert_eq!(headers["X-Vault-Request"], "true");
        assert_eq!(headers["X-Vault-Namespace"], "team/");
        assert_eq!(headers[HOST], "vault.example.org:8200");
        assert!(headers["X-Vault-Token"].is_sensitive());
        assert!(!format!("{headers:?}").contains("hvs.abc"));
    }
}
