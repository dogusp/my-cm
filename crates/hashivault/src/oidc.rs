//! Signing in through OIDC in the browser, as `vault login -method=oidc` does (Vault's and
//! OpenBao's `jwt` plugin, `callback_mode=client`, the default).
//!
//! 1. [`Client::oidc_begin`] sends `PUT auth/<mount>/oidc/auth_url` with the role, the redirect
//!    URI (by default `http://localhost:8250/oidc/callback`, the address Vault's documentation
//!    tells administrators to allow) and a random client nonce. Vault answers with the provider's
//!    authorisation URL, in which it has put a random `state`, an OIDC `nonce` and, for the code
//!    flow, a PKCE challenge (`oidc.WithPKCE` in `path_oidc.go` of vault-plugin-auth-jwt and of
//!    OpenBao's `builtin/credential/jwt`, read 2026-12-22): Vault is the OIDC client, so it keeps
//!    the PKCE verifier and checks the ID token's nonce itself. The URL must be `https` (or
//!    `http` to this computer), carry exactly one `state` and one `redirect_uri`, and that
//!    redirect URI must be ours.
//! 2. The caller opens that URL in the browser ([`OpenUrl`]; in my-cm through the portal
//!    helper) and [`wait_for_callback`] answers the browser's return on listeners bound to the
//!    loopback addresses (in my-cm the broker opens them: for `localhost`, both `127.0.0.1` and
//!    `::1`, so no other program can take the address the browser tries). A request is taken
//!    only at the redirect URI's path, with its `Host`, and with the `state` of this sign-in:
//!    anything else (another page, a forged request from a web page, a request rebinding a DNS
//!    name to 127.0.0.1) is answered with an error page and ignored. Ignoring them costs
//!    nothing, since at most [`MAX_CONNECTIONS`] are served at once, each for at most 10 s, and
//!    a web page that floods the port cannot end the sign-in. Both the query
//!    (`response_mode=query`) and a form post (`response_mode=form_post`) are read. The page
//!    shown is fixed text: nothing from the request is reflected into it, and it is written to
//!    the browser before the sign-in goes on.
//! 3. [`Client::oidc_complete`] sends `state`, `code` and the client nonce to
//!    `auth/<mount>/oidc/callback` (after a `POST` of the form fields first in `form_post` mode,
//!    as Vault's CLI does), and Vault answers with the token. Vault refuses a callback without
//!    the client nonce this sign-in began with, so a code intercepted on its way to the listener
//!    is useless to anyone else.
//!
//! [`sign_in_oidc`] runs the three steps, connecting afresh for the last one: the browser may
//! take minutes and the first connection may have closed meanwhile. OpenBao's `direct` and
//! `device` callback modes are not used.

use std::convert::Infallible;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http::header::HOST;
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use serde::Deserialize;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use zeroize::Zeroizing;

use crate::address::{ApiPath, MountPath, Name, Scheme, split_host_port, split_scheme};
use crate::auth::{SignedIn, parse_auth, secret_json};
use crate::client::{Client, check_status};
use crate::error::{Error, Stage};
use crate::json;
use crate::percent;
use crate::secret::{SecretBuffer, SecretText};
use crate::text::ServerText;
use crate::transport::{Body, Call};

/// The callback port Vault's CLI listens on, and its documentation allows.
pub const DEFAULT_CALLBACK_PORT: u16 = 8250;
/// The redirect URI's path, as Vault's CLI uses it.
pub const CALLBACK_PATH: &str = "/oidc/callback";
/// How long to wait for the browser by default.
pub const DEFAULT_CALLBACK_TIMEOUT: Duration = Duration::from_secs(300);
/// The longest wait for the browser: Vault keeps a sign-in's state for 10 minutes
/// (`oidcRequestTimeout`), so a callback after that could not complete anyway. Longer timeouts
/// are shortened to this.
pub const MAX_CALLBACK_TIMEOUT: Duration = Duration::from_secs(600);
/// The longest authorisation URL accepted, in bytes.
pub const MAX_AUTH_URL: usize = 16 * 1024;
/// The most connections served at once on the callback listeners.
pub const MAX_CONNECTIONS: usize = 16;
/// The largest form body accepted on the callback, in bytes.
const MAX_CALLBACK_BODY: usize = 64 * 1024;
/// How long one browser connection may take.
const CONNECTION_TIMEOUT: Duration = Duration::from_secs(10);
/// The longest `state`, in bytes.
const MAX_STATE: usize = 2048;

/// Why an OIDC sign-in stopped.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum OidcError {
    /// Vault gave no authorisation URL: the role does not exist or does not allow this redirect
    /// URI (its `allowed_redirect_uris`).
    #[error("Vault gave no sign-in address: check the role and that it allows the redirect URI")]
    NoAuthUrl,
    /// The authorisation URL is not `https` (or `http` to this computer), is too long, holds
    /// characters a URL may not, carries no `state`, or names another redirect URI.
    #[error("the sign-in address Vault gave cannot be used")]
    BadAuthUrl,
    /// The listeners are not one or two, not bound to the loopback address the redirect URI
    /// names (`127.0.0.1`, and for `localhost` optionally `::1` too), or not to its port.
    #[error(
        "the sign-in listener must be bound to this computer's loopback address and the redirect URI's port"
    )]
    BadListener,
    /// The listener failed.
    #[error("the sign-in listener failed ({0})")]
    Listener(std::io::ErrorKind),
    /// The identity provider returned an error (the user cancelled, or was refused).
    #[error("the identity provider refused the sign-in: {error}{}", if .description.is_empty() { String::new() } else { format!(" ({})", .description) })]
    Provider {
        /// The OAuth error code, escaped.
        error: ServerText,
        /// Its description, escaped.
        description: ServerText,
    },
    /// The callback carried neither a code nor an ID token.
    #[error("the identity provider returned no authorisation code")]
    NoCode,
    /// The browser could not be opened.
    #[error("the browser could not be opened")]
    BrowserNotOpened,
}

/// Opens a URL in the user's browser. In my-cm the vault-client helper passes the request to
/// the main process, which asks the portal helper (ARCHITECTURE section 6).
pub trait OpenUrl {
    /// Opens `url`.
    ///
    /// # Errors
    /// [`OidcError::BrowserNotOpened`] when it could not be opened.
    fn open(&mut self, url: &str) -> Result<(), OidcError>;
}

/// The host the redirect URI names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallbackHost {
    /// `localhost`, Vault's default.
    Localhost,
    /// `127.0.0.1`.
    Ipv4Loopback,
}

/// The redirect URI: `http://<host>:<port>/oidc/callback`. It must be one of the role's
/// `allowed_redirect_uris`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RedirectUri {
    host: CallbackHost,
    port: u16,
}

impl Default for RedirectUri {
    /// `http://localhost:8250/oidc/callback`.
    fn default() -> Self {
        Self {
            host: CallbackHost::Localhost,
            port: DEFAULT_CALLBACK_PORT,
        }
    }
}

impl RedirectUri {
    /// A redirect URI on `port` (not 0).
    ///
    /// # Errors
    /// [`OidcError::BadListener`] for port 0.
    pub fn new(host: CallbackHost, port: u16) -> Result<Self, OidcError> {
        if port == 0 {
            return Err(OidcError::BadListener);
        }
        Ok(Self { host, port })
    }

    /// The port.
    #[must_use]
    pub fn port(&self) -> u16 {
        self.port
    }

    /// The host, which says which loopback addresses the callback listeners need.
    #[must_use]
    pub fn host(&self) -> CallbackHost {
        self.host
    }

    fn host_header(&self) -> String {
        let host = match self.host {
            CallbackHost::Localhost => "localhost",
            CallbackHost::Ipv4Loopback => "127.0.0.1",
        };
        format!("{host}:{}", self.port)
    }

    /// The URI as Vault and the provider see it.
    #[must_use]
    pub fn as_string(&self) -> String {
        format!("http://{}{CALLBACK_PATH}", self.host_header())
    }
}

/// A sign-in that has begun: the URL to open, and what the callback must match.
pub struct OidcPending {
    mount: MountPath,
    redirect: RedirectUri,
    auth_url: String,
    state: String,
    client_nonce: SecretText,
}

impl OidcPending {
    /// The provider's authorisation URL, to open in the browser.
    #[must_use]
    pub fn auth_url(&self) -> &str {
        &self.auth_url
    }

    /// The redirect URI the callback arrives on.
    #[must_use]
    pub fn redirect(&self) -> RedirectUri {
        self.redirect
    }
}

impl fmt::Debug for OidcPending {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OidcPending")
            .field("mount", &self.mount)
            .field("redirect", &self.redirect)
            .finish_non_exhaustive()
    }
}

/// What the browser brought back.
pub struct OidcCallback {
    code: Option<SecretText>,
    id_token: Option<SecretText>,
    posted: bool,
}

impl fmt::Debug for OidcCallback {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OidcCallback")
            .field("posted", &self.posted)
            .finish_non_exhaustive()
    }
}

#[derive(Deserialize)]
struct AuthUrlAnswer {
    data: Option<AuthUrlData>,
}

#[derive(Deserialize)]
struct AuthUrlData {
    #[serde(default)]
    auth_url: String,
}

impl Client {
    /// Begins an OIDC sign-in with the method mounted at `mount` (usually `oidc`) and `role`
    /// (the method's default role when `None`).
    ///
    /// # Errors
    /// [`Error::Oidc`] ([`OidcError::NoAuthUrl`], [`OidcError::BadAuthUrl`]), server and
    /// connection errors.
    pub async fn oidc_begin(
        &mut self,
        mount: &MountPath,
        role: Option<&Name>,
        redirect: &RedirectUri,
    ) -> Result<OidcPending, Error> {
        let client_nonce = new_client_nonce()?;
        let redirect_text = redirect.as_string();
        let mut fields = vec![
            ("redirect_uri", redirect_text.as_str()),
            ("client_nonce", client_nonce.expose_secret()),
        ];
        if let Some(role) = role {
            fields.push(("role", role.as_str()));
        }
        let path = ApiPath::new(self.address(), auth_parts(mount, "auth_url"));
        let answer = self
            .send(Call {
                method: Method::PUT,
                path,
                token: None,
                body: Some(Body::json(secret_json(&fields))),
            })
            .await?;
        check_status(answer.status, &answer.body)?;
        let parsed: AuthUrlAnswer = json::parse(&answer.body, "an OIDC sign-in start")?;
        let auth_url = parsed.data.map(|data| data.auth_url).unwrap_or_default();
        if auth_url.is_empty() {
            return Err(OidcError::NoAuthUrl.into());
        }
        let state = check_auth_url(&auth_url, redirect)?;
        Ok(OidcPending {
            mount: mount.clone(),
            redirect: *redirect,
            auth_url,
            state,
            client_nonce,
        })
    }

    /// Completes the sign-in with what the browser brought back.
    ///
    /// # Errors
    /// [`Error::Server`] when Vault refuses (an expired state, a code the provider refused),
    /// [`Error::MfaRequired`], connection and parse errors.
    pub async fn oidc_complete(
        &mut self,
        pending: &OidcPending,
        callback: OidcCallback,
    ) -> Result<SignedIn, Error> {
        let code = callback
            .code
            .as_ref()
            .map_or("", |code| code.expose_secret());
        if callback.posted {
            let mut fields = vec![
                ("state", pending.state.as_str()),
                ("code", code),
                ("client_nonce", pending.client_nonce.expose_secret()),
            ];
            if let Some(id_token) = &callback.id_token {
                fields.push(("id_token", id_token.expose_secret()));
            }
            let path = ApiPath::new(self.address(), auth_parts(&pending.mount, "callback"));
            let answer = self
                .send(Call {
                    method: Method::POST,
                    path,
                    token: None,
                    body: Some(Body::json(secret_json(&fields))),
                })
                .await?;
            check_status(answer.status, &answer.body)?;
        }
        let path =
            ApiPath::new(self.address(), auth_parts(&pending.mount, "callback")).with_query([
                ("state", pending.state.as_str()),
                ("code", code),
                ("client_nonce", pending.client_nonce.expose_secret()),
            ]);
        let answer = self
            .send(Call {
                method: Method::GET,
                path,
                token: None,
                body: None,
            })
            .await?;
        parse_auth(answer.status, &answer.body, std::time::Instant::now())
    }
}

fn auth_parts<'a>(mount: &'a MountPath, last: &'a str) -> impl Iterator<Item = &'a str> {
    ["auth"]
        .into_iter()
        .chain(mount.segments().iter().map(String::as_str))
        .chain(["oidc", last])
}

/// 32 random bytes from the kernel as hexadecimal.
fn new_client_nonce() -> Result<SecretText, Error> {
    let mut bytes = Zeroizing::new([0u8; 32]);
    getrandom::fill(bytes.as_mut()).map_err(|_| Error::RandomUnavailable)?;
    let mut text = Zeroizing::new(String::with_capacity(64));
    for byte in bytes.iter() {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        text.push(char::from(HEX[usize::from(byte >> 4)]));
        text.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    Ok(SecretText::copy_from(&text))
}

/// Checks an authorisation URL as [`Client::oidc_begin`] does, and returns its `state`: `https`
/// (or `http` to this computer), at most [`MAX_AUTH_URL`] bytes of visible ASCII, no user
/// information, exactly one non-empty `state` and one `redirect_uri`, and that redirect URI is
/// `redirect`. For a process that is asked by another to open a sign-in's URL (in my-cm, the
/// main process by the vault-client helper) and checks it first.
///
/// # Errors
/// [`OidcError::BadAuthUrl`].
pub fn check_auth_url(url: &str, redirect: &RedirectUri) -> Result<String, OidcError> {
    if url.len() > MAX_AUTH_URL || !url.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        return Err(OidcError::BadAuthUrl);
    }
    let (scheme, rest) = split_scheme(url).ok_or(OidcError::BadAuthUrl)?;
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(authority_end);
    if authority.contains('@') {
        return Err(OidcError::BadAuthUrl);
    }
    let (host, _) = split_host_port(authority).map_err(|_| OidcError::BadAuthUrl)?;
    if scheme == Scheme::Http && !host.is_loopback() {
        return Err(OidcError::BadAuthUrl);
    }
    let query = tail
        .split_once('?')
        .map(|(_, query)| query.split('#').next().unwrap_or_default())
        .unwrap_or_default();
    let mut state = None;
    let mut redirect_uri = None;
    for (name, value) in percent::raw_pairs(query) {
        match name {
            "state" => {
                if state.is_some() {
                    return Err(OidcError::BadAuthUrl);
                }
                state = Some(percent::decode_component(value).ok_or(OidcError::BadAuthUrl)?);
            }
            "redirect_uri" => {
                if redirect_uri.is_some() {
                    return Err(OidcError::BadAuthUrl);
                }
                redirect_uri = Some(percent::decode_component(value).ok_or(OidcError::BadAuthUrl)?);
            }
            _ => {}
        }
    }
    // Vault always names the redirect URI it was given; one that is missing or another means
    // the browser would be sent somewhere else.
    if redirect_uri.as_deref() != Some(redirect.as_string().as_str()) {
        return Err(OidcError::BadAuthUrl);
    }
    match state {
        Some(state) if !state.is_empty() && state.len() <= MAX_STATE => Ok(state),
        _ => Err(OidcError::BadAuthUrl),
    }
}

/// What one request on the listener came to.
enum Outcome {
    Callback(OidcCallback),
    Refused(OidcError),
    /// Not this sign-in's callback: answered with an error page and otherwise ignored.
    Stray,
}

struct Expected {
    state: String,
    host: String,
}

/// Checks that `listeners` are one or two sockets bound to the redirect URI's port on the
/// loopback address it names: `127.0.0.1` for both hosts, and for `localhost` also `::1`, which
/// browsers try first on many systems. The opener of the listeners (in my-cm the broker) binds
/// `::1` for `localhost` too, and may leave it out only when this computer has no IPv6 loopback
/// (`EADDRNOTAVAIL`), never when the address is taken by another program (`EADDRINUSE`): that
/// program would receive the browser's callback.
fn check_listeners(listeners: &[TcpListener], redirect: &RedirectUri) -> Result<(), Error> {
    if listeners.is_empty() || listeners.len() > 2 {
        return Err(OidcError::BadListener.into());
    }
    let mut seen = Vec::with_capacity(2);
    for listener in listeners {
        let local = listener
            .local_addr()
            .map_err(|error| OidcError::Listener(error.kind()))?;
        let allowed = match (redirect.host, local.ip()) {
            (_, IpAddr::V4(ip)) => ip == Ipv4Addr::LOCALHOST,
            (CallbackHost::Localhost, IpAddr::V6(ip)) => ip == Ipv6Addr::LOCALHOST,
            (CallbackHost::Ipv4Loopback, IpAddr::V6(_)) => false,
        };
        if !allowed || local.port() != redirect.port || seen.contains(&local.ip()) {
            return Err(OidcError::BadListener.into());
        }
        seen.push(local.ip());
    }
    if !seen.contains(&IpAddr::V4(Ipv4Addr::LOCALHOST)) {
        return Err(OidcError::BadListener.into());
    }
    Ok(())
}

/// Accepts a connection on whichever listener has one. Both `accept`s are cancel-safe.
async fn accept_any(listeners: &[TcpListener]) -> std::io::Result<TcpStream> {
    match listeners {
        [one] => one.accept().await.map(|(stream, _)| stream),
        [first, second, ..] => tokio::select! {
            accepted = first.accept() => accepted.map(|(stream, _)| stream),
            accepted = second.accept() => accepted.map(|(stream, _)| stream),
        },
        [] => std::future::pending().await,
    }
}

/// Waits for the browser to return to the redirect URI on `listeners`, for at most `timeout`,
/// shortened to [`MAX_CALLBACK_TIMEOUT`].
///
/// `listeners` are one or two sockets bound to the redirect URI's port: `127.0.0.1`, and for a
/// `localhost` redirect URI also `::1`, which the opener of the listeners binds unless this
/// computer has no IPv6 loopback at all (never leave it out because another program holds it:
/// that program would receive the browser's callback).
///
/// # Errors
/// [`Error::Timeout`] ([`Stage::OidcCallback`]); [`Error::Oidc`] for listeners that are not as
/// above, an error from the provider, or a callback without a code.
pub async fn wait_for_callback(
    pending: &OidcPending,
    listeners: &[TcpListener],
    timeout: Duration,
) -> Result<OidcCallback, Error> {
    check_listeners(listeners, &pending.redirect)?;
    let timeout = timeout.min(MAX_CALLBACK_TIMEOUT);
    let expected = Arc::new(Expected {
        state: pending.state.clone(),
        host: pending.redirect.host_header(),
    });
    let deadline = tokio::time::Instant::now() + timeout;
    let (sender, mut receiver) = mpsc::channel::<Outcome>(MAX_CONNECTIONS);
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            () = tokio::time::sleep_until(deadline) => {
                return Err(Error::Timeout { stage: Stage::OidcCallback, after: timeout });
            }
            accepted = accept_any(listeners), if connections.len() < MAX_CONNECTIONS => {
                let stream = accepted.map_err(|error| OidcError::Listener(error.kind()))?;
                let expected = Arc::clone(&expected);
                let sender = sender.clone();
                connections.spawn(serve_connection(stream, expected, sender));
            }
            Some(outcome) = receiver.recv() => match outcome {
                Outcome::Callback(callback) => return Ok(callback),
                Outcome::Refused(error) => return Err(error.into()),
                Outcome::Stray => {}
            },
            Some(_) = connections.join_next() => {}
        }
    }
}

/// Serves one browser connection and reports what it came to once the page has been written
/// (the connection has ended), so the waiting side never cuts the page off by finishing first.
async fn serve_connection(
    stream: TcpStream,
    expected: Arc<Expected>,
    sender: mpsc::Sender<Outcome>,
) {
    let slot: Arc<Mutex<Option<Outcome>>> = Arc::default();
    let service_slot = Arc::clone(&slot);
    let service = service_fn(move |request| {
        let expected = Arc::clone(&expected);
        let slot = Arc::clone(&service_slot);
        async move {
            let (outcome, response) = handle(request, &expected).await;
            if let Ok(mut held) = slot.lock()
                && held.is_none()
            {
                *held = Some(outcome);
            }
            Ok::<_, Infallible>(response)
        }
    });
    let mut builder = http1::Builder::new();
    builder
        .keep_alive(false)
        .max_buf_size(MAX_CALLBACK_BODY)
        .timer(TokioTimer::new())
        .header_read_timeout(CONNECTION_TIMEOUT);
    let connection = builder.serve_connection(TokioIo::new(stream), service);
    let _ = tokio::time::timeout(CONNECTION_TIMEOUT, connection).await;
    let outcome = slot.lock().ok().and_then(|mut held| held.take());
    if let Some(outcome) = outcome {
        // The waiting side may have finished already; then nothing is waiting for it.
        let _ = sender.send(outcome).await;
    }
}

/// The fields of one callback request, decoded.
#[derive(Default)]
struct Fields {
    state: Option<String>,
    code: Option<SecretText>,
    id_token: Option<SecretText>,
    error: Option<String>,
    error_description: Option<String>,
}

/// Reads a query string or form body. `None` if a field repeats or does not decode.
fn read_fields(text: &str) -> Option<Fields> {
    let mut fields = Fields::default();
    for (name, value) in percent::raw_pairs(text) {
        match name {
            "state" => set_once(&mut fields.state, percent::decode_component(value)?)?,
            "code" => set_once(
                &mut fields.code,
                SecretText::from(percent::decode_component(value)?),
            )?,
            "id_token" => set_once(
                &mut fields.id_token,
                SecretText::from(percent::decode_component(value)?),
            )?,
            "error" => set_once(&mut fields.error, percent::decode_component(value)?)?,
            "error_description" => set_once(
                &mut fields.error_description,
                percent::decode_component(value)?,
            )?,
            _ => {}
        }
    }
    Some(fields)
}

fn set_once<T>(slot: &mut Option<T>, value: T) -> Option<()> {
    if slot.is_some() {
        return None;
    }
    *slot = Some(value);
    Some(())
}

/// Decides one request and the page to answer it with.
async fn handle(
    request: Request<Incoming>,
    expected: &Expected,
) -> (Outcome, Response<Full<Bytes>>) {
    let host_ok = request
        .headers()
        .get(HOST)
        .and_then(|host| host.to_str().ok())
        .is_some_and(|host| host.eq_ignore_ascii_case(&expected.host));
    if !host_ok || request.uri().path() != CALLBACK_PATH {
        return (Outcome::Stray, page(StatusCode::NOT_FOUND, PAGE_NOT_HERE));
    }
    let posted = request.method() == Method::POST;
    let fields = if posted {
        let form = request
            .headers()
            .get(http::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| {
                value.split(';').next().is_some_and(|kind| {
                    kind.trim()
                        .eq_ignore_ascii_case("application/x-www-form-urlencoded")
                })
            });
        if !form {
            return (Outcome::Stray, page(StatusCode::BAD_REQUEST, PAGE_NOT_THIS));
        }
        let Some(body) = read_form(request.into_body()).await else {
            return (Outcome::Stray, page(StatusCode::BAD_REQUEST, PAGE_NOT_THIS));
        };
        let Ok(text) = std::str::from_utf8(&body) else {
            return (Outcome::Stray, page(StatusCode::BAD_REQUEST, PAGE_NOT_THIS));
        };
        read_fields(text)
    } else if request.method() == Method::GET {
        read_fields(request.uri().query().unwrap_or_default())
    } else {
        None
    };
    let Some(fields) = fields else {
        return (Outcome::Stray, page(StatusCode::BAD_REQUEST, PAGE_NOT_THIS));
    };
    if fields.state.as_deref() != Some(expected.state.as_str()) {
        return (Outcome::Stray, page(StatusCode::BAD_REQUEST, PAGE_NOT_THIS));
    }
    if let Some(error) = fields.error {
        let description = fields
            .error_description
            .map(|text| ServerText::single(&text))
            .unwrap_or_default();
        return (
            Outcome::Refused(OidcError::Provider {
                error: ServerText::single(&error),
                description,
            }),
            page(StatusCode::OK, PAGE_FAILED),
        );
    }
    if fields.code.is_none() && fields.id_token.is_none() {
        return (
            Outcome::Refused(OidcError::NoCode),
            page(StatusCode::OK, PAGE_FAILED),
        );
    }
    (
        Outcome::Callback(OidcCallback {
            code: fields.code,
            id_token: fields.id_token,
            posted,
        }),
        page(StatusCode::OK, PAGE_DONE),
    )
}

async fn read_form(mut body: Incoming) -> Option<Zeroizing<Vec<u8>>> {
    let mut buffer = SecretBuffer::new(MAX_CALLBACK_BODY, 0);
    while let Some(frame) = body.frame().await {
        if let Ok(data) = frame.ok()?.into_data() {
            buffer.extend(&data).ok()?;
        }
    }
    Some(buffer.into_inner())
}

const PAGE_DONE: &str = "Signed in to Vault. You can close this tab and return to my-cm.";
const PAGE_FAILED: &str = "The sign-in did not succeed. Return to my-cm for details.";
const PAGE_NOT_THIS: &str = "This is not the sign-in my-cm is waiting for.";
const PAGE_NOT_HERE: &str = "Not found.";

/// A fixed page: nothing from the request is ever put into it.
fn page(status: StatusCode, text: &'static str) -> Response<Full<Bytes>> {
    let html = format!(
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>my-cm</title></head>\
         <body><p>{text}</p></body></html>"
    );
    let mut response = Response::new(Full::new(Bytes::from(html)));
    *response.status_mut() = status;
    let headers = response.headers_mut();
    for (name, value) in [
        ("content-type", "text/html; charset=utf-8"),
        ("cache-control", "no-store"),
        ("referrer-policy", "no-referrer"),
        ("content-security-policy", "default-src 'none'"),
        ("x-content-type-options", "nosniff"),
        ("x-frame-options", "DENY"),
    ] {
        headers.insert(name, http::HeaderValue::from_static(value));
    }
    response
}

/// Signs in through OIDC: begins on one connection, opens the browser, waits for the callback
/// on `listeners` ([`wait_for_callback`]) for at most `timeout`, and completes on a new
/// connection. `connect` makes a
/// client (in my-cm: asks the broker for a socket).
///
/// # Errors
/// Whatever a step returns.
pub async fn sign_in_oidc<C>(
    mut connect: C,
    mount: &MountPath,
    role: Option<&Name>,
    redirect: &RedirectUri,
    listeners: &[TcpListener],
    opener: &mut dyn OpenUrl,
    timeout: Duration,
) -> Result<SignedIn, Error>
where
    C: AsyncFnMut() -> Result<Client, Error>,
{
    let pending = {
        let mut client = connect().await?;
        client.oidc_begin(mount, role, redirect).await?
    };
    opener.open(pending.auth_url())?;
    let callback = wait_for_callback(&pending, listeners, timeout).await?;
    let mut client = connect().await?;
    client.oidc_complete(&pending, callback).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn redirect() -> RedirectUri {
        RedirectUri::default()
    }

    #[test]
    fn the_redirect_uri_is_vaults_default() {
        assert_eq!(
            redirect().as_string(),
            "http://localhost:8250/oidc/callback"
        );
        assert_eq!(
            RedirectUri::new(CallbackHost::Ipv4Loopback, 9000)
                .unwrap()
                .as_string(),
            "http://127.0.0.1:9000/oidc/callback"
        );
        assert!(RedirectUri::new(CallbackHost::Localhost, 0).is_err());
        assert_eq!(redirect().host(), CallbackHost::Localhost);
    }

    #[test]
    fn auth_urls_are_checked() {
        let uri = "http%3A%2F%2Flocalhost%3A8250%2Foidc%2Fcallback";
        let good =
            format!("https://idp.example/auth?client_id=v&redirect_uri={uri}&state=st_1&nonce=n");
        assert_eq!(check_auth_url(&good, &redirect()).unwrap(), "st_1");
        let local = format!("http://127.0.0.1:5556/dex/auth?state=abc&redirect_uri={uri}");
        assert_eq!(check_auth_url(&local, &redirect()).unwrap(), "abc");
        let ns = format!("https://idp.example/auth?state=st%2Cns%3Dteam&redirect_uri={uri}");
        assert_eq!(check_auth_url(&ns, &redirect()).unwrap(), "st,ns=team");
        for bad in [
            "http://idp.example/auth?state=x".to_owned(),
            "javascript:alert(1)".to_owned(),
            "https://idp.example/auth".to_owned(),
            "https://idp.example/auth?state=".to_owned(),
            "https://idp.example/auth?state=a&state=b".to_owned(),
            "https://idp.example/auth?state=a b".to_owned(),
            "https://user@idp.example/auth?state=a".to_owned(),
            "https://idp.example/auth?state=a&redirect_uri=http%3A%2F%2Fevil%3A8250%2Foidc%2Fcallback".to_owned(),
            "https://idp.example/auth?state=a".to_owned(),
            format!("https://idp.example/auth?state=a&redirect_uri={uri}&redirect_uri={uri}"),
            format!("https://idp.example/auth?state={}", "a".repeat(MAX_AUTH_URL)),
        ] {
            assert_eq!(check_auth_url(&bad, &redirect()), Err(OidcError::BadAuthUrl), "{bad}");
        }
    }

    #[test]
    fn callback_fields_are_read_once() {
        let fields = read_fields("state=s%2C1&code=c+d&x=1").unwrap();
        assert_eq!(fields.state.as_deref(), Some("s,1"));
        assert_eq!(fields.code.unwrap().expose_secret(), "c d");
        assert!(read_fields("state=a&state=b").is_none());
        assert!(read_fields("code=%FF").is_none());
        let fields = read_fields("state=s&error=access_denied&error_description=no%1b").unwrap();
        assert_eq!(fields.error.as_deref(), Some("access_denied"));
    }

    #[test]
    fn debug_hides_codes_and_nonces() {
        let pending = OidcPending {
            mount: MountPath::parse("oidc").unwrap(),
            redirect: redirect(),
            auth_url: "https://idp.example/?state=s".into(),
            state: "s".into(),
            client_nonce: SecretText::copy_from("nonce-secret"),
        };
        assert!(!format!("{pending:?}").contains("nonce-secret"));
        let callback = OidcCallback {
            code: Some(SecretText::copy_from("code-secret")),
            id_token: None,
            posted: false,
        };
        assert!(!format!("{callback:?}").contains("code-secret"));
    }

    #[test]
    fn nonces_are_random_hex() {
        let a = new_client_nonce().unwrap();
        let b = new_client_nonce().unwrap();
        assert_eq!(a.len(), 64);
        assert!(a.expose_secret().bytes().all(|b| b.is_ascii_hexdigit()));
        assert_ne!(a.expose_secret(), b.expose_secret());
    }
}
