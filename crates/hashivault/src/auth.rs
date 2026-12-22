//! Signing in and the token's life: a token given by the user, user name and password
//! (`userpass`, `ldap`), looking a token up, renewing it while it is used and revoking it on
//! sign-out. OIDC is in [`crate::oidc`].
//!
//! The token a sign-in returns goes back to the caller, who keeps it in the Secret Service
//! (ARCHITECTURE section 2.5); nothing here stores it. [`TokenLease`] says when to renew it:
//! after two thirds of its time to live, as Vault's own `LifetimeWatcher` does.

use std::time::{Duration, Instant};

use http::Method;
use serde::Deserialize;
use serde::de::IgnoredAny;
use zeroize::Zeroizing;

use crate::address::{ApiPath, MountPath, Name};
use crate::client::{Client, check_status};
use crate::error::Error;
use crate::json;
use crate::secret::{SecretText, VaultToken};
use crate::text::ServerText;
use crate::transport::{Body, Call};

/// The longest time to live taken from a server: ten years. Longer values are cut to it, so
/// time arithmetic can never overflow.
pub const MAX_TTL: Duration = Duration::from_secs(10 * 365 * 24 * 3600);

/// How long a token lives, from the moment its answer arrived.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TokenLease {
    ttl: Duration,
    renewable: bool,
    received_at: Instant,
}

impl TokenLease {
    /// A lease of `ttl` (zero: the token never expires, as a root token) received at
    /// `received_at`.
    #[must_use]
    pub fn new(ttl: Duration, renewable: bool, received_at: Instant) -> Self {
        Self {
            ttl: ttl.min(MAX_TTL),
            renewable,
            received_at,
        }
    }

    /// The time to live the server gave.
    #[must_use]
    pub fn ttl(&self) -> Duration {
        self.ttl
    }

    /// Whether the token can be renewed.
    #[must_use]
    pub fn renewable(&self) -> bool {
        self.renewable
    }

    /// When the token expires; `None` if it never does.
    #[must_use]
    pub fn expires_at(&self) -> Option<Instant> {
        (!self.ttl.is_zero()).then(|| self.received_at + self.ttl)
    }

    /// When to renew it while it is in use: after two thirds of its time to live. `None` if it
    /// cannot be renewed or never expires.
    #[must_use]
    pub fn renew_at(&self) -> Option<Instant> {
        (self.renewable && !self.ttl.is_zero()).then(|| self.received_at + self.ttl * 2 / 3)
    }

    /// Whether it has expired at `now`.
    #[must_use]
    pub fn is_expired(&self, now: Instant) -> bool {
        self.expires_at().is_some_and(|at| now >= at)
    }
}

/// What kind of token Vault issued.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum TokenType {
    /// A service token: renewable (within its maximum) and revocable.
    Service,
    /// A batch token: neither renewable nor revocable; it simply expires.
    Batch,
    /// Vault did not say, or said something else.
    Unknown,
}

impl TokenType {
    fn from_text(text: Option<&str>) -> Self {
        match text {
            Some("service") => Self::Service,
            Some("batch") => Self::Batch,
            _ => Self::Unknown,
        }
    }
}

/// A successful sign-in.
#[derive(Debug)]
pub struct SignedIn {
    /// The token, for the caller to keep in the Secret Service.
    pub token: VaultToken,
    /// How long it lives.
    pub lease: TokenLease,
    /// Its kind.
    pub token_type: TokenType,
}

/// What Vault says about a token (`lookup-self`).
#[derive(Debug)]
pub struct TokenInfo {
    /// How long it still lives.
    pub lease: TokenLease,
    /// Its kind.
    pub token_type: TokenType,
    /// The name Vault shows for it (such as `userpass-alice`), escaped and bounded.
    pub display_name: ServerText,
}

/// A renewal's result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Renewed {
    /// The new lease.
    pub lease: TokenLease,
    /// The server gave less than the increment asked for: the token is reaching its maximum
    /// time to live and a new sign-in will be needed soon.
    pub capped: bool,
}

impl Client {
    /// Signs in with a token the user has: looks it up, so a wrong or expired token is refused
    /// now, and returns it with its lease.
    ///
    /// # Errors
    /// [`Error::Server`] (403 for a token that is not valid) and connection errors.
    pub async fn sign_in_token(&mut self, token: VaultToken) -> Result<SignedIn, Error> {
        let info = self.lookup_self(&token).await?;
        Ok(SignedIn {
            token,
            lease: info.lease,
            token_type: info.token_type,
        })
    }

    /// Signs in with a user name and password through the `userpass` method mounted at `mount`
    /// (usually `userpass`).
    ///
    /// # Errors
    /// [`Error::Server`] (400 for a wrong user name or password), [`Error::MfaRequired`] and
    /// connection errors.
    pub async fn sign_in_userpass(
        &mut self,
        mount: &MountPath,
        username: &Name,
        password: &SecretText,
    ) -> Result<SignedIn, Error> {
        self.sign_in_password(mount, username, password).await
    }

    /// Signs in with a directory user name and password through the `ldap` method mounted at
    /// `mount` (usually `ldap`). The same request as `userpass`.
    ///
    /// # Errors
    /// As [`Client::sign_in_userpass`]; 502 when Vault cannot reach the directory.
    pub async fn sign_in_ldap(
        &mut self,
        mount: &MountPath,
        username: &Name,
        password: &SecretText,
    ) -> Result<SignedIn, Error> {
        self.sign_in_password(mount, username, password).await
    }

    async fn sign_in_password(
        &mut self,
        mount: &MountPath,
        username: &Name,
        password: &SecretText,
    ) -> Result<SignedIn, Error> {
        let path = ApiPath::new(
            self.address(),
            ["auth"]
                .into_iter()
                .chain(mount.segments().iter().map(String::as_str))
                .chain(["login", username.as_str()]),
        );
        let body = secret_json(&[("password", password.expose_secret())]);
        let answer = self
            .send(Call {
                method: Method::POST,
                path,
                token: None,
                body: Some(Body::json(body)),
            })
            .await?;
        parse_auth(answer.status, &answer.body, Instant::now())
    }

    /// Looks the token up (`auth/token/lookup-self`).
    ///
    /// # Errors
    /// [`Error::Server`] (403 for a token that is not valid) and connection errors.
    pub async fn lookup_self(&mut self, token: &VaultToken) -> Result<TokenInfo, Error> {
        let path = ApiPath::new(self.address(), ["auth", "token", "lookup-self"]);
        let answer = self
            .send(Call {
                method: Method::GET,
                path,
                token: Some(token),
                body: None,
            })
            .await?;
        parse_lookup(answer.status, &answer.body, Instant::now())
    }

    /// Renews the token (`auth/token/renew-self`), asking for `increment` more time (the
    /// token's own period when `None`).
    ///
    /// # Errors
    /// [`Error::Server`] (400 for a token that cannot be renewed, 403 for one that is not valid)
    /// and connection errors.
    pub async fn renew_self(
        &mut self,
        token: &VaultToken,
        increment: Option<Duration>,
    ) -> Result<Renewed, Error> {
        let path = ApiPath::new(self.address(), ["auth", "token", "renew-self"]);
        let increment_text = increment.map(|d| format!("{}s", d.as_secs().max(1)));
        let body = match &increment_text {
            Some(text) => secret_json(&[("increment", text.as_str())]),
            None => Zeroizing::new(b"{}".to_vec()),
        };
        let answer = self
            .send(Call {
                method: Method::POST,
                path,
                token: Some(token),
                body: Some(Body::json(body)),
            })
            .await?;
        let signed_in = parse_auth(answer.status, &answer.body, Instant::now())?;
        let lease = signed_in.lease;
        let capped = increment.is_some_and(|wanted| lease.ttl() < wanted.min(MAX_TTL));
        Ok(Renewed { lease, capped })
    }

    /// Revokes the token and its children (`auth/token/revoke-self`), on sign-out.
    ///
    /// # Errors
    /// [`Error::Server`] (a batch token cannot be revoked: 400) and connection errors.
    pub async fn revoke_self(&mut self, token: &VaultToken) -> Result<(), Error> {
        let path = ApiPath::new(self.address(), ["auth", "token", "revoke-self"]);
        let answer = self
            .send(Call {
                method: Method::POST,
                path,
                token: Some(token),
                body: Some(Body::json(Zeroizing::new(b"{}".to_vec()))),
            })
            .await?;
        check_status(answer.status, &answer.body)
    }
}

/// A JSON object of string fields, written once into wiped memory of its final size (escaping
/// at most multiplies a byte by six), so no reallocated copy of a secret is left behind.
pub(crate) fn secret_json(fields: &[(&str, &str)]) -> Zeroizing<Vec<u8>> {
    let capacity = 2 + fields
        .iter()
        .map(|(name, value)| 6 * (name.len() + value.len()) + 6)
        .sum::<usize>();
    let mut out = Zeroizing::new(Vec::with_capacity(capacity));
    out.push(b'{');
    for (index, (name, value)) in fields.iter().enumerate() {
        if index > 0 {
            out.push(b',');
        }
        write_json_string(&mut out, name);
        out.push(b':');
        write_json_string(&mut out, value);
    }
    out.push(b'}');
    out
}

fn write_json_string(out: &mut Vec<u8>, text: &str) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    out.push(b'"');
    for &byte in text.as_bytes() {
        match byte {
            b'"' => out.extend_from_slice(b"\\\""),
            b'\\' => out.extend_from_slice(b"\\\\"),
            0x00..=0x1f | 0x7f => {
                out.extend_from_slice(b"\\u00");
                out.push(HEX[usize::from(byte >> 4)]);
                out.push(HEX[usize::from(byte & 0x0f)]);
            }
            _ => out.push(byte),
        }
    }
    out.push(b'"');
}

#[derive(Deserialize)]
struct AuthBody {
    #[serde(default)]
    auth: Option<AuthBlock>,
}

#[derive(Deserialize)]
struct AuthBlock {
    #[serde(default)]
    client_token: Option<SecretText>,
    #[serde(default)]
    lease_duration: u64,
    #[serde(default)]
    renewable: bool,
    #[serde(default)]
    token_type: Option<String>,
    #[serde(default)]
    mfa_requirement: Option<IgnoredAny>,
}

const AUTH: &str = "a sign-in";
const LOOKUP: &str = "a token lookup";

/// Parses an answer that carries an `auth` block (sign-ins, renewals, the OIDC callback).
pub(crate) fn parse_auth(status: u16, body: &[u8], now: Instant) -> Result<SignedIn, Error> {
    check_status(status, body)?;
    let parsed: AuthBody = json::parse(body, AUTH)?;
    let auth = parsed.auth.ok_or(json::Malformed { what: AUTH })?;
    if auth.mfa_requirement.is_some() {
        return Err(Error::MfaRequired);
    }
    let token = auth
        .client_token
        .ok_or(json::Malformed { what: AUTH })
        .and_then(|token| VaultToken::new(token).map_err(|_| json::Malformed { what: AUTH }))?;
    Ok(SignedIn {
        token,
        lease: TokenLease::new(
            Duration::from_secs(auth.lease_duration),
            auth.renewable,
            now,
        ),
        token_type: TokenType::from_text(auth.token_type.as_deref()),
    })
}

#[derive(Deserialize)]
struct LookupBody {
    data: Option<LookupData>,
}

#[derive(Deserialize)]
struct LookupData {
    #[serde(default)]
    ttl: u64,
    #[serde(default)]
    renewable: bool,
    #[serde(default, rename = "type")]
    token_type: Option<String>,
    #[serde(default)]
    display_name: Option<String>,
}

/// Parses the answer to `lookup-self`. Its `id` field is the token itself and is skipped, never
/// kept.
pub(crate) fn parse_lookup(status: u16, body: &[u8], now: Instant) -> Result<TokenInfo, Error> {
    check_status(status, body)?;
    let parsed: LookupBody = json::parse(body, LOOKUP)?;
    let data = parsed.data.ok_or(json::Malformed { what: LOOKUP })?;
    Ok(TokenInfo {
        lease: TokenLease::new(Duration::from_secs(data.ttl), data.renewable, now),
        token_type: TokenType::from_text(data.token_type.as_deref()),
        display_name: data
            .display_name
            .map(|name| ServerText::single(&name))
            .unwrap_or_default(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn leases_say_when_to_renew() {
        let start = Instant::now();
        let lease = TokenLease::new(Duration::from_secs(3600), true, start);
        assert_eq!(lease.renew_at(), Some(start + Duration::from_secs(2400)));
        assert_eq!(lease.expires_at(), Some(start + Duration::from_secs(3600)));
        assert!(!lease.is_expired(start + Duration::from_secs(3599)));
        assert!(lease.is_expired(start + Duration::from_secs(3600)));
        let root = TokenLease::new(Duration::ZERO, false, start);
        assert_eq!(root.expires_at(), None);
        assert_eq!(root.renew_at(), None);
        assert!(!root.is_expired(start + MAX_TTL));
        let fixed = TokenLease::new(Duration::from_secs(60), false, start);
        assert_eq!(fixed.renew_at(), None);
        let huge = TokenLease::new(Duration::from_secs(u64::MAX), true, start);
        assert_eq!(huge.ttl(), MAX_TTL);
    }

    #[test]
    fn a_sign_in_answer_gives_the_token() {
        let body = br#"{"auth":{"client_token":"hvs.token","accessor":"a","policies":["default"],
            "lease_duration":2764800,"renewable":true,"token_type":"service","mfa_requirement":null}}"#;
        let now = Instant::now();
        let signed_in = parse_auth(200, body, now).unwrap();
        assert_eq!(signed_in.token.expose_secret(), "hvs.token");
        assert_eq!(signed_in.lease.ttl(), Duration::from_secs(2_764_800));
        assert_eq!(signed_in.token_type, TokenType::Service);
        assert!(!format!("{signed_in:?}").contains("hvs.token"));
    }

    #[test]
    fn mfa_and_bad_answers_are_refused() {
        let mfa = br#"{"auth":{"client_token":"","mfa_requirement":{"mfa_request_id":"x"}}}"#;
        assert!(matches!(
            parse_auth(200, mfa, Instant::now()),
            Err(Error::MfaRequired)
        ));
        let header_breaking = br#"{"auth":{"client_token":"a\r\nb"}}"#;
        assert!(matches!(
            parse_auth(200, header_breaking, Instant::now()),
            Err(Error::Malformed(_))
        ));
        assert!(matches!(
            parse_auth(
                400,
                br#"{"errors":["invalid username or password"]}"#,
                Instant::now()
            ),
            Err(Error::Server { status: 400, .. })
        ));
        assert!(matches!(
            parse_auth(200, b"{}", Instant::now()),
            Err(Error::Malformed(_))
        ));
    }

    #[test]
    fn lookups_never_keep_the_token() {
        let body = br#"{"data":{"id":"hvs.secret","ttl":120,"renewable":true,"type":"service","display_name":"userpass-\u001bme"}}"#;
        let info = parse_lookup(200, body, Instant::now()).unwrap();
        assert_eq!(info.lease.ttl(), Duration::from_secs(120));
        assert_eq!(info.display_name.messages(), ["userpass-\\u{1b}me"]);
        assert!(!format!("{info:?}").contains("hvs.secret"));
    }

    #[test]
    fn secret_json_is_valid_and_exactly_sized() {
        let body = secret_json(&[("password", "p\"a\\s\ns\u{1}é")]);
        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(value["password"], "p\"a\\s\ns\u{1}é");
        assert!(body.len() <= body.capacity());
    }

    proptest::proptest! {
        #[test]
        fn secret_json_round_trips(name in ".{0,20}", value in ".{0,200}") {
            let body = secret_json(&[(name.as_str(), value.as_str())]);
            let parsed: std::collections::BTreeMap<String, String> = serde_json::from_slice(&body).unwrap();
            proptest::prop_assert_eq!(parsed.get(&name), Some(&value));
        }
    }
}
