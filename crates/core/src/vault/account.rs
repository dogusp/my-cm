//! A signed-in Vault or OpenBao account: the token in the Secret Service, renewed while the
//! account is in use, revoked at sign-out (ARCHITECTURE section 4.5).
//!
//! - The token lives in the [`TokenStore`] only (in my-cm the Secret Service,
//!   [`SecretServiceStore`]); it is read from there at the moment of each use
//!   ([`VaultAccount::with_token`]) and dropped, wiped, right after.
//! - While the [`VaultAccount`] exists and is signed in, a timer renews the token at two thirds of
//!   its time to live ([`TokenLease::renew_at`]), asking for the lease it first had; Vault giving
//!   less is reported ([`AccountEvent::RenewalCapped`]) so the interface can ask for a new
//!   sign-in before the end. A renewal that fails is tried again, at most every
//!   [`RETRY_EVERY`], until the token expires ([`AccountEvent::Expired`]); a token Vault refuses
//!   (HTTP 403) has been revoked elsewhere and is forgotten. A token that cannot be renewed is
//!   reported when it expires. Dropping the account stops the timer.
//! - [`VaultAccount::sign_out`] revokes the token at the server, then deletes it from the store,
//!   also when the server cannot be reached (the error says the token may still be valid there
//!   until it expires).

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use my_cm_hashivault::oidc::RedirectUri;
use my_cm_hashivault::{MountPath, Name, SecretText, SignedIn, TokenLease, VaultToken};
use my_cm_ipc::vault::{PasswordMethod, ServerProblem, VaultFailure};
use my_cm_platform::SessionBus;
use my_cm_platform::secret_service::{SecretKey, SecretService, SecretServiceError};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tracing::debug;

use super::{TokenStatus, UrlOpener, VaultClient, VaultClientError, VaultServer};

/// The most often a failed renewal is tried again.
pub const RETRY_EVERY: Duration = Duration::from_secs(30);
/// The most events waiting to be read; older ones are not kept beyond it.
const EVENTS: usize = 16;

/// Why the token store failed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum TokenStoreError {
    /// The Secret Service failed.
    #[error(transparent)]
    SecretService(#[from] SecretServiceError),
    /// The stored token is not one Vault takes (another program wrote it).
    #[error("the stored token is not a Vault token")]
    NotAToken,
}

/// Where tokens are kept between uses: the Secret Service in my-cm.
pub trait TokenStore: Send + Sync + 'static {
    /// The token kept for `server`, if any.
    fn load(
        &self,
        server: &VaultServer,
    ) -> impl Future<Output = Result<Option<VaultToken>, TokenStoreError>> + Send;
    /// Keeps `token` for `server`, replacing the one kept.
    fn store(
        &self,
        server: &VaultServer,
        token: &VaultToken,
    ) -> impl Future<Output = Result<(), TokenStoreError>> + Send;
    /// Forgets the token of `server`.
    fn delete(
        &self,
        server: &VaultServer,
    ) -> impl Future<Output = Result<(), TokenStoreError>> + Send;
}

/// The Secret Service as the token store: one item per server and namespace
/// ([`SecretKey::vault_token`]), labelled `my-cm: Vault token for <address>`. A session with the
/// service is opened for each use and closed after it.
#[derive(Debug, Clone)]
pub struct SecretServiceStore {
    bus: SessionBus,
}

impl SecretServiceStore {
    /// The Secret Service of `bus`.
    #[must_use]
    pub fn new(bus: SessionBus) -> Self {
        Self { bus }
    }
}

fn key(server: &VaultServer) -> SecretKey {
    SecretKey::vault_token(
        &server.address.to_string(),
        server.namespace.as_ref().map(|n| n.as_str()),
    )
}

impl TokenStore for SecretServiceStore {
    async fn load(&self, server: &VaultServer) -> Result<Option<VaultToken>, TokenStoreError> {
        let service = SecretService::open(&self.bus).await?;
        let Some(bytes) = service.load(&key(server)).await? else {
            return Ok(None);
        };
        let text = std::str::from_utf8(&bytes).map_err(|_| TokenStoreError::NotAToken)?;
        VaultToken::new(SecretText::copy_from(text))
            .map(Some)
            .map_err(|_| TokenStoreError::NotAToken)
    }

    async fn store(&self, server: &VaultServer, token: &VaultToken) -> Result<(), TokenStoreError> {
        let service = SecretService::open(&self.bus).await?;
        let label = format!("my-cm: Vault token for {}", server.address);
        service
            .store(&key(server), &label, token.expose_secret().as_bytes())
            .await?;
        Ok(())
    }

    async fn delete(&self, server: &VaultServer) -> Result<(), TokenStoreError> {
        let service = SecretService::open(&self.bus).await?;
        service.delete(&key(server)).await?;
        Ok(())
    }
}

/// What happened to a signed-in account, for the interface.
#[derive(Debug)]
#[non_exhaustive]
pub enum AccountEvent {
    /// The token was renewed.
    Renewed {
        /// The new lease.
        lease: TokenLease,
    },
    /// Vault renewed for less than asked: the token reaches its maximum time to live at
    /// `expires_at`, and a new sign-in will be needed then.
    RenewalCapped {
        /// When it expires.
        expires_at: Option<Instant>,
    },
    /// A renewal failed; it is tried again until the token expires.
    RenewalFailed {
        /// Why.
        error: VaultAccountError,
    },
    /// The token expired, was revoked elsewhere, or is gone from the store: the account is
    /// signed out.
    Expired,
}

/// Why an account could not do what was asked.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum VaultAccountError {
    /// No token is kept for this server: sign in first.
    #[error("not signed in to this server")]
    NotSignedIn,
    /// The request failed.
    #[error(transparent)]
    Client(#[from] VaultClientError),
    /// The token store failed.
    #[error(transparent)]
    Store(#[from] TokenStoreError),
    /// Signed out here, but the server could not revoke the token: it stays valid there until it
    /// expires.
    #[error("signed out, but the server could not revoke the token: {source}")]
    NotRevoked {
        /// Why.
        #[source]
        source: VaultClientError,
    },
}

struct Inner<S> {
    client: Arc<VaultClient>,
    server: VaultServer,
    store: S,
    events: mpsc::Sender<AccountEvent>,
    /// The lease asked for at each renewal: the first lease's time to live.
    lease: Mutex<Option<TokenLease>>,
}

impl<S> Inner<S> {
    fn event(&self, event: AccountEvent) {
        // The interface reads them; one that falls behind loses the newest, never blocks this.
        let _ = self.events.try_send(event);
    }

    fn set_lease(&self, lease: Option<TokenLease>) {
        *self.lease.lock().unwrap_or_else(PoisonError::into_inner) = lease;
    }
}

/// One server's account.
pub struct VaultAccount<S: TokenStore> {
    inner: Arc<Inner<S>>,
    renewal: Mutex<Option<JoinHandle<()>>>,
}

impl<S: TokenStore> std::fmt::Debug for VaultAccount<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VaultAccount")
            .field("server", &self.inner.server.address)
            .finish_non_exhaustive()
    }
}

impl<S: TokenStore> Drop for VaultAccount<S> {
    fn drop(&mut self) {
        self.stop_renewal();
    }
}

impl<S: TokenStore> VaultAccount<S> {
    /// An account on `server`, signed out until [`resume`](Self::resume) finds a kept token or
    /// a sign-in succeeds. Its events come on the receiver.
    pub fn new(
        client: Arc<VaultClient>,
        server: VaultServer,
        store: S,
    ) -> (Self, mpsc::Receiver<AccountEvent>) {
        let (events, receiver) = mpsc::channel(EVENTS);
        let account = Self {
            inner: Arc::new(Inner {
                client,
                server,
                store,
                events,
                lease: Mutex::new(None),
            }),
            renewal: Mutex::new(None),
        };
        (account, receiver)
    }

    /// The server.
    pub fn server(&self) -> &VaultServer {
        &self.inner.server
    }

    /// The lease of the token, when signed in.
    pub fn lease(&self) -> Option<TokenLease> {
        *self
            .inner
            .lease
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// At start: takes up the token kept for the server, if Vault still takes it, and starts
    /// its renewal. A token Vault refuses is forgotten.
    ///
    /// # Errors
    ///
    /// [`VaultAccountError`]; the server being unreachable leaves the token kept.
    pub async fn resume(&self) -> Result<Option<TokenStatus>, VaultAccountError> {
        let Some(token) = self.inner.store.load(&self.inner.server).await? else {
            return Ok(None);
        };
        match self
            .inner
            .client
            .lookup_self(&self.inner.server, &token)
            .await
        {
            Ok(status) => {
                self.signed_in(status.lease);
                Ok(Some(status))
            }
            Err(error) if refused(&error) => {
                self.inner.store.delete(&self.inner.server).await?;
                Ok(None)
            }
            Err(error) => Err(error.into()),
        }
    }

    /// Signs in with a token the user gave: Vault must take it, then it is kept.
    ///
    /// # Errors
    ///
    /// [`VaultAccountError`].
    pub async fn sign_in_token(&self, token: VaultToken) -> Result<TokenStatus, VaultAccountError> {
        let status = self
            .inner
            .client
            .lookup_self(&self.inner.server, &token)
            .await?;
        self.inner.store.store(&self.inner.server, &token).await?;
        drop(token);
        self.signed_in(status.lease);
        Ok(status)
    }

    /// Signs in with a user name and password.
    ///
    /// # Errors
    ///
    /// [`VaultAccountError`].
    pub async fn sign_in_password(
        &self,
        method: PasswordMethod,
        mount: &MountPath,
        username: &Name,
        password: &SecretText,
    ) -> Result<TokenLease, VaultAccountError> {
        let signed_in = self
            .inner
            .client
            .sign_in_password(&self.inner.server, method, mount, username, password)
            .await?;
        self.keep(signed_in).await
    }

    /// Signs in through OIDC in the browser.
    ///
    /// # Errors
    ///
    /// [`VaultAccountError`].
    pub async fn sign_in_oidc(
        &self,
        mount: &MountPath,
        role: Option<&Name>,
        redirect: RedirectUri,
        wait: Duration,
        opener: &dyn UrlOpener,
    ) -> Result<TokenLease, VaultAccountError> {
        let signed_in = self
            .inner
            .client
            .sign_in_oidc(&self.inner.server, mount, role, redirect, wait, opener)
            .await?;
        self.keep(signed_in).await
    }

    /// Runs `work` with the token, read from the store now and dropped (wiped) when it returns.
    ///
    /// # Errors
    ///
    /// [`VaultAccountError::NotSignedIn`] when no token is kept; what `work` returns.
    pub async fn with_token<T>(
        &self,
        work: impl AsyncFnOnce(&VaultClient, &VaultServer, &VaultToken) -> Result<T, VaultClientError>,
    ) -> Result<T, VaultAccountError> {
        let token = self
            .inner
            .store
            .load(&self.inner.server)
            .await?
            .ok_or(VaultAccountError::NotSignedIn)?;
        let result = work(&self.inner.client, &self.inner.server, &token).await;
        drop(token);
        Ok(result?)
    }

    /// Signs out: stops the renewal, revokes the token at the server and forgets it here. It is
    /// forgotten also when the server could not revoke it ([`VaultAccountError::NotRevoked`]).
    ///
    /// # Errors
    ///
    /// [`VaultAccountError`].
    pub async fn sign_out(&self) -> Result<(), VaultAccountError> {
        self.stop_renewal();
        self.inner.set_lease(None);
        let Some(token) = self.inner.store.load(&self.inner.server).await? else {
            return Ok(());
        };
        let revoked = self
            .inner
            .client
            .revoke_self(&self.inner.server, &token)
            .await;
        drop(token);
        self.inner.store.delete(&self.inner.server).await?;
        match revoked {
            Ok(()) => Ok(()),
            // Already invalid at the server: nothing left to revoke.
            Err(error) if refused(&error) => Ok(()),
            Err(source) => Err(VaultAccountError::NotRevoked { source }),
        }
    }

    /// Keeps a sign-in's token and starts its renewal.
    async fn keep(&self, signed_in: SignedIn) -> Result<TokenLease, VaultAccountError> {
        self.inner
            .store
            .store(&self.inner.server, &signed_in.token)
            .await?;
        let lease = signed_in.lease;
        drop(signed_in);
        self.signed_in(lease);
        Ok(lease)
    }

    fn signed_in(&self, lease: TokenLease) {
        self.inner.set_lease(Some(lease));
        self.stop_renewal();
        let task = tokio::spawn(renew(Arc::clone(&self.inner), lease));
        *self.renewal.lock().unwrap_or_else(PoisonError::into_inner) = Some(task);
    }

    fn stop_renewal(&self) {
        if let Some(task) = self
            .renewal
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
        {
            task.abort();
        }
    }
}

/// Whether Vault refused the token itself (revoked or expired).
fn refused(error: &VaultClientError) -> bool {
    matches!(
        error,
        VaultClientError::Vault(VaultFailure::Server {
            kind: ServerProblem::PermissionDenied,
            ..
        })
    )
}

/// The renewal timer of one sign-in.
async fn renew<S: TokenStore>(inner: Arc<Inner<S>>, first: TokenLease) {
    let wanted = first.ttl();
    let mut lease = first;
    loop {
        let Some(renew_at) = lease.renew_at() else {
            // It cannot be renewed: say when it ends, if it does.
            if let Some(expires_at) = lease.expires_at() {
                tokio::time::sleep_until(expires_at.into()).await;
                inner.set_lease(None);
                inner.event(AccountEvent::Expired);
            }
            return;
        };
        tokio::time::sleep_until(renew_at.into()).await;
        loop {
            let token = match inner.store.load(&inner.server).await {
                Ok(Some(token)) => token,
                Ok(None) => {
                    // Signed out elsewhere (another my-cm, the keyring manager).
                    inner.set_lease(None);
                    inner.event(AccountEvent::Expired);
                    return;
                }
                Err(error) => {
                    inner.event(AccountEvent::RenewalFailed {
                        error: error.into(),
                    });
                    if !wait_to_retry(&lease).await {
                        inner.set_lease(None);
                        inner.event(AccountEvent::Expired);
                        return;
                    }
                    continue;
                }
            };
            let renewed = inner
                .client
                .renew_self(&inner.server, &token, Some(wanted))
                .await;
            drop(token);
            match renewed {
                Ok(renewed) => {
                    lease = renewed.lease;
                    inner.set_lease(Some(lease));
                    debug!(ttl_secs = lease.ttl().as_secs(), "vault token renewed");
                    inner.event(AccountEvent::Renewed { lease });
                    if renewed.capped {
                        inner.event(AccountEvent::RenewalCapped {
                            expires_at: lease.expires_at().map(Instant::from_std),
                        });
                    }
                    break;
                }
                Err(error) if refused(&error) => {
                    let _ = inner.store.delete(&inner.server).await;
                    inner.set_lease(None);
                    inner.event(AccountEvent::Expired);
                    return;
                }
                Err(error) => {
                    inner.event(AccountEvent::RenewalFailed {
                        error: error.into(),
                    });
                    if !wait_to_retry(&lease).await {
                        inner.set_lease(None);
                        inner.event(AccountEvent::Expired);
                        return;
                    }
                }
            }
        }
    }
}

/// Waits before a renewal is tried again: [`RETRY_EVERY`], or half the time left, at least a
/// second. False when the token expired meanwhile.
async fn wait_to_retry(lease: &TokenLease) -> bool {
    let now = std::time::Instant::now();
    let Some(expires_at) = lease.expires_at() else {
        tokio::time::sleep(RETRY_EVERY).await;
        return true;
    };
    let left = expires_at.saturating_duration_since(now);
    if left.is_zero() {
        return false;
    }
    let pause = (left / 2).clamp(Duration::from_secs(1), RETRY_EVERY);
    tokio::time::sleep(pause).await;
    !lease.is_expired(std::time::Instant::now())
}
