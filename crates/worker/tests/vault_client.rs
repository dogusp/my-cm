//! The vault-client helper, driven by the main process's [`VaultClient`] exactly as my-cm drives
//! it: the real `my-cm-worker` executable against an in-process fake Vault on the loopback
//! address (plain HTTP and TLS, modelled on `my-cm-hashivault`'s own fake server), and the test
//! worker for helpers that misbehave or try to break out of their confinement.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test helpers stop at the line that failed, as tests do"
)]

mod common;

use std::net::SocketAddr;
use std::path::Path;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http::{HeaderMap, Request, Response};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use my_cm_broker::{AttemptFailure, Broker, BrokerConfig, ConnectError, ListenError};
use my_cm_core::{
    AccountEvent, OpenLinkFailed, ServerTrust, TokenStore, TokenStoreError, UrlOpener,
    VaultAccount, VaultAccountError, VaultClient, VaultClientConfig, VaultClientError, VaultServer,
    VaultTimeouts, WorkerExit,
};
use my_cm_hashivault::oidc::{CallbackHost, RedirectUri};
use my_cm_hashivault::{
    KvEntry, MountPath, Name, Namespace, SecretPath, SecretText, SecretValue, SignRequest,
    Timeouts, TokenType, VaultAddress, VaultToken,
};
use my_cm_hostkeys::PublicKey;
use my_cm_ipc::vault::{
    CertificateInfo, KvField, PasswordMethod, ServerProblem, TlsProblem, VaultAnswer, VaultFailure,
    VersionInfo,
};
use my_cm_ipc::{BoundedString, BoundedVec, WipedText};
use my_cm_platform::portal::WebLink;
use ssh_key::PrivateKey;
use ssh_key::certificate::{Builder, CertType};
use ssh_key::private::{Ed25519Keypair, KeypairData};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

// ---------------------------------------------------------------------------------------------
// The fake server

/// One request the fake server saw.
#[derive(Debug, Clone)]
struct Seen {
    method: String,
    target: String,
    headers: HeaderMap,
    body: Vec<u8>,
}

/// The fake's answer: status, body.
type Reply = (u16, Vec<u8>);
type Handler = Arc<dyn Fn(&Seen) -> Reply + Send + Sync>;

fn json(status: u16, body: serde_json::Value) -> Reply {
    (status, serde_json::to_vec(&body).unwrap())
}

/// A fake Vault listening on `127.0.0.1`, with TLS when `tls` is given.
struct FakeVault {
    addr: SocketAddr,
    seen: Arc<Mutex<Vec<Seen>>>,
    connections: Arc<AtomicUsize>,
}

impl FakeVault {
    fn requests(&self) -> Vec<Seen> {
        self.seen.lock().unwrap().clone()
    }
}

async fn fake_vault(handler: Handler, tls: Option<tokio_rustls::TlsAcceptor>) -> FakeVault {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let connections = Arc::new(AtomicUsize::new(0));
    let (log, count) = (Arc::clone(&seen), Arc::clone(&connections));
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            count.fetch_add(1, Ordering::SeqCst);
            let (handler, log, tls) = (Arc::clone(&handler), Arc::clone(&log), tls.clone());
            tokio::spawn(async move {
                let service = service_fn(move |request: Request<Incoming>| {
                    let handler = Arc::clone(&handler);
                    let log = Arc::clone(&log);
                    async move {
                        let (parts, body) = request.into_parts();
                        let body = body.collect().await.unwrap().to_bytes().to_vec();
                        let request = Seen {
                            method: parts.method.to_string(),
                            target: parts.uri.to_string(),
                            headers: parts.headers,
                            body,
                        };
                        let (status, body) = handler(&request);
                        log.lock().unwrap().push(request);
                        let mut response = Response::new(Full::new(Bytes::from(body)));
                        *response.status_mut() = http::StatusCode::from_u16(status).unwrap();
                        Ok::<_, std::convert::Infallible>(response)
                    }
                });
                match tls {
                    Some(acceptor) => {
                        if let Ok(stream) = acceptor.accept(stream).await {
                            let _ = http1::Builder::new()
                                .serve_connection(TokioIo::new(stream), service)
                                .await;
                        }
                    }
                    None => {
                        let _ = http1::Builder::new()
                            .serve_connection(TokioIo::new(stream), service)
                            .await;
                    }
                }
            });
        }
    });
    FakeVault {
        addr,
        seen,
        connections,
    }
}

/// A server that answers nothing in particular: for helpers that never talk to it.
async fn idle_vault() -> FakeVault {
    fake_vault(Arc::new(|_| json(500, serde_json::json!({}))), None).await
}

// ---------------------------------------------------------------------------------------------
// The client

fn timeouts() -> VaultTimeouts {
    VaultTimeouts {
        start: Duration::from_secs(10),
        server: Timeouts {
            handshake: Duration::from_secs(5),
            request: Duration::from_secs(5),
        },
        shutdown_grace: Duration::from_secs(2),
    }
}

fn client_for(program: &Path, timeouts: VaultTimeouts) -> VaultClient {
    let manager = common::manager(common::fast_timeouts());
    let broker = Broker::new(BrokerConfig::default(), manager.resolver_helper())
        .expect("a valid broker configuration");
    let program = my_cm_sandbox::WorkerProgram::open(program).expect("the worker program opens");
    VaultClient::new(
        program,
        broker,
        VaultClientConfig {
            timeouts,
            ..VaultClientConfig::default()
        },
    )
    .expect("a valid configuration")
}

/// The client my-cm ships: the real helper.
fn client() -> VaultClient {
    client_for(&common::worker_program(), timeouts())
}

/// A client whose helper misbehaves as `behaviour` (with an `answer` file next to it, if given).
fn misbehaving(behaviour: &str, answer: Option<&[u8]>) -> (tempfile::TempDir, VaultClient) {
    let (folder, program) = common::test_worker(behaviour);
    if let Some(answer) = answer {
        std::fs::write(folder.path().join("answer"), answer).unwrap();
    }
    let client = client_for(&program, timeouts());
    (folder, client)
}

fn server(address: &str) -> VaultServer {
    VaultServer {
        address: VaultAddress::parse(address).unwrap(),
        namespace: None,
        trust: ServerTrust::System,
    }
}

fn http_server(fake: &FakeVault) -> VaultServer {
    server(&format!("http://{}", fake.addr))
}

fn token(text: &str) -> VaultToken {
    VaultToken::new(SecretText::copy_from(text)).unwrap()
}

fn mount(text: &str) -> MountPath {
    MountPath::parse(text).unwrap()
}

fn path(text: &str) -> SecretPath {
    SecretPath::parse(text).unwrap()
}

fn header<'a>(seen: &'a Seen, name: &str) -> Option<&'a str> {
    seen.headers.get(name).and_then(|v| v.to_str().ok())
}

/// The text of a helper's protocol break, or a panic naming what came instead.
fn protocol_break<T: std::fmt::Debug>(result: Result<T, VaultClientError>) -> String {
    match result {
        Err(VaultClientError::Protocol { what }) => what,
        other => panic!("expected a protocol break, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------------------------
// KV

fn kv_answer() -> Reply {
    json(
        200,
        serde_json::json!({"data": {
            "data": {"password": "pa55-word", "config": {"port": 5432}, "note\u{1b}[31m": "x"},
            "metadata": {"version": 4, "created_time": "2026-12-22T10:00:00Z", "deletion_time": "",
                         "destroyed": false, "custom_metadata": {"owner": "dba\u{202e}"}}
        }}),
    )
}

#[tokio::test]
async fn a_kv_read_goes_through_the_helper_with_the_token_in_its_header_only() {
    let fake = fake_vault(Arc::new(|_| kv_answer()), None).await;
    let mut server = http_server(&fake);
    server.namespace = Some(Namespace::parse("team/prod").unwrap());
    let secret = client()
        .kv_read(
            &server,
            &token("hvs.reader"),
            &mount("kv"),
            &path("db/admin"),
            Some(4),
        )
        .await
        .unwrap();

    let requests = fake.requests();
    assert_eq!(requests.len(), 1);
    let request = &requests[0];
    assert_eq!(request.method, "GET");
    assert_eq!(request.target, "/v1/kv/data/db/admin?version=4");
    assert_eq!(header(request, "x-vault-token"), Some("hvs.reader"));
    // Vault's own client sends a namespace with its trailing slash.
    assert_eq!(header(request, "x-vault-namespace"), Some("team/prod/"));
    assert_eq!(header(request, "x-vault-request"), Some("true"));

    match secret.fields.get("password") {
        Some(SecretValue::Text(text)) => assert_eq!(text.expose_secret(), "pa55-word"),
        other => panic!("{other:?}"),
    }
    match secret.fields.get("config") {
        Some(SecretValue::Json(text)) => assert_eq!(text.expose_secret(), r#"{"port":5432}"#),
        other => panic!("{other:?}"),
    }
    assert_eq!(secret.version.version, 4);
    // Names and metadata from the server arrive as plain text: nothing a terminal or the
    // interface would interpret.
    for name in secret.fields.keys() {
        assert!(!name.contains('\u{1b}'), "{name:?}");
    }
    let owner = secret.version.custom_metadata.get("owner").unwrap();
    assert!(!owner.contains('\u{202e}'), "{owner:?}");
}

#[tokio::test]
async fn metadata_and_listing() {
    let fake = fake_vault(
        Arc::new(|seen| {
            if seen.target.ends_with("?list=true") {
                json(200, serde_json::json!({"data": {"keys": ["db/", "web"]}}))
            } else {
                json(
                    200,
                    serde_json::json!({"data": {
                        "current_version": 2, "oldest_version": 1, "max_versions": 0,
                        "created_time": "2026-12-01T00:00:00Z", "updated_time": "2026-12-22T00:00:00Z",
                        "custom_metadata": null,
                        "versions": {
                            "1": {"created_time": "2026-12-01T00:00:00Z", "deletion_time": "", "destroyed": true},
                            "2": {"created_time": "2026-12-22T00:00:00Z", "deletion_time": "", "destroyed": false}
                        }
                    }}),
                )
            }
        }),
        None,
    )
    .await;
    let (client, server, reader) = (client(), http_server(&fake), token("hvs.reader"));
    let entries = client
        .kv_list(&server, &reader, &mount("secret"), &path("team"))
        .await
        .unwrap();
    assert_eq!(
        entries,
        vec![KvEntry::Folder("db".into()), KvEntry::Secret("web".into())]
    );
    let metadata = client
        .kv_metadata(&server, &reader, &mount("secret"), &path("team/web"))
        .await
        .unwrap();
    assert_eq!(metadata.current_version, 2);
    assert!(metadata.versions[&1].destroyed);
    assert!(!metadata.versions[&2].destroyed);
}

#[tokio::test]
async fn server_errors_are_typed_and_their_text_plain() {
    let fake = fake_vault(
        Arc::new(|_| {
            json(
                403,
                serde_json::json!({"errors": ["permission denied\u{1b}]0;owned\u{7}"]}),
            )
        }),
        None,
    )
    .await;
    let error = client()
        .kv_read(
            &http_server(&fake),
            &token("hvs.x"),
            &mount("kv"),
            &path("a"),
            None,
        )
        .await
        .unwrap_err();
    match &error {
        VaultClientError::Vault(VaultFailure::Server { kind, status, .. }) => {
            assert_eq!(*kind, ServerProblem::PermissionDenied);
            assert_eq!(*status, 403);
        }
        other => panic!("{other:?}"),
    }
    let shown = error.to_string();
    assert!(shown.starts_with("permission denied (HTTP 403)"), "{shown}");
    assert!(
        !shown.contains('\u{1b}') && !shown.contains('\u{7}'),
        "{shown}"
    );
}

#[tokio::test]
async fn a_server_that_is_not_there_is_a_connect_error() {
    let port = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    };
    let error = client()
        .kv_read(
            &server(&format!("http://127.0.0.1:{port}")),
            &token("hvs.x"),
            &mount("kv"),
            &path("a"),
            None,
        )
        .await
        .unwrap_err();
    match error {
        VaultClientError::Connect(ConnectError::Unreachable(unreachable)) => {
            let failures: Vec<_> = unreachable.tried().map(|a| a.failure).collect();
            assert_eq!(failures, [AttemptFailure::Refused]);
        }
        other => panic!("{other:?}"),
    }
}

// ---------------------------------------------------------------------------------------------
// Tokens

#[tokio::test]
async fn a_password_sign_in_then_lookup_renew_and_revoke() {
    let fake = fake_vault(
        Arc::new(|seen| match (seen.method.as_str(), seen.target.as_str()) {
            ("POST", "/v1/auth/userpass/login/alice") => json(
                200,
                serde_json::json!({"auth": {"client_token": "hvs.alice", "lease_duration": 3600,
                                            "renewable": true, "token_type": "service"}}),
            ),
            ("GET", "/v1/auth/token/lookup-self") => json(
                200,
                serde_json::json!({"data": {"ttl": 3500, "renewable": true, "type": "service",
                                            "display_name": "userpass-alice\u{1b}[1m"}}),
            ),
            ("POST", "/v1/auth/token/renew-self") => json(
                200,
                serde_json::json!({"auth": {"client_token": "hvs.alice", "lease_duration": 600,
                                            "renewable": true}}),
            ),
            ("POST", "/v1/auth/token/revoke-self") => (204, Vec::new()),
            _ => json(404, serde_json::json!({"errors": []})),
        }),
        None,
    )
    .await;
    let (client, server) = (client(), http_server(&fake));
    let password = SecretText::copy_from("correct horse");
    let signed_in = client
        .sign_in_password(
            &server,
            PasswordMethod::Userpass,
            &mount("userpass"),
            &Name::parse("alice").unwrap(),
            &password,
        )
        .await
        .unwrap();
    assert_eq!(signed_in.token.expose_secret(), "hvs.alice");
    assert_eq!(signed_in.lease.ttl(), Duration::from_secs(3600));
    assert_eq!(signed_in.token_type, TokenType::Service);

    let status = client.lookup_self(&server, &signed_in.token).await.unwrap();
    assert_eq!(status.lease.ttl(), Duration::from_secs(3500));
    assert!(!status.display_name.contains('\u{1b}'));
    assert!(status.display_name.starts_with("userpass-alice"));

    let renewed = client
        .renew_self(&server, &signed_in.token, Some(Duration::from_secs(3600)))
        .await
        .unwrap();
    assert!(renewed.capped, "600 s of the 3600 asked");
    client.revoke_self(&server, &signed_in.token).await.unwrap();

    let requests = fake.requests();
    // The password only in the sign-in's body, the token only in the headers of the others.
    let login = &requests[0];
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&login.body).unwrap()["password"],
        "correct horse"
    );
    assert_eq!(header(login, "x-vault-token"), None);
    for request in &requests[1..] {
        assert_eq!(header(request, "x-vault-token"), Some("hvs.alice"));
        assert!(!String::from_utf8_lossy(&request.body).contains("correct horse"));
    }
    let renew: serde_json::Value = serde_json::from_slice(&requests[2].body).unwrap();
    assert_eq!(renew["increment"], "3600s");
    // A connection per request, as each runs in its own helper.
    assert_eq!(fake.connections.load(Ordering::SeqCst), 4);
}

// ---------------------------------------------------------------------------------------------
// SSH certificates

fn ssh_key(seed: u8) -> PrivateKey {
    PrivateKey::new(
        KeypairData::Ed25519(Ed25519Keypair::from_seed(&[seed; 32])),
        "",
    )
    .unwrap()
}

fn public(private: &PrivateKey) -> PublicKey {
    PublicKey::from_wire(&private.public_key().to_bytes().unwrap()).unwrap()
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

const SERIAL: u64 = 0xc73f_26d2_3402_76aa;

/// A user certificate for `user` signed by `ca`, valid around now.
fn certificate(user: &PrivateKey, ca: &PrivateKey, principals: &[&str]) -> ssh_key::Certificate {
    let now = unix_now();
    let mut builder = Builder::new(
        [7u8; 16],
        user.public_key().key_data().clone(),
        now - 30,
        now + 600,
    )
    .unwrap();
    builder.serial(SERIAL).unwrap();
    builder.key_id("vault-userpass-alice").unwrap();
    builder.cert_type(CertType::User).unwrap();
    for principal in principals {
        builder.valid_principal(*principal).unwrap();
    }
    builder.extension("permit-pty", "").unwrap();
    builder.sign(ca).unwrap()
}

#[tokio::test]
async fn a_signed_certificate_is_checked_in_the_helper_and_again_in_the_main_process() {
    let (user, ca) = (ssh_key(1), ssh_key(2));
    let line = certificate(&user, &ca, &["alice"]).to_openssh().unwrap();
    let ca_line = ca.public_key().to_openssh().unwrap();
    let fake = fake_vault(
        Arc::new(move |seen| {
            if seen.target == "/v1/ssh-client-signer/public_key" {
                (200, format!("{ca_line}\n").into_bytes())
            } else {
                json(
                    200,
                    serde_json::json!({"data": {"serial_number": "c7:3f:26:d2:34:02:76:aa",
                                                "signed_key": format!("{line}\n")}}),
                )
            }
        }),
        None,
    )
    .await;
    let (client, server) = (client(), http_server(&fake));
    let signer = mount("ssh-client-signer");
    let ca_key = client.ssh_ca_public_key(&server, &signer).await.unwrap();
    assert_eq!(ca_key, public(&ca));

    let request = SignRequest::new(public(&user), vec!["alice".into()]);
    let role = Name::parse("my-cm").unwrap();
    let signed = client
        .ssh_sign(
            &server,
            &token("hvs.signer"),
            &signer,
            &role,
            &request,
            Some(&ca_key),
        )
        .await
        .unwrap();
    assert_eq!(signed.serial(), SERIAL);
    assert_eq!(signed.principals(), ["alice"]);
    let body: serde_json::Value = serde_json::from_slice(&fake.requests()[1].body).unwrap();
    assert_eq!(body["valid_principals"], "alice");
    assert_eq!(body["cert_type"], "user");

    // Another CA than the one expected: refused (by the helper, before the main process).
    let error = client
        .ssh_sign(
            &server,
            &token("hvs.signer"),
            &signer,
            &role,
            &request,
            Some(&public(&user)),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(error, VaultClientError::Vault(VaultFailure::Certificate(_))),
        "{error:?}"
    );
}

// ---------------------------------------------------------------------------------------------
// TLS

struct TestCa {
    issuer: rcgen::Issuer<'static, rcgen::KeyPair>,
    pem: String,
}

fn test_ca(name: &str) -> TestCa {
    let key = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, name);
    let certificate = params.self_signed(&key).unwrap();
    TestCa {
        pem: certificate.pem(),
        issuer: rcgen::Issuer::new(params, key),
    }
}

fn acceptor(ca: &TestCa, names: &[&str]) -> tokio_rustls::TlsAcceptor {
    let key = rcgen::KeyPair::generate().unwrap();
    let params =
        rcgen::CertificateParams::new(names.iter().map(|n| (*n).to_owned()).collect::<Vec<_>>())
            .unwrap();
    let certificate = params.signed_by(&key, &ca.issuer).unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![certificate.der().clone()],
            rustls_pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into()),
        )
        .unwrap();
    tokio_rustls::TlsAcceptor::from(Arc::new(config))
}

fn lookup_answer() -> Handler {
    Arc::new(|_| {
        json(
            200,
            serde_json::json!({"data": {"ttl": 0, "renewable": false, "type": "service"}}),
        )
    })
}

#[tokio::test]
async fn tls_is_verified_against_the_users_ca_by_name_and_by_address() {
    let ca = test_ca("my-cm test CA");
    let fake = fake_vault(
        lookup_answer(),
        Some(acceptor(&ca, &["localhost", "127.0.0.1"])),
    )
    .await;
    let client = client();
    let port = fake.addr.port();
    for address in [
        format!("https://localhost:{port}"),
        format!("https://127.0.0.1:{port}"),
    ] {
        let mut server = server(&address);
        server.trust = ServerTrust::CaFile(ca.pem.clone().into_bytes());
        let status = client.lookup_self(&server, &token("hvs.root")).await;
        assert!(status.is_ok(), "{address}: {status:?}");
    }

    // The system's store does not know the test CA; another CA is not this one.
    let error = client
        .lookup_self(
            &server(&format!("https://localhost:{port}")),
            &token("hvs.root"),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(
            error,
            VaultClientError::Vault(VaultFailure::Tls(TlsProblem::UnknownIssuer))
        ),
        "{error:?}"
    );
    let mut other = server(&format!("https://localhost:{port}"));
    other.trust = ServerTrust::CaFile(test_ca("another test CA").pem.into_bytes());
    let error = client
        .lookup_self(&other, &token("hvs.root"))
        .await
        .unwrap_err();
    assert!(
        matches!(
            error,
            VaultClientError::Vault(VaultFailure::Tls(TlsProblem::UnknownIssuer))
        ),
        "{error:?}"
    );
}

#[tokio::test]
async fn a_ca_file_above_its_bound_is_refused_before_any_connection() {
    let fake = idle_vault().await;
    let mut server = server(&format!("https://127.0.0.1:{}", fake.addr.port()));
    server.trust = ServerTrust::CaFile(vec![b'A'; my_cm_ipc::vault::MAX_CA_FILE_BYTES + 1]);
    let error = client()
        .lookup_self(&server, &token("hvs.root"))
        .await
        .unwrap_err();
    assert!(
        matches!(error, VaultClientError::OutOfBounds { what: "CA file" }),
        "{error:?}"
    );
    assert_eq!(fake.connections.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_certificate_for_another_name_is_refused() {
    let ca = test_ca("my-cm test CA");
    let fake = fake_vault(lookup_answer(), Some(acceptor(&ca, &["vault.example"]))).await;
    let mut server = server(&format!("https://127.0.0.1:{}", fake.addr.port()));
    server.trust = ServerTrust::CaFile(ca.pem.into_bytes());
    let error = client()
        .lookup_self(&server, &token("hvs.root"))
        .await
        .unwrap_err();
    assert!(
        matches!(
            error,
            VaultClientError::Vault(VaultFailure::Tls(TlsProblem::WrongName))
        ),
        "{error:?}"
    );
}

// ---------------------------------------------------------------------------------------------
// OIDC

/// A fake Vault's OIDC role `dev` on mount `oidc`, for `redirect`.
fn oidc_vault(redirect: String) -> Handler {
    let nonce = Arc::new(Mutex::new(String::new()));
    Arc::new(move |request| {
        if request.target == "/v1/auth/oidc/oidc/auth_url" {
            let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
            assert_eq!(body["redirect_uri"], redirect.as_str());
            *nonce.lock().unwrap() = body["client_nonce"].as_str().unwrap().to_owned();
            let auth_url = format!(
                "https://idp.example/auth?client_id=vault&state=st-42&nonce=n&redirect_uri={}",
                redirect.replace(':', "%3A").replace('/', "%2F")
            );
            return json(200, serde_json::json!({"data": {"auth_url": auth_url}}));
        }
        let expected = format!(
            "/v1/auth/oidc/oidc/callback?state=st-42&code=the-code&client_nonce={}",
            nonce.lock().unwrap()
        );
        if request.target == expected {
            json(
                200,
                serde_json::json!({"auth": {"client_token": "hvs.oidc", "lease_duration": 3600,
                                            "renewable": true}}),
            )
        } else {
            json(400, serde_json::json!({"errors": ["invalid client_nonce"]}))
        }
    })
}

/// A browser that records what it was asked to open and comes back to the callback, as the
/// identity provider would send it, unless `stay_away`.
struct Browser {
    opened: Arc<Mutex<Vec<String>>>,
    callback: Option<(u16, String)>,
}

impl UrlOpener for Browser {
    fn open(
        &self,
        link: WebLink,
    ) -> Pin<Box<dyn Future<Output = Result<(), OpenLinkFailed>> + Send + '_>> {
        self.opened.lock().unwrap().push(link.as_str().to_owned());
        if let Some((port, host)) = self.callback.clone() {
            tokio::spawn(async move {
                let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
                    .await
                    .unwrap();
                let request = format!(
                    "GET /oidc/callback?state=st-42&code=the-code HTTP/1.1\r\nHost: {host}\r\n\r\n"
                );
                stream.write_all(request.as_bytes()).await.unwrap();
                let mut answer = Vec::new();
                stream.read_to_end(&mut answer).await.unwrap();
                assert!(answer.starts_with(b"HTTP/1.1 200"), "{answer:?}");
            });
        }
        Box::pin(async { Ok(()) })
    }
}

/// A port nobody listens on right now.
fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

#[tokio::test]
async fn an_oidc_sign_in_through_the_helper_from_start_to_end() {
    for host in [CallbackHost::Ipv4Loopback, CallbackHost::Localhost] {
        let port = free_port();
        let redirect = RedirectUri::new(host, port).unwrap();
        let fake = fake_vault(oidc_vault(redirect.as_string()), None).await;
        let opened = Arc::new(Mutex::new(Vec::new()));
        let host_header = match host {
            CallbackHost::Ipv4Loopback => format!("127.0.0.1:{port}"),
            CallbackHost::Localhost => format!("localhost:{port}"),
        };
        let browser = Browser {
            opened: Arc::clone(&opened),
            callback: Some((port, host_header)),
        };
        let signed_in = client()
            .sign_in_oidc(
                &http_server(&fake),
                &mount("oidc"),
                Some(&Name::parse("dev").unwrap()),
                redirect,
                Duration::from_secs(30),
                &browser,
            )
            .await
            .unwrap();
        assert_eq!(signed_in.token.expose_secret(), "hvs.oidc");
        let opened = opened.lock().unwrap();
        assert_eq!(opened.len(), 1);
        assert!(opened[0].starts_with("https://idp.example/auth?"));
        // Begun on the first connection, completed on a second the broker made.
        assert_eq!(fake.connections.load(Ordering::SeqCst), 2);
    }
}

#[tokio::test]
async fn a_sign_in_whose_port_is_taken_fails_before_any_helper() {
    let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = taken.local_addr().unwrap().port();
    let fake = idle_vault().await;
    let browser = Browser {
        opened: Arc::default(),
        callback: None,
    };
    let error = client()
        .sign_in_oidc(
            &http_server(&fake),
            &mount("oidc"),
            None,
            RedirectUri::new(CallbackHost::Ipv4Loopback, port).unwrap(),
            Duration::from_secs(5),
            &browser,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(error, VaultClientError::Listen(ListenError::InUse { .. })),
        "{error:?}"
    );
    assert!(browser.opened.lock().unwrap().is_empty());
}

// ---------------------------------------------------------------------------------------------
// The account

/// Tokens kept in memory, as the Secret Service keeps them.
#[derive(Default, Clone)]
struct MemoryStore(Arc<Mutex<Option<String>>>);

impl TokenStore for MemoryStore {
    async fn load(&self, _server: &VaultServer) -> Result<Option<VaultToken>, TokenStoreError> {
        Ok(self.0.lock().unwrap().as_deref().map(token))
    }
    async fn store(
        &self,
        _server: &VaultServer,
        token: &VaultToken,
    ) -> Result<(), TokenStoreError> {
        *self.0.lock().unwrap() = Some(token.expose_secret().to_owned());
        Ok(())
    }
    async fn delete(&self, _server: &VaultServer) -> Result<(), TokenStoreError> {
        *self.0.lock().unwrap() = None;
        Ok(())
    }
}

async fn next_event(events: &mut tokio::sync::mpsc::Receiver<AccountEvent>) -> AccountEvent {
    tokio::time::timeout(Duration::from_secs(20), events.recv())
        .await
        .expect("an event in time")
        .expect("the account is alive")
}

#[tokio::test]
async fn an_account_keeps_its_token_renews_it_while_used_and_revokes_it_at_sign_out() {
    let renewals = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&renewals);
    let fake = fake_vault(
        Arc::new(move |seen| match seen.target.as_str() {
            "/v1/auth/userpass/login/alice" => json(
                200,
                serde_json::json!({"auth": {"client_token": "hvs.alice", "lease_duration": 3,
                                            "renewable": true}}),
            ),
            "/v1/auth/token/renew-self" => {
                // The first renewal gets all it asked; the second is capped by the maximum.
                let ttl = if counter.fetch_add(1, Ordering::SeqCst) == 0 {
                    3
                } else {
                    2
                };
                json(
                    200,
                    serde_json::json!({"auth": {"client_token": "hvs.alice", "lease_duration": ttl,
                                                "renewable": true}}),
                )
            }
            "/v1/kv/data/app" => kv_answer(),
            "/v1/auth/token/revoke-self" => (204, Vec::new()),
            _ => json(404, serde_json::json!({"errors": []})),
        }),
        None,
    )
    .await;
    let store = MemoryStore::default();
    let (account, mut events) =
        VaultAccount::new(Arc::new(client()), http_server(&fake), store.clone());
    assert!(matches!(
        account
            .with_token(async |client, server, token| {
                client
                    .kv_read(server, token, &mount("kv"), &path("app"), None)
                    .await
            })
            .await,
        Err(VaultAccountError::NotSignedIn)
    ));
    let lease = account
        .sign_in_password(
            PasswordMethod::Userpass,
            &mount("userpass"),
            &Name::parse("alice").unwrap(),
            &SecretText::copy_from("correct horse"),
        )
        .await
        .unwrap();
    assert_eq!(lease.ttl(), Duration::from_secs(3));
    assert_eq!(store.0.lock().unwrap().as_deref(), Some("hvs.alice"));

    // Read from the store at the moment of use.
    let secret = account
        .with_token(async |client, server, token| {
            client
                .kv_read(server, token, &mount("kv"), &path("app"), None)
                .await
        })
        .await
        .unwrap();
    assert!(secret.fields.contains_key("password"));

    // Renewed at two thirds of its life, asking for the first lease again.
    assert!(matches!(
        next_event(&mut events).await,
        AccountEvent::Renewed { .. }
    ));
    match next_event(&mut events).await {
        AccountEvent::Renewed { lease } => assert_eq!(lease.ttl(), Duration::from_secs(2)),
        other => panic!("{other:?}"),
    }
    assert!(matches!(
        next_event(&mut events).await,
        AccountEvent::RenewalCapped { .. }
    ));
    let renew = fake
        .requests()
        .into_iter()
        .find(|seen| seen.target == "/v1/auth/token/renew-self")
        .unwrap();
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&renew.body).unwrap()["increment"],
        "3s"
    );

    account.sign_out().await.unwrap();
    assert_eq!(store.0.lock().unwrap().as_deref(), None);
    assert!(account.lease().is_none());
    let revoke = fake
        .requests()
        .into_iter()
        .find(|seen| seen.target == "/v1/auth/token/revoke-self")
        .unwrap();
    assert_eq!(header(&revoke, "x-vault-token"), Some("hvs.alice"));
}

#[tokio::test]
async fn a_token_revoked_elsewhere_ends_the_sign_in() {
    let fake = fake_vault(
        Arc::new(|seen| match seen.target.as_str() {
            "/v1/auth/token/lookup-self" => json(
                200,
                serde_json::json!({"data": {"ttl": 3, "renewable": true, "type": "service"}}),
            ),
            _ => json(403, serde_json::json!({"errors": ["permission denied"]})),
        }),
        None,
    )
    .await;
    let store = MemoryStore::default();
    let (account, mut events) =
        VaultAccount::new(Arc::new(client()), http_server(&fake), store.clone());
    account.sign_in_token(token("hvs.given")).await.unwrap();
    assert_eq!(store.0.lock().unwrap().as_deref(), Some("hvs.given"));
    assert!(matches!(
        next_event(&mut events).await,
        AccountEvent::Expired
    ));
    assert_eq!(store.0.lock().unwrap().as_deref(), None);
    assert!(account.lease().is_none());
    // Signing out after that has nothing left to revoke.
    account.sign_out().await.unwrap();
}

#[tokio::test]
async fn renewals_that_fail_are_tried_again_until_the_token_expires() {
    let fake = fake_vault(
        Arc::new(|seen| match seen.target.as_str() {
            "/v1/auth/token/lookup-self" => json(
                200,
                serde_json::json!({"data": {"ttl": 4, "renewable": true, "type": "service"}}),
            ),
            _ => json(503, serde_json::json!({"errors": ["Vault is sealed"]})),
        }),
        None,
    )
    .await;
    let store = MemoryStore::default();
    let (account, mut events) =
        VaultAccount::new(Arc::new(client()), http_server(&fake), store.clone());
    account.sign_in_token(token("hvs.given")).await.unwrap();
    let mut failures = 0;
    loop {
        match next_event(&mut events).await {
            AccountEvent::RenewalFailed { error } => {
                assert!(
                    matches!(
                        error,
                        VaultAccountError::Client(VaultClientError::Vault(VaultFailure::Server {
                            status: 503,
                            ..
                        }))
                    ),
                    "{error:?}"
                );
                failures += 1;
            }
            AccountEvent::Expired => break,
            other => panic!("{other:?}"),
        }
    }
    assert!(failures >= 1);
    assert!(account.lease().is_none());
    // A server that failed is not one that refused: the token stays kept.
    assert_eq!(store.0.lock().unwrap().as_deref(), Some("hvs.given"));
}

#[tokio::test]
async fn at_start_a_kept_token_is_taken_up_only_if_vault_still_takes_it() {
    let fake = fake_vault(
        Arc::new(|seen| match header(seen, "x-vault-token") {
            Some("hvs.valid") => json(
                200,
                serde_json::json!({"data": {"ttl": 0, "renewable": false, "type": "service",
                                            "display_name": "token"}}),
            ),
            _ => json(403, serde_json::json!({"errors": ["permission denied"]})),
        }),
        None,
    )
    .await;
    let client = Arc::new(client());
    for (kept, taken_up) in [
        (None, false),
        (Some("hvs.valid"), true),
        (Some("hvs.revoked"), false),
    ] {
        let store = MemoryStore::default();
        *store.0.lock().unwrap() = kept.map(String::from);
        let (account, _events) =
            VaultAccount::new(Arc::clone(&client), http_server(&fake), store.clone());
        let status = account.resume().await.unwrap();
        assert_eq!(status.is_some(), taken_up, "{kept:?}");
        assert_eq!(account.lease().is_some(), taken_up, "{kept:?}");
        // A token Vault refuses is forgotten.
        let left = store.0.lock().unwrap().clone();
        assert_eq!(
            left.as_deref(),
            if taken_up { kept } else { None },
            "{kept:?}"
        );
    }
}

#[tokio::test]
async fn a_sign_out_that_cannot_reach_the_server_still_forgets_the_token() {
    let port = free_port();
    let store = MemoryStore::default();
    store.0.lock().unwrap().replace("hvs.kept".into());
    let (account, _events) = VaultAccount::new(
        Arc::new(client()),
        server(&format!("http://127.0.0.1:{port}")),
        store.clone(),
    );
    let error = account.sign_out().await.unwrap_err();
    assert!(
        matches!(error, VaultAccountError::NotRevoked { .. }),
        "{error:?}"
    );
    assert_eq!(store.0.lock().unwrap().as_deref(), None);
}

// ---------------------------------------------------------------------------------------------
// Confinement

#[tokio::test]
async fn a_helper_that_claims_confinement_without_it_is_caught() {
    let fake = idle_vault().await;
    let (_folder, client) = misbehaving("vault-claims-full", None);
    let error = client
        .lookup_self(&http_server(&fake), &token("hvs.x"))
        .await
        .unwrap_err();
    assert!(
        matches!(error, VaultClientError::NotConfined { .. }),
        "{error:?}"
    );
}

#[tokio::test]
async fn a_forbidden_system_call_kills_the_helper() {
    let fake = idle_vault().await;
    let (_folder, client) = misbehaving("vault-forbidden-syscall", None);
    let error = client
        .lookup_self(&http_server(&fake), &token("hvs.x"))
        .await
        .unwrap_err();
    match error {
        VaultClientError::HelperEnded { exit } => {
            assert_eq!(exit, WorkerExit::StoppedBySandbox);
        }
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn the_confined_helper_can_open_no_file() {
    let fake = idle_vault().await;
    let (_folder, client) = misbehaving("vault-opens-files", None);
    let error = client
        .lookup_self(&http_server(&fake), &token("hvs.x"))
        .await
        .unwrap_err();
    match error {
        // 42: every open, and a creation, was refused with EACCES (43: one opened, 44: another
        // error).
        VaultClientError::HelperEnded { exit } => {
            assert_eq!(exit, WorkerExit::Failed { status: 42 });
        }
        other => panic!("{other:?}"),
    }
}

// ---------------------------------------------------------------------------------------------
// Hostile helpers

#[tokio::test]
async fn garbage_and_a_second_ready_are_protocol_breaks() {
    let fake = idle_vault().await;
    for behaviour in ["vault-garbage", "vault-ready-twice"] {
        let (_folder, client) = misbehaving(behaviour, None);
        let what = protocol_break(
            client
                .lookup_self(&http_server(&fake), &token("hvs.x"))
                .await,
        );
        assert!(!what.is_empty(), "{behaviour}");
    }
}

#[tokio::test]
async fn a_helper_that_never_answers_is_killed_at_the_deadline() {
    let fake = idle_vault().await;
    let (_folder, program) = common::test_worker("vault-silent");
    let mut short = timeouts();
    short.server = Timeouts {
        handshake: Duration::from_secs(1),
        request: Duration::from_secs(1),
    };
    let client = client_for(&program, short);
    let started = std::time::Instant::now();
    let error = client
        .lookup_self(&http_server(&fake), &token("hvs.x"))
        .await
        .unwrap_err();
    assert!(
        matches!(error, VaultClientError::TimedOut { .. }),
        "{error:?}"
    );
    // The deadline: the two timeouts and ten seconds for the helper's start and exit.
    assert!(started.elapsed() < Duration::from_secs(30));
}

#[tokio::test]
async fn answers_in_the_wrong_form_are_refused() {
    let fake = idle_vault().await;
    let (_unsealed_folder, unsealed) = misbehaving("vault-unsealed-answer", None);
    let what = protocol_break(
        unsealed
            .revoke_self(&http_server(&fake), &token("hvs.x"))
            .await,
    );
    assert!(what.contains("the answer"), "{what}");

    let (_oversized_folder, oversized) = misbehaving("vault-oversized-answer", None);
    let what = protocol_break(
        oversized
            .revoke_self(&http_server(&fake), &token("hvs.x"))
            .await,
    );
    assert!(what.contains("the answer"), "{what}");

    let (_garbage_folder, garbage) = misbehaving("vault-answer-file", Some(&[0xff; 64]));
    let what = protocol_break(
        garbage
            .revoke_self(&http_server(&fake), &token("hvs.x"))
            .await,
    );
    assert!(what.contains("the answer"), "{what}");

    // A well-formed answer to another operation.
    let revoked = VaultAnswer::Revoked.encode().unwrap();
    let (_wrong_folder, wrong) = misbehaving("vault-answer-file", Some(&revoked));
    let what = protocol_break(
        wrong
            .kv_read(
                &http_server(&fake),
                &token("hvs.x"),
                &mount("kv"),
                &path("a"),
                None,
            )
            .await,
    );
    assert!(what.contains("Revoked"), "{what}");
}

fn kv_secret_answer(names: &[&str]) -> Vec<u8> {
    let fields = names
        .iter()
        .map(|name| KvField {
            name: BoundedString::truncating(name),
            value: WipedText::copy_from("v").unwrap(),
            json: false,
        })
        .collect();
    VaultAnswer::KvSecret {
        fields: BoundedVec::new(fields).unwrap(),
        version: VersionInfo {
            version: 1,
            created_time: BoundedString::truncating("2026\u{1b}[31m"),
            deletion_time: BoundedString::truncating(""),
            destroyed: false,
            custom_metadata: BoundedVec::default(),
        },
    }
    .encode()
    .unwrap()
    .to_vec()
}

#[tokio::test]
async fn text_from_a_helper_is_made_plain_and_duplicates_are_refused() {
    let fake = idle_vault().await;
    let answer = kv_secret_answer(&["user\u{1b}]0;x\u{7}", "pass\u{202e}"]);
    let (_folder, client) = misbehaving("vault-answer-file", Some(&answer));
    let secret = client
        .kv_read(
            &http_server(&fake),
            &token("hvs.x"),
            &mount("kv"),
            &path("a"),
            None,
        )
        .await
        .unwrap();
    for name in secret.fields.keys() {
        assert!(
            name.chars().all(|c| !c.is_control() && c != '\u{202e}'),
            "{name:?}"
        );
    }
    assert!(!secret.version.created_time.contains('\u{1b}'));

    let answer = kv_secret_answer(&["same", "same"]);
    let (_twice_folder, twice) = misbehaving("vault-answer-file", Some(&answer));
    let what = protocol_break(
        twice
            .kv_read(
                &http_server(&fake),
                &token("hvs.x"),
                &mount("kv"),
                &path("a"),
                None,
            )
            .await,
    );
    assert!(what.contains("twice"), "{what}");

    let (_failure_folder, failing) = misbehaving("vault-hostile-failure", None);
    let error = failing
        .lookup_self(&http_server(&fake), &token("hvs.x"))
        .await
        .unwrap_err();
    let shown = error.to_string();
    assert!(matches!(
        error,
        VaultClientError::Vault(VaultFailure::Server { .. })
    ));
    assert!(
        shown.chars().all(|c| !c.is_control() && c != '\u{202e}'),
        "{shown:?}"
    );
}

fn certificate_answer(certificate: &ssh_key::Certificate, serial: u64) -> Vec<u8> {
    let principals = certificate
        .valid_principals()
        .iter()
        .map(|p| BoundedString::truncating(p))
        .collect();
    let extensions = certificate
        .extensions()
        .iter()
        .map(|(k, v)| (BoundedString::truncating(k), BoundedString::truncating(v)))
        .collect();
    VaultAnswer::Certificate(CertificateInfo {
        wire: BoundedVec::new(certificate.to_bytes().unwrap()).unwrap(),
        serial,
        key_id: BoundedString::truncating(certificate.key_id()),
        principals: BoundedVec::new(principals).unwrap(),
        valid_after: certificate.valid_after(),
        valid_before: certificate.valid_before(),
        extensions: BoundedVec::new(extensions).unwrap(),
        critical_options: BoundedVec::default(),
    })
    .encode()
    .unwrap()
    .to_vec()
}

#[tokio::test]
async fn a_certificate_from_the_helper_must_be_true_and_pass_every_check() {
    let fake = idle_vault().await;
    let (user, ca, stranger) = (ssh_key(1), ssh_key(2), ssh_key(3));
    let request = SignRequest::new(public(&user), vec!["alice".into()]);
    let sign = async |answer: Vec<u8>| {
        let (_folder, client) = misbehaving("vault-answer-file", Some(&answer));
        client
            .ssh_sign(
                &http_server(&fake),
                &token("hvs.x"),
                &mount("ssh"),
                &Name::parse("my-cm").unwrap(),
                &request,
                Some(&public(&ca)),
            )
            .await
    };

    // The truth passes.
    let good = certificate(&user, &ca, &["alice"]);
    let signed = sign(certificate_answer(&good, SERIAL)).await.unwrap();
    assert_eq!(signed.serial(), SERIAL);

    // A field misstated.
    let what = protocol_break(sign(certificate_answer(&good, SERIAL + 1)).await);
    assert!(what.contains("misstated"), "{what}");
    // A certificate for another key, by another CA, for another user.
    for bad in [
        certificate(&stranger, &ca, &["alice"]),
        certificate(&user, &stranger, &["alice"]),
        certificate(&user, &ca, &["root"]),
    ] {
        let what = protocol_break(sign(certificate_answer(&bad, SERIAL)).await);
        assert!(what.contains("fails a check"), "{what}");
    }
}

#[tokio::test]
async fn a_helper_cannot_make_the_main_process_open_a_page_or_connect() {
    let fake = idle_vault().await;
    // Outside a sign-in.
    let (_unasked_folder, unasked) = misbehaving("vault-open-url-unasked", None);
    let what = protocol_break(
        unasked
            .lookup_self(&http_server(&fake), &token("hvs.x"))
            .await,
    );
    assert!(what.contains("OpenUrl"), "{what}");

    // During a sign-in: a page that is not the sign-in's, and a connection before the page.
    for behaviour in ["vault-open-url-foreign", "vault-need-socket-early"] {
        let (_folder, client) = misbehaving(behaviour, None);
        let browser = Browser {
            opened: Arc::default(),
            callback: None,
        };
        let what = protocol_break(
            client
                .sign_in_oidc(
                    &http_server(&fake),
                    &mount("oidc"),
                    None,
                    RedirectUri::new(CallbackHost::Ipv4Loopback, free_port()).unwrap(),
                    Duration::from_secs(5),
                    &browser,
                )
                .await,
        );
        assert!(!what.is_empty(), "{behaviour}");
        assert!(browser.opened.lock().unwrap().is_empty(), "{behaviour}");
    }
    // One connection per request: the broker made no second one.
    assert_eq!(fake.connections.load(Ordering::SeqCst), 3);
}
