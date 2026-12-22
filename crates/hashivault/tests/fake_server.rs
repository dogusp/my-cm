//! The client against in-process fake servers: what it sends, how it follows or refuses
//! redirects, its bounds and timeouts, TLS verification, and an OIDC sign-in from start to end
//! with a scripted browser. No network: each server is the other end of an in-memory pipe, or a
//! listener on the loopback address for the OIDC callback.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test helpers stop at the line that failed, as tests do"
)]

use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http::{HeaderMap, Request, Response};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use my_cm_hashivault::{
    CallbackHost, Client, ClientConfig, Error, KvEntry, MountPath, Name, Namespace, OidcError,
    OpenUrl, RedirectUri, SecretPath, SecretText, ServerErrorKind, Stage, Timeouts, TlsError,
    Trust, VaultAddress, VaultToken, sign_in_oidc, wait_for_callback,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

/// One request the fake server saw.
#[derive(Debug, Clone)]
struct Seen {
    method: String,
    target: String,
    headers: HeaderMap,
    body: Vec<u8>,
}

/// The fake's answer: status, headers, body.
type Reply = (u16, Vec<(&'static str, String)>, Vec<u8>);
type Handler = Arc<dyn Fn(&Seen) -> Reply + Send + Sync>;

fn json_reply(status: u16, body: serde_json::Value) -> Reply {
    (status, Vec::new(), serde_json::to_vec(&body).unwrap())
}

/// Serves HTTP/1.1 with `handler` on one end of a pipe; returns the other end and the log.
fn fake(handler: Handler) -> (DuplexStream, Arc<Mutex<Vec<Seen>>>) {
    let (client, server) = tokio::io::duplex(1 << 20);
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&seen);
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
                let (status, headers, body) = handler(&request);
                log.lock().unwrap().push(request);
                let mut response = Response::new(Full::new(Bytes::from(body)));
                *response.status_mut() = http::StatusCode::from_u16(status).unwrap();
                for (name, value) in headers {
                    response
                        .headers_mut()
                        .insert(name, http::HeaderValue::from_str(&value).unwrap());
                }
                Ok::<_, std::convert::Infallible>(response)
            }
        });
        let _ = http1::Builder::new()
            .serve_connection(TokioIo::new(server), service)
            .await;
    });
    (client, seen)
}

fn config(address: &str) -> ClientConfig {
    ClientConfig {
        address: VaultAddress::parse(address).unwrap(),
        namespace: None,
        trust: test_ca().0,
        timeouts: Timeouts::default(),
    }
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

#[tokio::test]
async fn a_kv_read_sends_the_vault_headers_and_returns_the_fields() {
    let (stream, seen) = fake(Arc::new(|_| {
        json_reply(
            200,
            serde_json::json!({"data": {"data": {"password": "pa55-word"}, "metadata": {"version": 4, "created_time": "2026-12-22T10:00:00Z", "deletion_time": "", "destroyed": false}}}),
        )
    }));
    let mut config = config("http://127.0.0.1:8200");
    config.namespace = Some(Namespace::parse("team/prod").unwrap());
    let mut client = Client::connect(config, stream).await.unwrap();
    let secret = client
        .kv_read(
            &token("hvs.reader"),
            &mount("kv"),
            &path("db/admin"),
            Some(4),
        )
        .await
        .unwrap();
    assert_eq!(secret.fields["password"].expose_secret(), "pa55-word");
    assert_eq!(secret.version.version, 4);
    let seen = seen.lock().unwrap();
    let request = &seen[0];
    assert_eq!(request.method, "GET");
    assert_eq!(request.target, "/v1/kv/data/db/admin?version=4");
    assert_eq!(request.headers["x-vault-token"], "hvs.reader");
    assert_eq!(request.headers["x-vault-request"], "true");
    assert_eq!(request.headers["x-vault-namespace"], "team/prod/");
    assert_eq!(request.headers["host"], "127.0.0.1:8200");
}

#[tokio::test]
async fn listing_and_metadata() {
    let (stream, seen) = fake(Arc::new(|request| {
        if request.target.ends_with("?list=true") {
            json_reply(200, serde_json::json!({"data": {"keys": ["a", "b/"]}}))
        } else {
            json_reply(
                200,
                serde_json::json!({"data": {"current_version": 2, "oldest_version": 1, "versions": {"1": {"created_time": "2026-12-22T10:00:00Z", "deletion_time": "", "destroyed": false}}}}),
            )
        }
    }));
    let mut client = Client::connect(config("http://localhost:8200"), stream)
        .await
        .unwrap();
    let entries = client
        .kv_list(&token("t"), &mount("secret"), &path(""))
        .await
        .unwrap();
    assert_eq!(
        entries,
        vec![KvEntry::Secret("a".into()), KvEntry::Folder("b".into())]
    );
    let metadata = client
        .kv_metadata(&token("t"), &mount("secret"), &path("a"))
        .await
        .unwrap();
    assert_eq!(metadata.current_version, 2);
    let seen = seen.lock().unwrap();
    assert_eq!(seen[0].target, "/v1/secret/metadata?list=true");
    assert_eq!(seen[1].target, "/v1/secret/metadata/a");
}

#[tokio::test]
async fn userpass_sends_the_password_in_the_body_only() {
    let (stream, seen) = fake(Arc::new(|_| {
        json_reply(
            200,
            serde_json::json!({"auth": {"client_token": "hvs.new", "lease_duration": 3600, "renewable": true, "token_type": "service"}}),
        )
    }));
    let mut client = Client::connect(config("http://127.0.0.1:8200"), stream)
        .await
        .unwrap();
    let signed_in = client
        .sign_in_userpass(
            &mount("userpass"),
            &Name::parse("alice").unwrap(),
            &SecretText::copy_from("correct horse"),
        )
        .await
        .unwrap();
    assert_eq!(signed_in.token.expose_secret(), "hvs.new");
    assert_eq!(signed_in.lease.ttl(), Duration::from_secs(3600));
    let seen = seen.lock().unwrap();
    assert_eq!(seen[0].method, "POST");
    assert_eq!(seen[0].target, "/v1/auth/userpass/login/alice");
    assert!(!seen[0].target.contains("horse"));
    assert!(seen[0].headers.get("x-vault-token").is_none());
    let body: serde_json::Value = serde_json::from_slice(&seen[0].body).unwrap();
    assert_eq!(body, serde_json::json!({"password": "correct horse"}));
    assert_eq!(seen[0].headers["content-type"], "application/json");
}

#[tokio::test]
async fn renew_lookup_and_revoke() {
    let (stream, seen) = fake(Arc::new(|request| match request.target.as_str() {
        "/v1/auth/token/renew-self" => json_reply(
            200,
            serde_json::json!({"auth": {"client_token": "hvs.same", "lease_duration": 600, "renewable": true}}),
        ),
        "/v1/auth/token/lookup-self" => json_reply(
            200,
            serde_json::json!({"data": {"id": "hvs.same", "ttl": 500, "renewable": true, "type": "service"}}),
        ),
        _ => (204, Vec::new(), Vec::new()),
    }));
    let mut client = Client::connect(config("http://127.0.0.1:8200"), stream)
        .await
        .unwrap();
    let renewed = client
        .renew_self(&token("hvs.same"), Some(Duration::from_secs(3600)))
        .await
        .unwrap();
    assert!(renewed.capped, "600 s given for 3600 s asked");
    let info = client.lookup_self(&token("hvs.same")).await.unwrap();
    assert_eq!(info.lease.ttl(), Duration::from_secs(500));
    client.revoke_self(&token("hvs.same")).await.unwrap();
    let seen = seen.lock().unwrap();
    let body: serde_json::Value = serde_json::from_slice(&seen[0].body).unwrap();
    assert_eq!(body["increment"], "3600s");
    assert_eq!(seen[2].target, "/v1/auth/token/revoke-self");
}

#[tokio::test]
async fn statuses_become_typed_errors_with_escaped_messages() {
    let (stream, _) = fake(Arc::new(|request| {
        if request.target.contains("sealed") {
            json_reply(503, serde_json::json!({"errors": ["Vault is sealed"]}))
        } else {
            json_reply(
                403,
                serde_json::json!({"errors": ["permission denied\u{1b}[31m"]}),
            )
        }
    }));
    let mut client = Client::connect(config("http://127.0.0.1:8200"), stream)
        .await
        .unwrap();
    let error = client
        .kv_read(&token("t"), &mount("kv"), &path("x"), None)
        .await
        .unwrap_err();
    let Error::Server { kind, messages, .. } = &error else {
        panic!("{error:?}")
    };
    assert_eq!(*kind, ServerErrorKind::PermissionDenied);
    assert_eq!(messages.messages(), ["permission denied\\u{1b}[31m"]);
    let error = client
        .kv_read(&token("t"), &mount("kv"), &path("sealed"), None)
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        Error::Server {
            kind: ServerErrorKind::Unavailable,
            ..
        }
    ));
}

#[tokio::test]
async fn redirects_are_followed_on_the_same_server_only() {
    let (stream, seen) = fake(Arc::new(|request| match request.target.as_str() {
        "/v1/auth/userpass/login/alice" => (
            307,
            vec![(
                "location",
                "http://127.0.0.1:8200/v1/auth/userpass/login/alice?again=1".into(),
            )],
            Vec::new(),
        ),
        "/v1/auth/userpass/login/alice?again=1" => json_reply(
            200,
            serde_json::json!({"auth": {"client_token": "hvs.after-redirect", "lease_duration": 60, "renewable": false}}),
        ),
        "/v1/kv/data/away" => (
            307,
            vec![("location", "http://127.0.0.2:8200/v1/kv/data/away".into())],
            Vec::new(),
        ),
        _ => (
            307,
            vec![("location", "/v1/kv/data/loop".into())],
            Vec::new(),
        ),
    }));
    let mut client = Client::connect(config("http://127.0.0.1:8200"), stream)
        .await
        .unwrap();
    let signed_in = client
        .sign_in_userpass(
            &mount("userpass"),
            &Name::parse("alice").unwrap(),
            &SecretText::copy_from("pw"),
        )
        .await
        .unwrap();
    assert_eq!(signed_in.token.expose_secret(), "hvs.after-redirect");
    {
        let seen = seen.lock().unwrap();
        assert_eq!(seen[1].method, "POST");
        assert_eq!(seen[1].body, seen[0].body, "the body is sent again");
    }
    let error = client
        .kv_read(&token("t"), &mount("kv"), &path("away"), None)
        .await
        .unwrap_err();
    assert!(
        matches!(&error, Error::RedirectedElsewhere { target } if target.to_string() == "http://127.0.0.2:8200"),
        "{error:?}"
    );
    let error = client
        .kv_read(&token("t"), &mount("kv"), &path("loop"), None)
        .await
        .unwrap_err();
    assert!(matches!(error, Error::BadRedirect), "{error:?}");
}

/// A server that answers every request with `raw` bytes, then closes or stays silent.
fn raw_server(raw: Vec<u8>, close: bool) -> DuplexStream {
    let (client, mut server) = tokio::io::duplex(1 << 22);
    tokio::spawn(async move {
        let mut request = vec![0u8; 65536];
        let _ = server.read(&mut request).await;
        let _ = server.write_all(&raw).await;
        if close {
            let _ = server.shutdown().await;
        } else {
            std::future::pending::<()>().await;
        }
    });
    client
}

#[tokio::test]
async fn oversized_answers_are_refused() {
    let declared = format!(
        "HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n",
        (1 << 20) + 1
    )
    .into_bytes();
    let mut client = Client::connect(config("http://127.0.0.1:8200"), raw_server(declared, false))
        .await
        .unwrap();
    let error = client.lookup_self(&token("t")).await.unwrap_err();
    assert!(matches!(error, Error::ResponseTooLarge { .. }), "{error:?}");

    let mut chunked = b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n".to_vec();
    for _ in 0..20 {
        chunked.extend_from_slice(format!("{:x}\r\n", 65536).as_bytes());
        chunked.extend(std::iter::repeat_n(b'a', 65536));
        chunked.extend_from_slice(b"\r\n");
    }
    let mut client = Client::connect(config("http://127.0.0.1:8200"), raw_server(chunked, false))
        .await
        .unwrap();
    let error = client.lookup_self(&token("t")).await.unwrap_err();
    assert!(matches!(error, Error::ResponseTooLarge { .. }), "{error:?}");

    let mut headers = b"HTTP/1.1 200 OK\r\n".to_vec();
    for index in 0..4000 {
        headers.extend_from_slice(format!("x-filler-{index}: {}\r\n", "b".repeat(40)).as_bytes());
    }
    headers.extend_from_slice(b"content-length: 2\r\n\r\n{}");
    let mut client = Client::connect(config("http://127.0.0.1:8200"), raw_server(headers, false))
        .await
        .unwrap();
    let error = client.lookup_self(&token("t")).await.unwrap_err();
    assert!(matches!(error, Error::Http), "{error:?}");
}

#[tokio::test]
async fn truncated_and_garbage_answers_are_errors() {
    let truncated = b"HTTP/1.1 200 OK\r\ncontent-length: 100\r\n\r\n{\"data\":".to_vec();
    let mut client = Client::connect(config("http://127.0.0.1:8200"), raw_server(truncated, true))
        .await
        .unwrap();
    let error = client.lookup_self(&token("t")).await.unwrap_err();
    assert!(matches!(error, Error::Connection { .. }), "{error:?}");

    let garbage = b"SSH-2.0-OpenSSH_10.0\r\n".to_vec();
    let mut client = Client::connect(config("http://127.0.0.1:8200"), raw_server(garbage, true))
        .await
        .unwrap();
    let error = client.lookup_self(&token("t")).await.unwrap_err();
    assert!(matches!(error, Error::Http), "{error:?}");

    let not_json = b"HTTP/1.1 200 OK\r\ncontent-length: 21\r\n\r\n<html>hunter2</html>\n".to_vec();
    let mut client = Client::connect(config("http://127.0.0.1:8200"), raw_server(not_json, true))
        .await
        .unwrap();
    let error = client.lookup_self(&token("t")).await.unwrap_err();
    assert!(matches!(error, Error::Malformed(_)), "{error:?}");
    assert!(!error.to_string().contains("hunter2"));
}

#[tokio::test(start_paused = true)]
async fn a_silent_server_times_out() {
    let (client_side, _server_side) = tokio::io::duplex(1024);
    let mut config = config("http://127.0.0.1:8200");
    config.timeouts = Timeouts {
        handshake: Duration::from_secs(5),
        request: Duration::from_secs(7),
    };
    let mut client = Client::connect(config, client_side).await.unwrap();
    let error = client.lookup_self(&token("t")).await.unwrap_err();
    assert!(
        matches!(error, Error::Timeout { stage: Stage::Request, after } if after == Duration::from_secs(7)),
        "{error:?}"
    );

    let (client_side, _server_side) = tokio::io::duplex(1024);
    let mut https = config_https("vault.test");
    https.timeouts.handshake = Duration::from_secs(5);
    let error = Client::connect(https, client_side).await.unwrap_err();
    assert!(
        matches!(
            error,
            Error::Timeout {
                stage: Stage::Handshake,
                ..
            }
        ),
        "{error:?}"
    );
}

// ---------------------------------------------------------------------------------------------
// TLS

struct TestCa {
    issuer: rcgen::Issuer<'static, rcgen::KeyPair>,
    pem: String,
}

fn make_ca(name: &str) -> TestCa {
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

/// The CA every TLS test trusts, made once per test process.
fn test_ca() -> (Trust, &'static TestCa) {
    static CA: std::sync::OnceLock<TestCa> = std::sync::OnceLock::new();
    let ca = CA.get_or_init(|| make_ca("my-cm test CA"));
    (Trust::from_pem(ca.pem.as_bytes()).unwrap(), ca)
}

fn config_https(host: &str) -> ClientConfig {
    ClientConfig {
        address: VaultAddress::parse(&format!("https://{host}:8200")).unwrap(),
        namespace: None,
        trust: test_ca().0,
        timeouts: Timeouts::default(),
    }
}

/// A TLS server for `names` signed by `ca`, valid as given, answering one lookup.
fn tls_server(ca: &TestCa, names: &[&str], expired: bool) -> DuplexStream {
    let key = rcgen::KeyPair::generate().unwrap();
    let mut params =
        rcgen::CertificateParams::new(names.iter().map(|n| (*n).to_owned()).collect::<Vec<_>>())
            .unwrap();
    if expired {
        params.not_before = rcgen::date_time_ymd(2000, 1, 1);
        params.not_after = rcgen::date_time_ymd(2001, 1, 1);
    }
    let certificate = params.signed_by(&key, &ca.issuer).unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let server_config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![certificate.der().clone()],
            rustls_pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into()),
        )
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_config));
    let (client, server) = tokio::io::duplex(1 << 20);
    tokio::spawn(async move {
        let Ok(tls) = acceptor.accept(server).await else {
            return;
        };
        let service = service_fn(|_request: Request<Incoming>| async {
            let body = serde_json::to_vec(
                &serde_json::json!({"data": {"ttl": 0, "renewable": false, "type": "service"}}),
            )
            .unwrap();
            Ok::<_, std::convert::Infallible>(Response::new(Full::new(Bytes::from(body))))
        });
        let _ = http1::Builder::new()
            .serve_connection(TokioIo::new(tls), service)
            .await;
    });
    client
}

#[tokio::test]
async fn tls_is_verified() {
    let (_, ca) = test_ca();
    // A certificate of the trusted CA for the right name works.
    let mut client = Client::connect(
        config_https("vault.test"),
        tls_server(ca, &["vault.test"], false),
    )
    .await
    .unwrap();
    client.lookup_self(&token("t")).await.unwrap();
    // The wrong name.
    let error = Client::connect(
        config_https("vault.test"),
        tls_server(ca, &["other.test"], false),
    )
    .await
    .unwrap_err();
    assert!(
        matches!(error, Error::Tls(TlsError::WrongName)),
        "{error:?}"
    );
    // An IP address in the address is checked against the certificate's IP names.
    let error = Client::connect(
        config_https("127.0.0.1"),
        tls_server(ca, &["vault.test"], false),
    )
    .await
    .unwrap_err();
    assert!(
        matches!(error, Error::Tls(TlsError::WrongName)),
        "{error:?}"
    );
    let mut client = Client::connect(
        config_https("127.0.0.1"),
        tls_server(ca, &["127.0.0.1"], false),
    )
    .await
    .unwrap();
    client.lookup_self(&token("t")).await.unwrap();
    // Expired.
    let error = Client::connect(
        config_https("vault.test"),
        tls_server(ca, &["vault.test"], true),
    )
    .await
    .unwrap_err();
    assert!(matches!(error, Error::Tls(TlsError::Expired)), "{error:?}");
    // Another CA.
    let stranger = make_ca("another CA");
    let error = Client::connect(
        config_https("vault.test"),
        tls_server(&stranger, &["vault.test"], false),
    )
    .await
    .unwrap_err();
    assert!(
        matches!(error, Error::Tls(TlsError::UnknownIssuer)),
        "{error:?}"
    );
    // A CA impersonating the trusted one by its name, with another key: the signature fails.
    let impostor = make_ca("my-cm test CA");
    let error = Client::connect(
        config_https("vault.test"),
        tls_server(&impostor, &["vault.test"], false),
    )
    .await
    .unwrap_err();
    assert!(
        matches!(error, Error::Tls(TlsError::BadCertificate)),
        "{error:?}"
    );
    // The system store does not know the test CA either.
    if let Ok(system) = Trust::system() {
        let mut system_config = config_https("vault.test");
        system_config.trust = system;
        let error = Client::connect(system_config, tls_server(ca, &["vault.test"], false))
            .await
            .unwrap_err();
        assert!(
            matches!(error, Error::Tls(TlsError::UnknownIssuer)),
            "{error:?}"
        );
    }
}

/// Set in the child process of [`the_system_store_ignores_ssl_cert_file_and_dir`].
const ENVIRONMENT_CHILD: &str = "MY_CM_HASHIVAULT_ENVIRONMENT_CHILD";

/// `SSL_CERT_FILE` and `SSL_CERT_DIR` name a CA: the system store must not take it. Run in a
/// child process, the only sound way to give a test its own environment.
#[test]
fn the_system_store_ignores_ssl_cert_file_and_dir() {
    if std::env::var_os(ENVIRONMENT_CHILD).is_some() {
        environment_child();
        return;
    }
    let folder = tempfile::tempdir().unwrap();
    let directory = folder.path().join("certs");
    std::fs::create_dir(&directory).unwrap();
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "the_system_store_ignores_ssl_cert_file_and_dir",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(ENVIRONMENT_CHILD, "1")
        .env("SSL_CERT_FILE", folder.path().join("ca.pem"))
        .env("SSL_CERT_DIR", &directory)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "{stdout}{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(stdout.contains("environment check done"), "{stdout}");
}

#[allow(
    clippy::print_stdout,
    reason = "the parent process reads that the check ran"
)]
fn environment_child() {
    // The CA the environment names, written where SSL_CERT_FILE and SSL_CERT_DIR point.
    let ca = make_ca("environment CA");
    let file = std::env::var_os("SSL_CERT_FILE").unwrap();
    let directory = std::path::PathBuf::from(std::env::var_os("SSL_CERT_DIR").unwrap());
    std::fs::write(&file, &ca.pem).unwrap();
    std::fs::write(directory.join("environment-ca.pem"), &ca.pem).unwrap();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        // The file is good: trusted explicitly, the server is accepted.
        let mut explicit = config_https("vault.test");
        explicit.trust = Trust::from_pem(&std::fs::read(&file).unwrap()).unwrap();
        Client::connect(explicit, tls_server(&ca, &["vault.test"], false))
            .await
            .unwrap();
        // The system store does not take it from the environment.
        match Trust::system() {
            Ok(system) => {
                let mut config = config_https("vault.test");
                config.trust = system;
                let error = Client::connect(config, tls_server(&ca, &["vault.test"], false))
                    .await
                    .unwrap_err();
                assert!(
                    matches!(error, Error::Tls(TlsError::UnknownIssuer)),
                    "{error:?}"
                );
            }
            // No bundle on this system: the environment's CA was not taken either.
            Err(error) => assert_eq!(error, TlsError::NoSystemRoots),
        }
    });
    println!("environment check done");
}

// ---------------------------------------------------------------------------------------------
// OIDC

/// A browser that records the URL and does nothing else.
struct RecordingBrowser(Arc<Mutex<Option<String>>>);

impl OpenUrl for RecordingBrowser {
    fn open(&mut self, url: &str) -> Result<(), OidcError> {
        *self.0.lock().unwrap() = Some(url.to_owned());
        Ok(())
    }
}

/// A fake Vault OIDC method: remembers the client nonce, puts `state` into the auth URL, and
/// gives a token only for the right state, code and nonce.
fn oidc_vault(redirect: String) -> Handler {
    let nonce = Arc::new(Mutex::new(String::new()));
    Arc::new(move |request| {
        if request.target == "/v1/auth/oidc/oidc/auth_url" {
            let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
            assert_eq!(body["redirect_uri"], redirect.as_str());
            assert_eq!(body["role"], "dev");
            *nonce.lock().unwrap() = body["client_nonce"].as_str().unwrap().to_owned();
            let auth_url = format!(
                "https://idp.example/auth?client_id=vault&state=st-42&nonce=n&code_challenge=c&redirect_uri={}",
                redirect.replace(':', "%3A").replace('/', "%2F")
            );
            return json_reply(200, serde_json::json!({"data": {"auth_url": auth_url}}));
        }
        if request.method == "POST" && request.target == "/v1/auth/oidc/oidc/callback" {
            let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
            assert_eq!(body["id_token"], "id.tok.en");
            return (200, Vec::new(), b"<html></html>".to_vec());
        }
        let expected = format!(
            "/v1/auth/oidc/oidc/callback?state=st-42&code=the-code&client_nonce={}",
            nonce.lock().unwrap()
        );
        if request.target == expected {
            json_reply(
                200,
                serde_json::json!({"auth": {"client_token": "hvs.oidc", "lease_duration": 3600, "renewable": true}}),
            )
        } else {
            json_reply(400, serde_json::json!({"errors": ["invalid client_nonce"]}))
        }
    })
}

/// Listeners for a `localhost` redirect URI on one free port: `127.0.0.1`, and `::1` unless this
/// computer has no IPv6 loopback (as the broker will do it).
async fn localhost_listeners() -> (Vec<tokio::net::TcpListener>, u16) {
    loop {
        let v4 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = v4.local_addr().unwrap().port();
        match tokio::net::TcpListener::bind(("::1", port)).await {
            Ok(v6) => return (vec![v4, v6], port),
            Err(error) if error.kind() == std::io::ErrorKind::AddrNotAvailable => {
                return (vec![v4], port);
            }
            // The port is taken on ::1 by someone else: try another.
            Err(_) => {}
        }
    }
}

/// Sends one request to the callback listener as a browser would, and returns the status.
async fn browser_request(port: u16, raw: String) -> u16 {
    browser_request_to(std::net::Ipv4Addr::LOCALHOST.into(), port, raw).await
}

/// The same, to the listener on `ip`.
async fn browser_request_to(ip: std::net::IpAddr, port: u16, raw: String) -> u16 {
    let mut stream = tokio::net::TcpStream::connect((ip, port)).await.unwrap();
    stream.write_all(raw.as_bytes()).await.unwrap();
    let mut answer = Vec::new();
    stream.read_to_end(&mut answer).await.unwrap();
    let text = String::from_utf8_lossy(&answer);
    assert!(
        text.contains("content-security-policy: default-src 'none'"),
        "{text}"
    );
    text[9..12].parse().unwrap()
}

#[tokio::test]
async fn an_oidc_sign_in_from_start_to_end() {
    let (listeners, port) = localhost_listeners().await;
    let redirect = RedirectUri::new(CallbackHost::Localhost, port).unwrap();
    let handler = oidc_vault(redirect.as_string());
    let opened = Arc::new(Mutex::new(None));
    let mut browser = RecordingBrowser(Arc::clone(&opened));
    let host = format!("localhost:{port}");
    // The browser comes back on ::1 when it is there, as browsers try it first.
    let last = listeners.last().unwrap().local_addr().unwrap().ip();
    let browse = async {
        // Wait until the URL was "opened".
        loop {
            if opened.lock().unwrap().is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        // A stray page, a forged request with another state, a request for another host (DNS
        // rebinding), then the real return.
        assert_eq!(
            browser_request(
                port,
                format!("GET /favicon.ico HTTP/1.1\r\nHost: {host}\r\n\r\n")
            )
            .await,
            404
        );
        assert_eq!(
            browser_request(
                port,
                format!(
                    "GET /oidc/callback?state=forged&code=evil HTTP/1.1\r\nHost: {host}\r\n\r\n"
                )
            )
            .await,
            400
        );
        assert_eq!(
            browser_request(
                port,
                "GET /oidc/callback?state=st-42&code=evil HTTP/1.1\r\nHost: evil.example\r\n\r\n"
                    .into()
            )
            .await,
            404
        );
        assert_eq!(
            browser_request(
                port,
                "GET /oidc/callback?state=st-42&code=evil HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
                    .into()
            )
            .await,
            404
        );
        assert_eq!(
            browser_request_to(
                last,
                port,
                format!(
                    "GET /oidc/callback?state=st-42&code=the-code HTTP/1.1\r\nHost: {host}\r\n\r\n"
                )
            )
            .await,
            200
        );
    };
    let connect = {
        let handler = Arc::clone(&handler);
        async move || {
            let (stream, _) = fake(Arc::clone(&handler));
            Client::connect(config("http://127.0.0.1:8200"), stream).await
        }
    };
    let (oidc_mount, role) = (mount("oidc"), Name::parse("dev").unwrap());
    let sign_in = sign_in_oidc(
        connect,
        &oidc_mount,
        Some(&role),
        &redirect,
        &listeners,
        &mut browser,
        Duration::from_secs(30),
    );
    let (signed_in, ()) = tokio::join!(sign_in, browse);
    let signed_in = signed_in.unwrap();
    assert_eq!(signed_in.token.expose_secret(), "hvs.oidc");
    assert!(
        opened
            .lock()
            .unwrap()
            .as_deref()
            .unwrap()
            .starts_with("https://idp.example/auth?")
    );
}

#[tokio::test]
async fn oidc_form_post_and_provider_errors() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let redirect = RedirectUri::new(CallbackHost::Ipv4Loopback, port).unwrap();
    let handler = oidc_vault(redirect.as_string());
    let host = format!("127.0.0.1:{port}");

    // form_post: the browser posts the fields.
    let (stream, seen) = fake(Arc::clone(&handler));
    let mut client = Client::connect(config("http://127.0.0.1:8200"), stream)
        .await
        .unwrap();
    let pending = client
        .oidc_begin(
            &mount("oidc"),
            Some(&Name::parse("dev").unwrap()),
            &redirect,
        )
        .await
        .unwrap();
    let form = "state=st-42&code=the-code&id_token=id.tok.en";
    let post = format!(
        "POST /oidc/callback HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{form}",
        form.len()
    );
    // The page is written before the wait ends: the browser, still reading, gets all of it.
    let browser = tokio::spawn(browser_request(port, post));
    let callback = wait_for_callback(
        &pending,
        std::slice::from_ref(&listener),
        Duration::from_secs(30),
    )
    .await;
    assert_eq!(browser.await.unwrap(), 200);
    let signed_in = client
        .oidc_complete(&pending, callback.unwrap())
        .await
        .unwrap();
    assert_eq!(signed_in.token.expose_secret(), "hvs.oidc");
    assert_eq!(seen.lock().unwrap()[1].method, "POST");

    // The provider says no.
    let get = format!(
        "GET /oidc/callback?state=st-42&error=access_denied&error_description=user%20cancelled%1b HTTP/1.1\r\nHost: {host}\r\n\r\n"
    );
    let browser = tokio::spawn(browser_request(port, get));
    let result = wait_for_callback(
        &pending,
        std::slice::from_ref(&listener),
        Duration::from_secs(30),
    )
    .await;
    assert_eq!(browser.await.unwrap(), 200);
    let error = result.unwrap_err();
    let Error::Oidc(OidcError::Provider { error, description }) = &error else {
        panic!("{error:?}")
    };
    assert_eq!(error.to_string(), "access_denied");
    assert_eq!(description.to_string(), "user cancelled\\u{1b}");
}

#[tokio::test]
async fn oidc_refuses_bad_listeners_and_empty_auth_urls() {
    let (stream, _) = fake(Arc::new(|_| {
        json_reply(200, serde_json::json!({"data": {"auth_url": ""}}))
    }));
    let mut client = Client::connect(config("http://127.0.0.1:8200"), stream)
        .await
        .unwrap();
    let error = client
        .oidc_begin(&mount("oidc"), None, &RedirectUri::default())
        .await
        .unwrap_err();
    assert!(
        matches!(error, Error::Oidc(OidcError::NoAuthUrl)),
        "{error:?}"
    );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let wrong_port =
        RedirectUri::new(CallbackHost::Ipv4Loopback, port.wrapping_add(1).max(1)).unwrap();
    let handler = oidc_vault(wrong_port.as_string());
    let (stream, _) = fake(handler);
    let mut client = Client::connect(config("http://127.0.0.1:8200"), stream)
        .await
        .unwrap();
    let pending = client
        .oidc_begin(
            &mount("oidc"),
            Some(&Name::parse("dev").unwrap()),
            &wrong_port,
        )
        .await
        .unwrap();
    let error = wait_for_callback(
        &pending,
        std::slice::from_ref(&listener),
        Duration::from_secs(1),
    )
    .await
    .unwrap_err();
    assert!(
        matches!(error, Error::Oidc(OidcError::BadListener)),
        "{error:?}"
    );

    // No listener, ::1 alone, ::1 for a 127.0.0.1 redirect, or 127.0.0.2: all refused.
    let right_port = RedirectUri::new(CallbackHost::Ipv4Loopback, port).unwrap();
    let (stream, _) = fake(oidc_vault(right_port.as_string()));
    let mut client = Client::connect(config("http://127.0.0.1:8200"), stream)
        .await
        .unwrap();
    let pending = client
        .oidc_begin(
            &mount("oidc"),
            Some(&Name::parse("dev").unwrap()),
            &right_port,
        )
        .await
        .unwrap();
    let refused =
        |result: Result<_, Error>| matches!(result, Err(Error::Oidc(OidcError::BadListener)));
    assert!(refused(
        wait_for_callback(&pending, &[], Duration::from_secs(1)).await
    ));
    if let Ok(v6) = tokio::net::TcpListener::bind(("::1", port)).await {
        assert!(refused(
            wait_for_callback(&pending, std::slice::from_ref(&v6), Duration::from_secs(1)).await
        ));
        let both = [listener, v6];
        assert!(refused(
            wait_for_callback(&pending, &both, Duration::from_secs(1)).await
        ));
    }
    if let Ok(other) = tokio::net::TcpListener::bind(("127.0.0.2", port)).await {
        assert!(refused(
            wait_for_callback(
                &pending,
                std::slice::from_ref(&other),
                Duration::from_secs(1)
            )
            .await
        ));
    }
}

#[tokio::test]
async fn stray_requests_never_end_the_wait() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let redirect = RedirectUri::new(CallbackHost::Ipv4Loopback, port).unwrap();
    let (stream, _) = fake(oidc_vault(redirect.as_string()));
    let mut client = Client::connect(config("http://127.0.0.1:8200"), stream)
        .await
        .unwrap();
    let pending = client
        .oidc_begin(
            &mount("oidc"),
            Some(&Name::parse("dev").unwrap()),
            &redirect,
        )
        .await
        .unwrap();
    let host = format!("127.0.0.1:{port}");
    let flood = async {
        let request = format!("GET /oidc/callback?state=no HTTP/1.1\r\nHost: {host}\r\n\r\n");
        // A web page fetching the port in a loop, then the real return.
        for _ in 0..200 {
            let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
                .await
                .unwrap();
            stream.write_all(request.as_bytes()).await.unwrap();
            let mut sink = Vec::new();
            let _ = stream.read_to_end(&mut sink).await;
        }
        browser_request(
            port,
            format!(
                "GET /oidc/callback?state=st-42&code=the-code HTTP/1.1\r\nHost: {host}\r\n\r\n"
            ),
        )
        .await
    };
    // The longest timeout there is: shortened, never an overflow.
    let (result, status) = tokio::join!(
        wait_for_callback(&pending, std::slice::from_ref(&listener), Duration::MAX),
        flood
    );
    assert_eq!(status, 200);
    assert!(result.is_ok(), "{result:?}");
}

#[test]
fn a_secret_never_reaches_a_debug_or_error_text() {
    // Every public value that holds a secret, formatted: none may show it.
    let secret = "S3CRET-never-shown";
    let token = token(secret);
    let text = SecretText::copy_from(secret);
    let shown = format!("{token:?} {text:?}");
    assert!(!shown.contains(secret));
}
