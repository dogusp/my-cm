//! The live checks against the containerised servers.

use std::borrow::Cow;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use rand::RngCore;
use russh::client::{self, AuthResult, Handle, KeyboardInteractiveAuthResponse};
use russh::keys::agent::AgentIdentity;
use russh::keys::agent::client::AgentClient;
use russh::keys::ssh_key::{Algorithm, EcdsaCurve, HashAlg, PublicKey};
use russh::keys::{
    PrivateKeyWithHashAlg, load_openssh_certificate, load_public_key, load_secret_key,
};
use russh::{ChannelMsg, Preferred, cipher, compression, kex, mac};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::handler::{Allow, Probe};
use crate::{Env, Report, Status, TIMEOUT, USER};

const OPENSSH: &[&str] = &["m0-ssh-current", "m0-ssh-88", "m0-ssh-83", "m0-ssh-79"];
const ALL_SERVERS: &[&str] = &[
    "m0-ssh-current",
    "m0-ssh-88",
    "m0-ssh-83",
    "m0-ssh-79",
    "m0-dropbear",
];

/// What a server does not implement, so a refusal there says nothing about russh.
fn server_lacks(server: &str, feature: &str) -> bool {
    server == "m0-dropbear"
        && matches!(
            feature,
            "host certificate" | "user certificate" | "keyboard-interactive" | "compression"
        )
}

/// Records a check whose failure is expected because the server does not implement it.
fn result_or_unsupported<T>(
    report: &mut Report,
    area: &str,
    server: &str,
    check: &str,
    feature: &str,
    r: &Result<T>,
    ok: impl Fn(&T) -> String,
) {
    match r {
        Err(e) if server_lacks(server, feature) => report.add(
            area,
            server,
            check,
            Status::Info,
            format!("server does not implement {feature}: {e:#}"),
        ),
        _ => report.result(area, server, check, r, ok),
    }
}

pub async fn run_all(env: &Env, report: &mut Report) {
    for server in ALL_SERVERS {
        if let Err(e) = default_connect(env, report, server).await {
            report.add(
                "connect",
                server,
                "default connect",
                Status::Fail,
                format!("{e:#}"),
            );
        }
        algorithm_sweep(env, report, server).await;
        auth_checks(env, report, server).await;
        channel_checks(env, report, server).await;
    }
    legacy_sweep(env, report).await;
    host_key_rejection(env, report).await;
    agent_checks(env, report).await;
    proxy_jump(env, report).await;
    rekey_checks(env, report).await;
    dead_peer_checks(env, report).await;
}

// ---------------------------------------------------------------------------------------------
// Helpers

pub fn trusted_host_keys(env: &Env) -> Vec<PublicKey> {
    ["ed25519", "ecdsa", "rsa", "mldsa44"]
        .iter()
        .filter_map(|t| load_public_key(env.path(&format!("host/ssh_host_{t}_key.pub"))).ok())
        .collect()
}

fn host_ca(env: &Env) -> Option<(PublicKey, String)> {
    load_public_key(env.path("ca/host_ca.pub"))
        .ok()
        .map(|k| (k, "localhost".to_string()))
}

fn probe(env: &Env, allow: Allow) -> Probe {
    Probe::new(trusted_host_keys(env), host_ca(env), allow)
}

pub fn config(preferred: Preferred) -> Arc<client::Config> {
    Arc::new(client::Config {
        preferred,
        ..Default::default()
    })
}

async fn connect(
    env: &Env,
    server: &str,
    cfg: Arc<client::Config>,
    p: Probe,
) -> Result<Handle<Probe>> {
    let (host, port) = env.addr(server)?;
    // russh has no connect or handshake timeout of its own: the caller supplies one.
    tokio::time::timeout(TIMEOUT, client::connect(cfg, (host.as_str(), port), p))
        .await
        .map_err(|_| anyhow!("connect timed out after {TIMEOUT:?}"))?
        .map_err(|e| anyhow!("connect: {e}"))
}

async fn password(env: &Env, h: &mut Handle<Probe>) -> Result<()> {
    match tokio::time::timeout(
        TIMEOUT,
        h.authenticate_password(USER, env.password.as_str()),
    )
    .await??
    {
        AuthResult::Success => Ok(()),
        AuthResult::Failure {
            remaining_methods, ..
        } => bail!("password refused, remaining {remaining_methods:?}"),
    }
}

/// Connect, check the host key and log in with the password.
async fn login(
    env: &Env,
    server: &str,
    cfg: Arc<client::Config>,
    p: Probe,
) -> Result<Handle<Probe>> {
    let mut h = connect(env, server, cfg, p.clone()).await?;
    if let Err(e) = password(env, &mut h).await {
        let why = p
            .record
            .lock()
            .map(|r| r.host_key_rejection.clone())
            .unwrap_or(None);
        return Err(match why {
            Some(w) => anyhow!("{e:#} (host key rejected: {w})"),
            None => e,
        });
    }
    Ok(h)
}

pub struct ExecOut {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub status: Option<u32>,
}

async fn exec(h: &Handle<Probe>, cmd: &str) -> Result<ExecOut> {
    let mut ch = h.channel_open_session().await?;
    ch.exec(true, cmd).await?;
    collect(&mut ch).await
}

async fn collect(ch: &mut russh::Channel<client::Msg>) -> Result<ExecOut> {
    let mut out = ExecOut {
        stdout: vec![],
        stderr: vec![],
        status: None,
    };
    let deadline = Instant::now() + TIMEOUT;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        let Ok(msg) = tokio::time::timeout(left, ch.wait()).await else {
            bail!(
                "channel timed out; stdout so far {:?}",
                String::from_utf8_lossy(&out.stdout)
            );
        };
        match msg {
            Some(ChannelMsg::Data { data }) => out.stdout.extend_from_slice(&data),
            Some(ChannelMsg::ExtendedData { data, ext: 1 }) => out.stderr.extend_from_slice(&data),
            Some(ChannelMsg::ExitStatus { exit_status }) => out.status = Some(exit_status),
            Some(ChannelMsg::Failure) => bail!("channel request refused"),
            Some(ChannelMsg::Close) | None => break,
            Some(_) => {}
        }
    }
    Ok(out)
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).trim().to_string()
}

fn preferred_kex(k: kex::Name) -> Preferred {
    Preferred {
        kex: Cow::Owned(vec![
            k,
            kex::EXTENSION_SUPPORT_AS_CLIENT,
            kex::EXTENSION_OPENSSH_STRICT_KEX_AS_CLIENT,
        ]),
        ..Preferred::default()
    }
}

// ---------------------------------------------------------------------------------------------
// Connection with defaults

async fn default_connect(env: &Env, report: &mut Report, server: &str) -> Result<()> {
    let p = probe(env, Allow::default());
    let t = Instant::now();
    let h = login(env, server, config(Preferred::default()), p.clone()).await?;
    let elapsed = t.elapsed();
    // Give the server a moment to send hostkeys-00@openssh.com after authentication.
    let out = exec(&h, "echo m0-ok").await?;
    // The guard lives only in this block: nothing below awaits while holding it.
    let announced = {
        let r = p.record.lock().map_err(|_| anyhow!("lock"))?;
        let k = r.kex.first().cloned().unwrap_or_default();
        report.add(
            "connect",
            server,
            "default prefs + password login",
            if text(&out.stdout) == "m0-ok" {
                Status::Pass
            } else {
                Status::Fail
            },
            format!(
                "{} ms; kex={} hostkey={} cipher={} mac={} strict-kex={}",
                elapsed.as_millis(),
                k.kex,
                k.host_key,
                k.cipher,
                k.mac,
                k.strict_kex
            ),
        );
        report.add(
            "connect",
            server,
            "auth banner (RFC 4252 5.4)",
            if r.banner.is_some() || server == "m0-dropbear" {
                Status::Pass
            } else {
                Status::Fail
            },
            format!("{:?}", r.banner.as_deref().map(str::trim)),
        );
        report.add(
            "connect",
            server,
            "server key seen by check_server_key",
            Status::Info,
            r.server_key.clone().unwrap_or_default(),
        );
        r.announced_host_keys.clone()
    };
    if OPENSSH.contains(&server) {
        let names: Vec<String> = announced
            .iter()
            .map(|k| k.algorithm().to_string())
            .collect();
        let prove = if announced.is_empty() {
            Err(anyhow!("no hostkeys-00@openssh.com announcement received"))
        } else {
            h.hostkeys_prove(announced)
                .await
                .map_err(|e| anyhow!("{e}"))
        };
        report.result(
            "connect",
            server,
            "hostkeys-00 announce + prove",
            &prove,
            |_| format!("{names:?} proved"),
        );
    }
    let _ = h
        .disconnect(russh::Disconnect::ByApplication, "", "en")
        .await;
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Algorithm sweep: one algorithm at a time, everything else default.

async fn algorithm_sweep(env: &Env, report: &mut Report, server: &str) {
    let mut ok = vec![];
    let mut no = vec![];
    for k in kex::ALL_KEX_ALGORITHMS.iter().filter(|k| ***k != kex::NONE) {
        let p = probe(env, Allow::default());
        match login(env, server, config(preferred_kex(**k)), p).await {
            Ok(_) => ok.push(k.as_ref().to_string()),
            Err(_) => no.push(k.as_ref().to_string()),
        }
    }
    report.add(
        "kex",
        server,
        "kex algorithms that work",
        Status::Info,
        ok.join(","),
    );
    report.add(
        "kex",
        server,
        "kex algorithms refused",
        Status::Info,
        no.join(","),
    );

    let mut ok = vec![];
    let mut no = vec![];
    let algos = [
        Algorithm::Ed25519,
        Algorithm::Ecdsa {
            curve: EcdsaCurve::NistP256,
        },
        Algorithm::Rsa {
            hash: Some(HashAlg::Sha512),
        },
        Algorithm::Rsa {
            hash: Some(HashAlg::Sha256),
        },
        Algorithm::Rsa { hash: None },
        Algorithm::MlDsa44Ed25519,
    ];
    for a in algos {
        let p = probe(env, Allow::default());
        let pref = Preferred {
            key: Cow::Owned(vec![a.clone()]),
            ..Preferred::default()
        };
        match login(env, server, config(pref), p).await {
            Ok(_) => ok.push(a.to_string()),
            Err(_) => no.push(a.to_string()),
        }
    }
    report.add(
        "hostkey",
        server,
        "host key algorithms that work",
        Status::Info,
        ok.join(","),
    );
    report.add(
        "hostkey",
        server,
        "host key algorithms refused",
        Status::Info,
        no.join(","),
    );

    // Host certificate (PROTOCOL.certkeys), checked against the trusted host CA.
    let p = probe(env, Allow::default());
    let pref = Preferred {
        key: Cow::Owned(vec![Algorithm::Ed25519]),
        host_key_certificates: Cow::Owned(vec![Algorithm::Ed25519]),
        ..Preferred::default()
    };
    let r = login(env, server, config(pref), p.clone()).await;
    let was_cert = p
        .record
        .lock()
        .map(|r| r.server_was_certificate)
        .unwrap_or(false);
    let r = r.and_then(|_| {
        if was_cert {
            Ok(())
        } else {
            Err(anyhow!("server presented a plain key"))
        }
    });
    result_or_unsupported(
        report,
        "hostkey",
        server,
        "host certificate verified by our CA check",
        "host certificate",
        &r,
        |_| "ssh-ed25519-cert-v01@openssh.com, CA + principal + validity checked".into(),
    );

    let mut ok = vec![];
    let mut no = vec![];
    for c in cipher::ALL_CIPHERS
        .iter()
        .filter(|c| ***c != cipher::NONE && ***c != cipher::CLEAR)
    {
        let p = probe(env, Allow::default());
        let pref = Preferred {
            cipher: Cow::Owned(vec![**c]),
            ..Preferred::default()
        };
        match login(env, server, config(pref), p).await {
            Ok(_) => ok.push(c.as_ref().to_string()),
            Err(_) => no.push(c.as_ref().to_string()),
        }
    }
    report.add(
        "cipher",
        server,
        "ciphers that work",
        Status::Info,
        ok.join(","),
    );
    report.add(
        "cipher",
        server,
        "ciphers refused",
        Status::Info,
        no.join(","),
    );

    let mut ok = vec![];
    let mut no = vec![];
    for m in mac::ALL_MAC_ALGORITHMS.iter().filter(|m| ***m != mac::NONE) {
        let p = probe(env, Allow::default());
        // A non-AEAD cipher, so the MAC is really used.
        let pref = Preferred {
            cipher: Cow::Owned(vec![cipher::AES_256_CTR]),
            mac: Cow::Owned(vec![**m]),
            ..Preferred::default()
        };
        match login(env, server, config(pref), p).await {
            Ok(_) => ok.push(m.as_ref().to_string()),
            Err(_) => no.push(m.as_ref().to_string()),
        }
    }
    report.add(
        "mac",
        server,
        "MACs that work (with aes256-ctr)",
        Status::Info,
        ok.join(","),
    );
    report.add("mac", server, "MACs refused", Status::Info, no.join(","));

    for c in [compression::ZLIB_LEGACY, compression::ZLIB] {
        let p = probe(env, Allow::default());
        let pref = Preferred {
            compression: Cow::Owned(vec![c]),
            ..Preferred::default()
        };
        let r = async {
            let h = login(env, server, config(pref), p.clone()).await?;
            let out = exec(&h, "head -c 100000 /dev/zero | wc -c").await?;
            let comp = p
                .record
                .lock()
                .map(|r| r.kex.first().map(|k| k.compression.clone()))
                .ok()
                .flatten();
            Ok::<_, anyhow::Error>(format!(
                "{} bytes through, negotiated {comp:?}",
                text(&out.stdout)
            ))
        }
        .await;
        // OpenSSH implements only the delayed zlib@openssh.com since 7.4 (compat.c).
        let unsupported = server_lacks(server, "compression")
            || (c == compression::ZLIB && server.starts_with("m0-ssh"));
        match &r {
            Err(e) if unsupported => report.add(
                "compression",
                server,
                c.as_ref(),
                Status::Info,
                format!("server does not offer it: {e:#}"),
            ),
            _ => report.result("compression", server, c.as_ref(), &r, |s| s.clone()),
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Authentication methods (RFC 4252, RFC 4256, PROTOCOL.certkeys)

async fn auth_checks(env: &Env, report: &mut Report, server: &str) {
    // none
    let r = async {
        let mut h = connect(
            env,
            server,
            config(Preferred::default()),
            probe(env, Allow::default()),
        )
        .await?;
        match h.authenticate_none(USER).await? {
            AuthResult::Success => Ok("accepted (unexpected)".to_string()),
            AuthResult::Failure {
                remaining_methods, ..
            } => Ok(format!("refused, server offers {remaining_methods:?}")),
        }
    }
    .await;
    report.result("auth", server, "none (lists methods)", &r, |s| s.clone());

    // password
    let r = login(
        env,
        server,
        config(Preferred::default()),
        probe(env, Allow::default()),
    )
    .await;
    report.result("auth", server, "password", &r, |_| "ok".into());

    // keyboard-interactive (RFC 4256), answered with the password through PAM
    let r = async {
        let mut h = connect(
            env,
            server,
            config(Preferred::default()),
            probe(env, Allow::default()),
        )
        .await?;
        let mut resp = h
            .authenticate_keyboard_interactive_start(USER, None)
            .await?;
        let mut rounds = 0;
        loop {
            match resp {
                KeyboardInteractiveAuthResponse::Success => {
                    return Ok(format!("ok after {rounds} prompt round(s)"));
                }
                KeyboardInteractiveAuthResponse::Failure {
                    remaining_methods, ..
                } => {
                    bail!("refused, remaining {remaining_methods:?}")
                }
                KeyboardInteractiveAuthResponse::InfoRequest { prompts, .. } => {
                    rounds += 1;
                    if rounds > 3 {
                        bail!("too many prompt rounds");
                    }
                    let answers = prompts.iter().map(|_| env.password.to_string()).collect();
                    resp = h.authenticate_keyboard_interactive_respond(answers).await?;
                }
            }
        }
    }
    .await;
    result_or_unsupported(
        report,
        "auth",
        server,
        "keyboard-interactive",
        "keyboard-interactive",
        &r,
        |s| s.clone(),
    );

    // public keys: ed25519 plain; ecdsa and rsa encrypted (bcrypt-pbkdf, aes256-ctr)
    for (file, enc) in [
        ("user/id_ed25519", false),
        ("user/id_ecdsa_enc", true),
        ("user/id_rsa_enc", true),
        ("user/id_mldsa44", false),
    ] {
        // ML-DSA keys exist only in current OpenSSH.
        if !env.path(file).exists() || (file.contains("mldsa") && server != "m0-ssh-current") {
            continue;
        }
        let r = async {
            let pass = enc.then(|| env.passphrase.as_str());
            let key =
                load_secret_key(env.path(file), pass).map_err(|e| anyhow!("load {file}: {e}"))?;
            let mut h = connect(
                env,
                server,
                config(Preferred::default()),
                probe(env, Allow::default()),
            )
            .await?;
            let hash = if key.algorithm().is_rsa() {
                // server-sig-algs (RFC 8308 section 3.1) decides rsa-sha2-512/256 vs ssh-rsa.
                h.best_supported_rsa_hash().await?.flatten()
            } else {
                None
            };
            let alg = key.algorithm();
            match h
                .authenticate_publickey(USER, PrivateKeyWithHashAlg::new(Arc::new(key), hash))
                .await?
            {
                AuthResult::Success => Ok(format!("{alg} hash={hash:?}")),
                AuthResult::Failure { .. } => bail!("{alg} refused"),
            }
        }
        .await;
        report.result(
            "auth",
            server,
            &format!("publickey {}", file.trim_start_matches("user/")),
            &r,
            |s| s.clone(),
        );
    }

    // OpenSSH user certificate; the key itself is not in authorized_keys.
    for (file, expect_ok) in [
        ("user/id_ed25519_certonly", true),
        ("user/id_ed25519_wrongprincipal", false),
    ] {
        let r = async {
            let key = load_secret_key(env.path(file), None).map_err(|e| anyhow!("{e}"))?;
            let cert = load_openssh_certificate(env.path(&format!("{file}-cert.pub")))
                .map_err(|e| anyhow!("{e}"))?;
            let mut h = connect(
                env,
                server,
                config(Preferred::default()),
                probe(env, Allow::default()),
            )
            .await?;
            let res = h
                .authenticate_openssh_cert(
                    USER,
                    PrivateKeyWithHashAlg::new(Arc::new(key), None),
                    cert,
                )
                .await?;
            match (res.success(), expect_ok) {
                (true, true) => Ok("accepted".to_string()),
                (false, false) => Ok("refused, as it must be".to_string()),
                (true, false) => bail!("accepted a certificate for another principal"),
                (false, true) => bail!("refused"),
            }
        }
        .await;
        let name = if expect_ok {
            "user certificate"
        } else {
            "user certificate, wrong principal"
        };
        result_or_unsupported(report, "auth", server, name, "user certificate", &r, |s| {
            s.clone()
        });
    }
}

// ---------------------------------------------------------------------------------------------
// Channels (RFC 4254)

async fn channel_checks(env: &Env, report: &mut Report, server: &str) {
    let allow = Allow {
        x11: true,
        forwarded: true,
        agent: None,
    };
    let p = probe(env, allow);
    let h = match login(env, server, config(Preferred::default()), p.clone()).await {
        Ok(h) => h,
        Err(e) => {
            report.add(
                "channel",
                server,
                "login for channel checks",
                Status::Fail,
                format!("{e:#}"),
            );
            return;
        }
    };

    // exec with stdout, stderr and exit status (RFC 4254 6.5, 6.10)
    let r = exec(&h, "echo m0-out; echo m0-err >&2; exit 3")
        .await
        .and_then(|o| {
            if text(&o.stdout) == "m0-out" && text(&o.stderr) == "m0-err" && o.status == Some(3) {
                Ok(())
            } else {
                Err(anyhow!(
                    "got {:?} {:?} {:?}",
                    text(&o.stdout),
                    text(&o.stderr),
                    o.status
                ))
            }
        });
    report.result(
        "channel",
        server,
        "exec: stdout, stderr, exit status",
        &r,
        |_| "ok".into(),
    );

    // pty + shell + window-change (RFC 4254 6.2, 6.5, 6.7)
    let r = async {
        let mut ch = h.channel_open_session().await?;
        ch.request_pty(true, "xterm-256color", 80, 24, 0, 0, &[])
            .await?;
        ch.request_shell(true).await?;
        ch.window_change(132, 43, 0, 0).await?;
        tokio::time::sleep(Duration::from_millis(300)).await;
        ch.data(&b"stty size; tty; echo $TERM; exit\n"[..]).await?;
        let o = collect(&mut ch).await?;
        let s = String::from_utf8_lossy(&o.stdout).to_string();
        if s.contains("43 132") && s.contains("/dev/pts/") && s.contains("xterm-256color") {
            Ok("pty, resize to 132x43 seen by stty, TERM passed".to_string())
        } else {
            Err(anyhow!("unexpected output {s:?}"))
        }
    }
    .await;
    report.result("channel", server, "pty + shell + window-change", &r, |s| {
        s.clone()
    });

    // sftp subsystem through russh-sftp (draft-ietf-secsh-filexfer-02, version 3)
    let r = sftp_check(&h).await;
    report.result("sftp", server, "russh-sftp 16 MiB up/down + ops", &r, |s| {
        s.clone()
    });

    // direct-tcpip (RFC 4254 7.2): local forward to the echo service in the container
    let r = async {
        let ch = h
            .channel_open_direct_tcpip("127.0.0.1", 7777, "127.0.0.1", 40000)
            .await?;
        echo_roundtrip(ch.into_stream()).await
    }
    .await;
    report.result("forward", server, "direct-tcpip (local forward)", &r, |s| {
        s.clone()
    });

    // direct-streamlocal@openssh.com (OpenSSH PROTOCOL 2.4)
    if server != "m0-dropbear" {
        let r = async {
            let ch = h
                .channel_open_direct_streamlocal("/tmp/m0-echo.sock")
                .await?;
            echo_roundtrip(ch.into_stream()).await
        }
        .await;
        report.result(
            "forward",
            server,
            "direct-streamlocal (Unix socket)",
            &r,
            |s| s.clone(),
        );
    }

    // tcpip-forward (RFC 4254 7.1): remote forward, the server connects back through us
    let r = async {
        let port = h.tcpip_forward("127.0.0.1", 0).await?;
        let o = exec(
            &h,
            &format!("printf m0-remote | socat -t 3 - TCP:127.0.0.1:{port}"),
        )
        .await?;
        let got = text(&o.stdout);
        h.cancel_tcpip_forward("127.0.0.1", port).await?;
        if got == "ack:m0-remote" {
            Ok(format!("server port {port}, round trip ok"))
        } else {
            Err(anyhow!("got {got:?}, stderr {:?}", text(&o.stderr)))
        }
    }
    .await;
    report.result(
        "forward",
        server,
        "tcpip-forward (remote forward)",
        &r,
        |s| s.clone(),
    );

    // streamlocal-forward@openssh.com (OpenSSH PROTOCOL 2.4)
    if server != "m0-dropbear" {
        let r = async {
            let path = format!("/tmp/m0-fwd-{}.sock", rand::rng().next_u32());
            h.streamlocal_forward(path.as_str()).await?;
            let o = exec(
                &h,
                &format!("printf m0-unix | socat -t 3 - UNIX-CONNECT:{path}"),
            )
            .await?;
            let got = text(&o.stdout);
            if got == "ack:m0-unix" {
                Ok("round trip ok".to_string())
            } else {
                Err(anyhow!("got {got:?}, stderr {:?}", text(&o.stderr)))
            }
        }
        .await;
        report.result(
            "forward",
            server,
            "streamlocal-forward (remote Unix)",
            &r,
            |s| s.clone(),
        );
    }

    // X11 forwarding (RFC 4254 6.3): x11-req, then a client in the container connects to $DISPLAY
    if server != "m0-dropbear" {
        let r = async {
            let mut ch = h.channel_open_session().await?;
            let mut cookie = [0u8; 16];
            rand::rng().fill_bytes(&mut cookie);
            ch.request_x11(true, false, "MIT-MAGIC-COOKIE-1", hex::encode(cookie), 0).await?;
            ch.exec(
                true,
                "d=${DISPLAY#*:}; d=${d%.*}; printf X | socat -t 1 - TCP:127.0.0.1:$((6000+d)) >/dev/null; echo display=$DISPLAY",
            )
            .await?;
            let o = collect(&mut ch).await?;
            let n = p.record.lock().map(|r| r.x11_channels).unwrap_or(0);
            if n >= 1 {
                Ok(format!("{}, x11 channel opened by server", text(&o.stdout)))
            } else {
                Err(anyhow!("no x11 channel; out {:?} err {:?}", text(&o.stdout), text(&o.stderr)))
            }
        }
        .await;
        report.result("forward", server, "X11 forwarding", &r, |s| s.clone());
    }
    let _ = h
        .disconnect(russh::Disconnect::ByApplication, "", "en")
        .await;
}

async fn echo_roundtrip(mut s: russh::ChannelStream<client::Msg>) -> Result<String> {
    let msg = b"m0-echo-roundtrip\n";
    s.write_all(msg).await?;
    s.flush().await?;
    let mut buf = vec![0u8; msg.len()];
    tokio::time::timeout(TIMEOUT, s.read_exact(&mut buf)).await??;
    if buf == msg {
        Ok("echo round trip ok".into())
    } else {
        bail!("got {:?}", String::from_utf8_lossy(&buf))
    }
}

async fn sftp_check(h: &Handle<Probe>) -> Result<String> {
    use russh_sftp::client::SftpSession;
    let ch = h.channel_open_session().await?;
    ch.request_subsystem(true, "sftp").await?;
    let sftp = SftpSession::new(ch.into_stream())
        .await
        .map_err(|e| anyhow!("sftp init: {e}"))?;
    let mut data = vec![0u8; 16 * 1024 * 1024];
    rand::rng().fill_bytes(&mut data);
    let want = Sha256::digest(&data);

    let t = Instant::now();
    let mut f = sftp
        .create("m0-upload.bin")
        .await
        .map_err(|e| anyhow!("create: {e}"))?;
    f.write_all(&data).await?;
    f.shutdown().await?;
    let up = t.elapsed();

    let t = Instant::now();
    let mut f = sftp
        .open("m0-upload.bin")
        .await
        .map_err(|e| anyhow!("open: {e}"))?;
    let mut back = Vec::with_capacity(data.len());
    f.read_to_end(&mut back).await?;
    let down = t.elapsed();
    if Sha256::digest(&back) != want {
        bail!("downloaded data differs ({} bytes)", back.len());
    }
    let meta = sftp
        .metadata("m0-upload.bin")
        .await
        .map_err(|e| anyhow!("stat: {e}"))?;
    sftp.rename("m0-upload.bin", "m0-renamed.bin")
        .await
        .map_err(|e| anyhow!("rename: {e}"))?;
    let listed = sftp
        .read_dir(".")
        .await
        .map_err(|e| anyhow!("readdir: {e}"))?
        .any(|e| e.file_name() == "m0-renamed.bin");
    sftp.remove_file("m0-renamed.bin")
        .await
        .map_err(|e| anyhow!("remove: {e}"))?;
    // posix-rename@openssh.com and fsync@openssh.com, when the server offers them.
    let mut f = sftp
        .create("m0-ext.bin")
        .await
        .map_err(|e| anyhow!("create: {e}"))?;
    f.write_all(b"x").await?;
    let fsync = f.sync_all().await.is_ok();
    f.shutdown().await?;
    let posix = sftp
        .posix_rename("m0-ext.bin", "m0-ext2.bin")
        .await
        .map_err(|e| anyhow!("posix-rename: {e}"))?;
    let _ = sftp
        .remove_file(if posix { "m0-ext2.bin" } else { "m0-ext.bin" })
        .await;
    let exts = format!("posix-rename used: {posix}, fsync ok: {fsync}");
    let mib = 16.0;
    Ok(format!(
        "up {:.0} MiB/s, down {:.0} MiB/s, sha256 equal, size {:?}, listed {listed}, {exts}",
        mib / up.as_secs_f64(),
        mib / down.as_secs_f64(),
        meta.size
    ))
}

// ---------------------------------------------------------------------------------------------
// The algorithms current OpenSSH implements but no longer offers by default (m0-ssh-legacy
// turns them on), so russh's implementations of them are exercised too.

async fn legacy_sweep(env: &Env, report: &mut Report) {
    let server = "m0-ssh-legacy";
    let mut ok = vec![];
    let mut no = vec![];
    for k in kex::ALL_KEX_ALGORITHMS.iter().filter(|k| ***k != kex::NONE) {
        match login(
            env,
            server,
            config(preferred_kex(**k)),
            probe(env, Allow::default()),
        )
        .await
        {
            Ok(_) => ok.push(k.as_ref().to_string()),
            Err(e) => no.push(format!("{} ({e:#})", k.as_ref())),
        }
    }
    report.add(
        "kex",
        server,
        "kex algorithms that work",
        Status::Info,
        ok.join(","),
    );
    report.add(
        "kex",
        server,
        "kex algorithms refused",
        Status::Info,
        no.join(", "),
    );
    let mut ok = vec![];
    let mut no = vec![];
    for c in cipher::ALL_CIPHERS
        .iter()
        .filter(|c| ***c != cipher::NONE && ***c != cipher::CLEAR)
    {
        let pref = Preferred {
            cipher: Cow::Owned(vec![**c]),
            ..Preferred::default()
        };
        match login(env, server, config(pref), probe(env, Allow::default())).await {
            Ok(_) => ok.push(c.as_ref().to_string()),
            Err(e) => no.push(format!("{} ({e:#})", c.as_ref())),
        }
    }
    report.add(
        "cipher",
        server,
        "ciphers that work",
        Status::Info,
        ok.join(","),
    );
    report.add(
        "cipher",
        server,
        "ciphers refused",
        Status::Info,
        no.join(", "),
    );
    let pref = Preferred {
        key: Cow::Owned(vec![Algorithm::Rsa { hash: None }]),
        ..Preferred::default()
    };
    let r = login(env, server, config(pref), probe(env, Allow::default())).await;
    report.result("hostkey", server, "ssh-rsa (SHA-1) host key", &r, |_| {
        "ok".into()
    });
}

// ---------------------------------------------------------------------------------------------
// A changed host key must stop the connection.

async fn host_key_rejection(env: &Env, report: &mut Report) {
    let server = "m0-ssh-current";
    // Trust only a key the server does not have (the user CA's public key will do).
    let r = async {
        let other = load_public_key(env.path("ca/user_ca.pub")).map_err(|e| anyhow!("{e}"))?;
        let p = Probe::new(vec![other], None, Allow::default());
        let mut h = match connect(env, server, config(Preferred::default()), p.clone()).await {
            Ok(h) => h,
            Err(e) => {
                let why = p
                    .record
                    .lock()
                    .map(|r| r.host_key_rejection.clone())
                    .unwrap_or(None);
                return Ok(format!("connect failed: {e:#}; our reason: {why:?}"));
            }
        };
        match h.authenticate_password(USER, env.password.as_str()).await {
            Ok(r) if r.success() => bail!("logged in despite an untrusted host key"),
            Ok(_) => bail!("server answered auth; host key was not checked first"),
            Err(e) => {
                let why = p
                    .record
                    .lock()
                    .map(|r| r.host_key_rejection.clone())
                    .unwrap_or(None);
                Ok(format!("connection ended: {e}; our reason: {why:?}"))
            }
        }
    }
    .await;
    report.result(
        "hostkey",
        server,
        "unknown host key stops the connection",
        &r,
        |s| s.clone(),
    );
}

// ---------------------------------------------------------------------------------------------
// ssh-agent: signing through the user's agent, agent forwarding, certificates in the agent.

struct Agent {
    child: tokio::process::Child,
    sock: PathBuf,
}

impl Agent {
    async fn start(env: &Env) -> Result<Self> {
        let sock = std::env::temp_dir().join(format!("m0-agent-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&sock);
        let child = tokio::process::Command::new("ssh-agent")
            .arg("-D")
            .arg("-a")
            .arg(&sock)
            .stdout(std::process::Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .context("ssh-agent")?;
        for _ in 0..50 {
            if sock.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        for key in ["user/id_ed25519", "user/id_ed25519_certonly"] {
            // ssh-add adds the -cert.pub next to a key too. The keys have no passphrase.
            let st = tokio::process::Command::new("ssh-add")
                .arg(env.path(key))
                .env("SSH_AUTH_SOCK", &sock)
                .stderr(std::process::Stdio::null())
                .status()
                .await?;
            if !st.success() {
                bail!("ssh-add {key} failed");
            }
        }
        Ok(Self { child, sock })
    }
}

impl Drop for Agent {
    fn drop(&mut self) {
        let _ = self.child.start_kill();
        let _ = std::fs::remove_file(&self.sock);
    }
}

async fn agent_checks(env: &Env, report: &mut Report) {
    let agent = match Agent::start(env).await {
        Ok(a) => a,
        Err(e) => {
            report.add(
                "agent",
                "-",
                "start local ssh-agent",
                Status::Fail,
                format!("{e:#}"),
            );
            return;
        }
    };
    for server in ALL_SERVERS {
        let r = async {
            let mut ac = AgentClient::connect_uds(&agent.sock).await?;
            let ids = ac.request_identities().await?;
            let key = ids
                .iter()
                .find_map(|i| match i {
                    AgentIdentity::PublicKey { key, .. }
                        if key.algorithm() == Algorithm::Ed25519 =>
                    {
                        Some(key.clone())
                    }
                    _ => None,
                })
                .context("no ed25519 key in agent")?;
            let mut h = connect(
                env,
                server,
                config(Preferred::default()),
                probe(env, Allow::default()),
            )
            .await?;
            let res = h
                .authenticate_publickey_with(USER, key, None, &mut ac)
                .await
                .map_err(|e| anyhow!("{e:?}"))?;
            if res.success() {
                Ok(format!(
                    "{} identities in agent; signed by agent",
                    ids.len()
                ))
            } else {
                bail!("refused")
            }
        }
        .await;
        report.result("agent", server, "publickey signed by ssh-agent", &r, |s| {
            s.clone()
        });

        let r = async {
            let mut ac = AgentClient::connect_uds(&agent.sock).await?;
            let ids = ac.request_identities().await?;
            let cert = ids
                .iter()
                .find_map(|i| match i {
                    AgentIdentity::Certificate { certificate, .. } => Some(certificate.clone()),
                    _ => None,
                })
                .context("no certificate in agent")?;
            let mut h = connect(
                env,
                server,
                config(Preferred::default()),
                probe(env, Allow::default()),
            )
            .await?;
            let res = h
                .authenticate_certificate_with(USER, cert, None, &mut ac)
                .await
                .map_err(|e| anyhow!("{e:?}"))?;
            if res.success() {
                Ok("certificate signed by agent accepted".to_string())
            } else {
                bail!("refused")
            }
        }
        .await;
        result_or_unsupported(
            report,
            "agent",
            server,
            "user certificate signed by ssh-agent",
            "user certificate",
            &r,
            |s| s.clone(),
        );

        // Agent forwarding (OpenSSH PROTOCOL.agent): the server's ssh-add talks to our agent.
        let r = async {
            let allow = Allow {
                agent: Some(agent.sock.clone()),
                ..Allow::default()
            };
            let p = probe(env, allow);
            let h = login(env, server, config(Preferred::default()), p.clone()).await?;
            let mut ch = h.channel_open_session().await?;
            ch.agent_forward(true).await?;
            ch.exec(true, "ssh-add -l").await?;
            let o = collect(&mut ch).await?;
            let n = p.record.lock().map(|r| r.agent_channels).unwrap_or(0);
            let out = text(&o.stdout);
            if n >= 1 && out.contains("ED25519") {
                Ok(format!(
                    "{} key line(s) listed through the forwarded agent",
                    out.lines().count()
                ))
            } else {
                Err(anyhow!(
                    "agent channels {n}; out {out:?} err {:?}",
                    text(&o.stderr)
                ))
            }
        }
        .await;
        report.result("agent", server, "agent forwarding", &r, |s| s.clone());
    }
    drop(agent);
}

// ---------------------------------------------------------------------------------------------
// ProxyJump: the second connection runs inside a direct-tcpip channel of the first.

async fn proxy_jump(env: &Env, report: &mut Report) {
    for target in ["m0-ssh-79", "m0-dropbear"] {
        let r = async {
            let jump = login(
                env,
                "m0-ssh-current",
                config(Preferred::default()),
                probe(env, Allow::default()),
            )
            .await?;
            let ch = jump
                .channel_open_direct_tcpip(target, 22, "127.0.0.1", 40001)
                .await?;
            let p = probe(env, Allow::default());
            let mut inner = tokio::time::timeout(
                TIMEOUT,
                client::connect_stream(config(Preferred::default()), ch.into_stream(), p.clone()),
            )
            .await??;
            password(env, &mut inner).await?;
            let o = exec(&inner, "hostname").await?;
            let k = p
                .record
                .lock()
                .map(|r| r.kex.first().map(|k| k.kex.clone()))
                .ok()
                .flatten();
            Ok(format!(
                "reached {} through m0-ssh-current, inner kex {k:?}",
                text(&o.stdout)
            ))
        }
        .await;
        report.result(
            "proxyjump",
            target,
            "connect_stream over direct-tcpip",
            &r,
            |s| s.clone(),
        );
    }
}

// ---------------------------------------------------------------------------------------------
// Rekeying (RFC 4253 section 9): server-driven by RekeyLimit 1M, and client-driven.

async fn rekey_checks(env: &Env, report: &mut Report) {
    let server = "m0-ssh-rekey";
    let p = probe(env, Allow::default());
    let r = async {
        let h = login(env, server, config(Preferred::default()), p.clone()).await?;
        let o = exec(&h, "head -c 8388608 /dev/urandom | wc -c; head -c 4194304 /dev/urandom").await?;
        let n_server = p.record.lock().map(|r| r.kex.len()).unwrap_or(0);
        h.rekey_soon().await?;
        let o2 = exec(&h, "echo after-client-rekey").await?;
        tokio::time::sleep(Duration::from_millis(300)).await;
        let n_all = p.record.lock().map(|r| r.kex.len()).unwrap_or(0);
        let strict = p.record.lock().map(|r| r.kex.iter().all(|k| k.strict_kex)).unwrap_or(false);
        if o.stdout.len() > 4_000_000 && text(&o2.stdout) == "after-client-rekey" && n_all > n_server && n_server > 2 {
            Ok(format!(
                "{} key exchanges after 12 MiB with RekeyLimit 1M, {} after rekey_soon(); strict-kex kept {strict}",
                n_server, n_all
            ))
        } else {
            Err(anyhow!("kex count {n_server} then {n_all}; got {} bytes", o.stdout.len()))
        }
    }
    .await;
    report.result(
        "rekey",
        server,
        "server- and client-initiated rekey",
        &r,
        |s| s.clone(),
    );
}

// ---------------------------------------------------------------------------------------------
// A server that stops answering: keepalives must end the session; a connect must not hang.

async fn dead_peer_checks(env: &Env, report: &mut Report) {
    let server = "m0-ssh-rekey";
    let cfg = Arc::new(client::Config {
        keepalive_interval: Some(Duration::from_secs(2)),
        keepalive_max: 2,
        ..Default::default()
    });
    let r = async {
        let h = login(env, server, cfg, probe(env, Allow::default())).await?;
        let _ch = h.channel_open_session().await?;
        podman(&["pause", server]).await?;
        let t = Instant::now();
        let res = tokio::time::timeout(Duration::from_secs(30), h).await;
        let elapsed = t.elapsed();
        podman(&["unpause", server]).await?;
        match res {
            Ok(Err(e)) => Ok(format!(
                "session ended after {:.1} s with error: {e}",
                elapsed.as_secs_f64()
            )),
            Ok(Ok(())) => Ok(format!(
                "session ended after {:.1} s without error",
                elapsed.as_secs_f64()
            )),
            Err(_) => bail!("still running 30 s after the server froze"),
        }
    }
    .await;
    if r.is_err() {
        let _ = podman(&["unpause", server]).await;
    }
    report.result(
        "keepalive",
        server,
        "frozen server ends session (2 s x 2)",
        &r,
        |s| s.clone(),
    );

    // Connect to a frozen server without our own timeout around it: does russh give up?
    let r = async {
        podman(&["pause", server]).await?;
        let (host, port) = env.addr(server)?;
        let t = Instant::now();
        let res = tokio::time::timeout(
            Duration::from_secs(20),
            client::connect(
                config(Preferred::default()),
                (host.as_str(), port),
                probe(env, Allow::default()),
            ),
        )
        .await;
        podman(&["unpause", server]).await?;
        match res {
            Err(_) => Ok(format!(
                "no own timeout: still waiting after {:.0} s (ours fired)",
                t.elapsed().as_secs_f64()
            )),
            Ok(Err(e)) => Ok(format!(
                "russh gave up by itself after {:.1} s: {e}",
                t.elapsed().as_secs_f64()
            )),
            Ok(Ok(_)) => bail!("connected to a frozen server"),
        }
    }
    .await;
    if r.is_err() {
        let _ = podman(&["unpause", server]).await;
    }
    report.result("timeout", server, "connect to a frozen server", &r, |s| {
        s.clone()
    });

    // A server that resets the connection mid-session (container killed and restarted).
    let r = async {
        let h = login(
            env,
            server,
            config(Preferred::default()),
            probe(env, Allow::default()),
        )
        .await?;
        let mut ch = h.channel_open_session().await?;
        ch.exec(true, "sleep 30").await?;
        podman(&["restart", "-t", "0", server]).await?;
        let t = Instant::now();
        let res = tokio::time::timeout(Duration::from_secs(20), async {
            while let Some(m) = ch.wait().await {
                if matches!(m, ChannelMsg::Close) {
                    break;
                }
            }
            h.await
        })
        .await;
        match res {
            Ok(Err(e)) => Ok(format!(
                "ended after {:.1} s with error: {e}",
                t.elapsed().as_secs_f64()
            )),
            Ok(Ok(())) => Ok(format!(
                "ended after {:.1} s, no error reported",
                t.elapsed().as_secs_f64()
            )),
            Err(_) => bail!("still running 20 s after the server went away"),
        }
    }
    .await;
    report.result("timeout", server, "server killed mid-session", &r, |s| {
        s.clone()
    });
}

async fn podman(args: &[&str]) -> Result<()> {
    let bin = std::env::var("PODMAN").unwrap_or_else(|_| "podman".into());
    let st = tokio::process::Command::new(bin)
        .args(args)
        .stdout(std::process::Stdio::null())
        .status()
        .await?;
    if st.success() {
        Ok(())
    } else {
        bail!("podman {args:?} failed")
    }
}
