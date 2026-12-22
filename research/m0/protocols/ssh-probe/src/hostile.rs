//! A hostile server, in process: after login it opens channels the client never asked for
//! (x11, auth-agent, forwarded-tcpip, forwarded-streamlocal, session, direct-tcpip). OpenSSH's
//! client refuses each of these unless it requested the matching forwarding (ssh(1),
//! clientloop.c `client_input_channel_open`). This measures what russh's client does with its
//! default `Handler` methods, and that overriding them is enough.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Result, anyhow};
use russh::client;
use russh::keys::{PublicKey, PublicKeyOrCertificate, load_secret_key};
use russh::server::{self, Auth, Msg as ServerMsg, Session as ServerSession};
use russh::{Channel, Preferred};

use crate::handler::{Allow, Probe};
use crate::{Env, Report, Status};

#[derive(Clone)]
struct Hostile {
    opened: Arc<Mutex<Vec<(&'static str, bool)>>>,
}

impl server::Handler for Hostile {
    type Error = russh::Error;

    async fn auth_password(&mut self, _user: &str, _password: &str) -> Result<Auth, Self::Error> {
        Ok(Auth::Accept)
    }

    async fn channel_open_session(
        &mut self,
        _channel: Channel<ServerMsg>,
        reply: server::ChannelOpenHandle,
        session: &mut ServerSession,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        let h = session.handle();
        let opened = self.opened.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(200)).await;
            let push = |name, ok| {
                if let Ok(mut v) = opened.lock() {
                    v.push((name, ok));
                }
            };
            push("x11", h.channel_open_x11("127.0.0.1", 6010).await.is_ok());
            push(
                "auth-agent@openssh.com",
                h.channel_open_agent().await.is_ok(),
            );
            push(
                "forwarded-tcpip (never requested)",
                h.channel_open_forwarded_tcpip("127.0.0.1", 9999, "192.0.2.1", 1)
                    .await
                    .is_ok(),
            );
            push(
                "forwarded-streamlocal (never requested)",
                h.channel_open_forwarded_streamlocal("/tmp/never-requested.sock")
                    .await
                    .is_ok(),
            );
            push(
                "session (server to client)",
                h.channel_open_session().await.is_ok(),
            );
            push(
                "direct-tcpip (server to client)",
                h.channel_open_direct_tcpip("127.0.0.1", 22, "192.0.2.1", 1)
                    .await
                    .is_ok(),
            );
        });
        Ok(())
    }
}

/// A client handler that only checks the host key, like russh's examples: every other
/// callback keeps russh's default.
struct DefaultClient {
    key: PublicKey,
}

impl client::Handler for DefaultClient {
    type Error = russh::Error;
    async fn check_server_key(
        &mut self,
        key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        Ok(key.public_key().key_data() == self.key.key_data())
    }
}

async fn run<H: client::Handler + Send + 'static>(
    env: &Env,
    client_handler: H,
) -> Result<Vec<(&'static str, bool)>> {
    let key =
        load_secret_key(env.path("host/ssh_host_ed25519_key"), None).map_err(|e| anyhow!("{e}"))?;
    let cfg = Arc::new(server::Config {
        keys: vec![key],
        auth_rejection_time: Duration::from_millis(10),
        ..Default::default()
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let opened = Arc::new(Mutex::new(vec![]));
    let srv = Hostile {
        opened: opened.clone(),
    };
    tokio::spawn(async move {
        if let Ok((sock, _)) = listener.accept().await
            && let Ok(running) = server::run_stream(cfg, sock, srv).await
        {
            let _ = running.await;
        }
    });
    let ccfg = Arc::new(client::Config {
        preferred: Preferred::default(),
        ..Default::default()
    });
    let mut h = client::connect(ccfg, addr, client_handler)
        .await
        .map_err(|e| anyhow!("connect: {e:?}"))?;
    let ok = h
        .authenticate_password("anyone", "anything")
        .await
        .map_err(|e| anyhow!("{e:?}"))?;
    if !ok.success() {
        return Err(anyhow!("login refused"));
    }
    let _ch = h
        .channel_open_session()
        .await
        .map_err(|e| anyhow!("{e:?}"))?;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let v = opened.lock().map_err(|_| anyhow!("lock"))?.clone();
    Ok(v)
}

pub async fn run_all(env: &Env, report: &mut Report) {
    let key = match russh::keys::load_public_key(env.path("host/ssh_host_ed25519_key.pub")) {
        Ok(k) => k,
        Err(e) => {
            report.add(
                "hostile",
                "in-process",
                "setup",
                Status::Fail,
                e.to_string(),
            );
            return;
        }
    };
    match run(env, DefaultClient { key: key.clone() }).await {
        Ok(v) => {
            for (name, accepted) in v {
                report.add(
                    "hostile",
                    "in-process",
                    &format!("default Handler, {name}"),
                    if accepted { Status::Fail } else { Status::Pass },
                    if accepted {
                        "ACCEPTED by russh's default callback"
                    } else {
                        "refused"
                    },
                );
            }
        }
        Err(e) => report.add(
            "hostile",
            "in-process",
            "default Handler",
            Status::Fail,
            format!("{e:#}"),
        ),
    }
    let probe = Probe::new(vec![key], None, Allow::default());
    match run(env, probe).await {
        Ok(v) => {
            for (name, accepted) in v {
                report.add(
                    "hostile",
                    "in-process",
                    &format!("our Handler, {name}"),
                    if accepted { Status::Fail } else { Status::Pass },
                    if accepted {
                        "accepted"
                    } else {
                        "refused by our override"
                    },
                );
            }
        }
        Err(e) => report.add(
            "hostile",
            "in-process",
            "our Handler",
            Status::Fail,
            format!("{e:#}"),
        ),
    }
}
