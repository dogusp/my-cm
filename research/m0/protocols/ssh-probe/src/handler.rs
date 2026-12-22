//! The client handler used by every check: it verifies the host key the way my-cm will
//! (an exact key we expect, or a host certificate from a CA we trust), records what russh
//! reports (negotiated algorithms, banners, announced host keys, server-opened channels) and
//! accepts only the server-opened channels a check asked for.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use russh::client::{self, Msg, Session};
use russh::keys::ssh_key::{HashAlg, PublicKey};
use russh::keys::{Certificate, PublicKeyOrCertificate};
use russh::{Channel, ChannelOpenFailure};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[derive(Debug, Clone, Default)]
pub struct KexRecord {
    pub kex: String,
    pub host_key: String,
    pub cipher: String,
    pub mac: String,
    pub compression: String,
    pub strict_kex: bool,
}

#[derive(Debug, Default)]
pub struct Record {
    pub kex: Vec<KexRecord>,
    pub banner: Option<String>,
    pub server_key: Option<String>,
    pub server_was_certificate: bool,
    pub announced_host_keys: Vec<PublicKey>,
    pub x11_channels: u32,
    pub agent_channels: u32,
    pub forwarded_tcpip: Vec<String>,
    pub forwarded_streamlocal: Vec<String>,
    pub rejected_channels: Vec<String>,
    pub host_key_rejection: Option<String>,
}

/// What the check allows the server to open towards us.
#[derive(Clone, Default)]
pub struct Allow {
    pub x11: bool,
    pub agent: Option<PathBuf>,
    pub forwarded: bool,
}

#[derive(Clone)]
pub struct Probe {
    pub record: Arc<Mutex<Record>>,
    /// Host keys we trust for this server (the generated ones).
    pub trusted_keys: Vec<PublicKey>,
    /// A host CA we trust, and the name the certificate must carry as a principal.
    pub host_ca: Option<(PublicKey, String)>,
    pub allow: Allow,
}

impl Probe {
    pub fn new(
        trusted_keys: Vec<PublicKey>,
        host_ca: Option<(PublicKey, String)>,
        allow: Allow,
    ) -> Self {
        Self {
            record: Arc::new(Mutex::new(Record::default())),
            trusted_keys,
            host_ca,
            allow,
        }
    }

    fn rec(&self) -> std::sync::MutexGuard<'_, Record> {
        // A poisoned lock only means another check task panicked; the record is still usable.
        self.record.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn check_certificate(&self, cert: &Certificate) -> Result<(), String> {
        let Some((ca, principal)) = &self.host_ca else {
            return Err("server presented a certificate but no host CA is trusted".into());
        };
        if !cert.cert_type().is_host() {
            return Err("certificate is not a host certificate".into());
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|e| e.to_string())?
            .as_secs();
        let fp = ca.fingerprint(HashAlg::Sha256);
        cert.validate_at(now, [&fp])
            .map_err(|e| format!("certificate invalid: {e}"))?;
        if !cert.valid_principals().iter().any(|p| p == principal) {
            return Err(format!(
                "certificate principals {:?} lack {principal}",
                cert.valid_principals()
            ));
        }
        if !cert.critical_options().is_empty() {
            return Err("host certificate carries critical options".into());
        }
        Ok(())
    }
}

impl client::Handler for Probe {
    type Error = russh::Error;

    async fn auth_banner(
        &mut self,
        banner: &str,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.rec().banner = Some(banner.to_string());
        Ok(())
    }

    async fn check_server_key(
        &mut self,
        key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let verdict = match key {
            PublicKeyOrCertificate::PublicKey { key, .. } => {
                self.rec().server_key = Some(format!(
                    "{} {}",
                    key.algorithm(),
                    key.fingerprint(HashAlg::Sha256)
                ));
                if self
                    .trusted_keys
                    .iter()
                    .any(|k| k.key_data() == key.key_data())
                {
                    Ok(())
                } else {
                    Err(format!(
                        "untrusted host key {}",
                        key.fingerprint(HashAlg::Sha256)
                    ))
                }
            }
            PublicKeyOrCertificate::Certificate(cert) => {
                {
                    let mut r = self.rec();
                    r.server_was_certificate = true;
                    r.server_key = Some(format!(
                        "certificate {} id={}",
                        cert.algorithm(),
                        cert.key_id()
                    ));
                }
                self.check_certificate(cert)
            }
        };
        match verdict {
            Ok(()) => Ok(true),
            Err(e) => {
                self.rec().host_key_rejection = Some(e);
                Ok(false)
            }
        }
    }

    async fn kex_done(
        &mut self,
        _shared_secret: Option<&[u8]>,
        names: &russh::Names,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.rec().kex.push(KexRecord {
            kex: names.kex.as_ref().to_string(),
            host_key: names.key.to_string(),
            cipher: names.client_cipher.as_ref().to_string(),
            mac: names.client_mac.as_ref().to_string(),
            compression: format!("{:?}", names.client_compression),
            strict_kex: names.strict_kex(),
        });
        Ok(())
    }

    async fn openssh_ext_host_keys_announced(
        &mut self,
        keys: Vec<PublicKey>,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.rec().announced_host_keys.extend(keys);
        Ok(())
    }

    async fn server_channel_open_x11(
        &mut self,
        channel: Channel<Msg>,
        _originator_address: &str,
        _originator_port: u32,
        reply: client::ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        if !self.allow.x11 {
            self.rec().rejected_channels.push("x11".into());
            reply
                .reject(ChannelOpenFailure::AdministrativelyProhibited)
                .await;
            return Ok(());
        }
        self.rec().x11_channels += 1;
        reply.accept().await;
        // No X server here: read what the client sent and close.
        tokio::spawn(async move {
            let mut s = channel.into_stream();
            let mut buf = [0u8; 64];
            let _ = s.read(&mut buf).await;
            let _ = s.shutdown().await;
        });
        Ok(())
    }

    async fn server_channel_open_agent_forward(
        &mut self,
        channel: Channel<Msg>,
        reply: client::ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        let Some(sock) = self.allow.agent.clone() else {
            self.rec()
                .rejected_channels
                .push("auth-agent@openssh.com".into());
            reply
                .reject(ChannelOpenFailure::AdministrativelyProhibited)
                .await;
            return Ok(());
        };
        self.rec().agent_channels += 1;
        reply.accept().await;
        tokio::spawn(async move {
            if let Ok(mut agent) = tokio::net::UnixStream::connect(sock).await {
                let mut s = channel.into_stream();
                let _ = tokio::io::copy_bidirectional(&mut s, &mut agent).await;
            }
        });
        Ok(())
    }

    async fn server_channel_open_forwarded_tcpip(
        &mut self,
        channel: Channel<Msg>,
        connected_address: &str,
        connected_port: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: client::ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        if !self.allow.forwarded {
            self.rec().rejected_channels.push("forwarded-tcpip".into());
            reply
                .reject(ChannelOpenFailure::AdministrativelyProhibited)
                .await;
            return Ok(());
        }
        self.rec()
            .forwarded_tcpip
            .push(format!("{connected_address}:{connected_port}"));
        reply.accept().await;
        tokio::spawn(answer_with_ack(channel));
        Ok(())
    }

    async fn server_channel_open_forwarded_streamlocal(
        &mut self,
        channel: Channel<Msg>,
        socket_path: &str,
        reply: client::ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        if !self.allow.forwarded {
            self.rec()
                .rejected_channels
                .push("forwarded-streamlocal@openssh.com".into());
            reply
                .reject(ChannelOpenFailure::AdministrativelyProhibited)
                .await;
            return Ok(());
        }
        self.rec()
            .forwarded_streamlocal
            .push(socket_path.to_string());
        reply.accept().await;
        tokio::spawn(answer_with_ack(channel));
        Ok(())
    }

    // A client never expects these from a server (RFC 4254 section 7.2 puts direct-tcpip on the
    // client side; OpenSSH's client refuses them). russh's defaults accept them, so reject.
    async fn server_channel_open_session(
        &mut self,
        _channel: Channel<Msg>,
        reply: client::ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.rec().rejected_channels.push("session".into());
        reply
            .reject(ChannelOpenFailure::AdministrativelyProhibited)
            .await;
        Ok(())
    }

    async fn server_channel_open_direct_tcpip(
        &mut self,
        _channel: Channel<Msg>,
        _host_to_connect: &str,
        _port_to_connect: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: client::ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.rec().rejected_channels.push("direct-tcpip".into());
        reply
            .reject(ChannelOpenFailure::AdministrativelyProhibited)
            .await;
        Ok(())
    }
}

/// Reads what the remote side sent through a forward and answers `ack:<it>`.
async fn answer_with_ack(channel: Channel<Msg>) {
    let mut s = channel.into_stream();
    let mut buf = vec![0u8; 256];
    let n = s.read(&mut buf).await.unwrap_or(0);
    let mut answer = b"ack:".to_vec();
    answer.extend_from_slice(buf.get(..n).unwrap_or_default());
    let _ = s.write_all(&answer).await;
    let _ = s.flush().await;
    let _ = s.shutdown().await;
}
