//! Offline checks of the OpenSSH files my-cm has to read: `known_hosts` (sshd(8) "SSH_KNOWN_HOSTS
//! FILE FORMAT") and `ssh_config` (ssh_config(5)). The reference is OpenSSH itself on this
//! machine: `ssh-keygen -F` for known_hosts lookups and `ssh -G` for the evaluated configuration.

use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, anyhow};
use russh::keys::ssh_key::known_hosts::KnownHosts;
use russh::keys::{check_known_hosts_path, load_public_key};

use crate::{Env, Report, Status};

pub async fn run_all(env: &Env, report: &mut Report) {
    if let Err(e) = known_hosts(env, report) {
        report.add("known_hosts", "-", "setup", Status::Fail, format!("{e:#}"));
    }
    if let Err(e) = ssh_config(report) {
        report.add("ssh_config", "-", "setup", Status::Fail, format!("{e:#}"));
    }
}

fn scratch(name: &str) -> Result<PathBuf> {
    let d = std::env::temp_dir().join(format!("m0-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d)?;
    Ok(d)
}

fn line_of(path: &Path) -> Result<String> {
    Ok(std::fs::read_to_string(path)?.trim().to_string())
}

/// The key part of an OpenSSH public key line: "type base64".
fn key_part(pub_line: &str) -> String {
    pub_line
        .split_whitespace()
        .take(2)
        .collect::<Vec<_>>()
        .join(" ")
}

fn known_hosts(env: &Env, report: &mut Report) -> Result<()> {
    let dir = scratch("known-hosts")?;
    let host = "127.0.0.1";
    let port = 22201u16;
    let hp = format!("[{host}]:{port}");
    let server_key = key_part(&line_of(&env.path("host/ssh_host_ed25519_key.pub"))?);
    let other_key = key_part(&line_of(&env.path("ca/user_ca.pub"))?);
    let host_ca = key_part(&line_of(&env.path("ca/host_ca.pub"))?);
    // The key as check_server_key receives it from the wire: no comment. (russh compares whole
    // `PublicKey` values, comment included, so a key loaded from a .pub file with a comment
    // never equals a known_hosts entry and reads as "changed".)
    let server_pub =
        load_public_key(env.path("host/ssh_host_ed25519_key.pub")).map_err(|e| anyhow!("{e}"))?;
    let server_pub = russh::keys::PublicKey::new(server_pub.key_data().clone(), "");

    // name, file content, what OpenSSH does with it (from sshd(8) and ssh(1) behaviour)
    let cases: Vec<(&str, String, &str)> = vec![
        (
            "plain [host]:port",
            format!("{hp} {server_key}\n"),
            "trusted",
        ),
        (
            "hashed (ssh-keygen -H)",
            format!("{hp} {server_key}\n"),
            "trusted",
        ),
        (
            "wildcard [127.0.0.*]:port",
            format!("[127.0.0.*]:{port} {server_key}\n"),
            "trusted",
        ),
        (
            "several names, comma list",
            format!("other.invalid,{hp} {server_key}\n"),
            "trusted",
        ),
        (
            "tab-separated fields",
            format!("{hp}\t{}\n", server_key.replace(' ', "\t")),
            "trusted",
        ),
        (
            "negated pattern that does not apply",
            format!("!other.invalid,{hp} {server_key}\n"),
            "trusted",
        ),
        (
            "negated pattern that applies",
            format!("!{hp},[127.0.0.*]:{port} {server_key}\n"),
            "not trusted (negation wins)",
        ),
        (
            "@cert-authority line only",
            format!("@cert-authority {hp} {host_ca}\n"),
            "host certificates from this CA trusted",
        ),
        (
            "@revoked + plain line",
            format!("@revoked {hp} {server_key}\n{hp} {server_key}\n"),
            "refused: key revoked",
        ),
        (
            "comment, then a changed key",
            format!("# a comment\n\n{hp} {other_key}\n"),
            "refused: key changed (line 3)",
        ),
        (
            "leading spaces + trailing comment",
            format!("   {hp} {server_key} m0 comment\n"),
            "trusted",
        ),
    ];

    for (i, (name, content, openssh)) in cases.into_iter().enumerate() {
        let path = dir.join(format!("kh{i}"));
        std::fs::write(&path, &content)?;
        if name.starts_with("hashed") {
            let st = Command::new("ssh-keygen")
                .arg("-q")
                .arg("-H")
                .arg("-f")
                .arg(&path)
                .output()?;
            if !st.status.success() {
                return Err(anyhow!("ssh-keygen -H failed"));
            }
        }
        let russh = match check_known_hosts_path(host, port, &server_pub, &path) {
            Ok(true) => "trusted".to_string(),
            Ok(false) => "not found".to_string(),
            Err(e) => format!("error: {e}"),
        };
        let text = std::fs::read_to_string(&path)?;
        let parsed: Result<Vec<_>, _> = KnownHosts::new(&text).collect();
        let sshkey = match parsed {
            Ok(entries) => format!(
                "{} entr{}, markers {:?}",
                entries.len(),
                if entries.len() == 1 { "y" } else { "ies" },
                entries
                    .iter()
                    .map(|e| e.marker().map(|m| m.to_string()))
                    .collect::<Vec<_>>()
            ),
            Err(e) => format!("parse error: {e}"),
        };
        let keygen = Command::new("ssh-keygen")
            .arg("-F")
            .arg(&hp)
            .arg("-f")
            .arg(&path)
            .output()?;
        let keygen_found = String::from_utf8_lossy(&keygen.stdout)
            .lines()
            .filter(|l| !l.starts_with('#'))
            .count();
        let agrees = match openssh {
            "trusted" => russh == "trusted",
            o if o.starts_with("refused") => russh.starts_with("error"),
            o if o.starts_with("not trusted") => russh != "trusted",
            // A CA line cannot vouch for a plain key, and russh's function has no certificate input.
            _ => russh != "trusted",
        };
        report.add(
            "known_hosts",
            "-",
            name,
            if agrees { Status::Pass } else { Status::Fail },
            format!(
                "OpenSSH: {openssh} (ssh-keygen -F finds {keygen_found}); russh check_known_hosts_path: {russh}; ssh-key KnownHosts: {sshkey}"
            ),
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

fn ssh_config(report: &mut Report) -> Result<()> {
    let dir = scratch("ssh-config")?;
    let d = dir.display();
    std::fs::create_dir_all(dir.join("conf.d"))?;
    std::fs::write(
        dir.join("conf.d/10-b.conf"),
        "Host target-b\n    Port 22203\n    ProxyJump none\n",
    )?;
    let main = format!(
        "Include {d}/conf.d/*.conf

Host jump
    HostName 127.0.0.1
    Port 22201
    User tester

Match originalhost target-a
    ProxyJump jump
    CertificateFile {d}/id-cert.pub

Host target-*
    HostName 127.0.0.1
    Port 22204
    User tester
    IdentityFile {d}/id_target
    ServerAliveInterval 15

# Match host sees the HostName set above (readconf.c match_cfg_line).
Match host 127.0.0.1
    ForwardAgent yes

Host !target-x *
    Port 2200
    ServerAliveInterval 30
"
    );
    let main_path = dir.join("config");
    std::fs::write(&main_path, &main)?;

    for host in ["target-a", "target-b", "target-x", "jump"] {
        let want = ssh_g(&main_path, host)?;
        let mut cfg_reader = std::io::BufReader::new(std::fs::File::open(&main_path)?);
        let ours = ssh2_config::SshConfig::default()
            .home_dir(&dir)
            .parse(&mut cfg_reader, ssh2_config::ParseRule::STRICT)
            .map(|c| c.query(host));
        let got = match ours {
            Ok(p) => Fields {
                hostname: p.host_name.clone(),
                port: p.port.map(|v| v.to_string()),
                user: p.user.clone(),
                // `ProxyJump none` disables it; ssh -G then prints no proxyjump line.
                proxyjump: p
                    .proxy_jump
                    .as_ref()
                    .map(|v| v.join(","))
                    .filter(|v| v != "none"),
                identityfile: p
                    .identity_file
                    .as_ref()
                    .and_then(|v| v.first())
                    .map(|p| p.display().to_string()),
                certificatefile: p
                    .certificate_file
                    .as_ref()
                    .and_then(|v| v.first())
                    .map(|p| p.display().to_string()),
                serveraliveinterval: p.server_alive_interval.map(|v| v.as_secs().to_string()),
                forwardagent: p
                    .forward_agent
                    .as_ref()
                    .map(|v| format!("{v:?}").to_lowercase()),
            },
            Err(e) => {
                report.add(
                    "ssh_config",
                    host,
                    "ssh2-config 0.10.0 parse",
                    Status::Fail,
                    e.to_string(),
                );
                continue;
            }
        };
        let diff = want.diff(&got);
        report.add(
            "ssh_config",
            host,
            "ssh2-config 0.10.0 vs ssh -G",
            if diff.is_empty() {
                Status::Pass
            } else {
                Status::Fail
            },
            if diff.is_empty() {
                format!("{want:?}")
            } else {
                diff.join("; ")
            },
        );

        // russh-config rejects a file whose first line is not `Host` (here: `Include`), so it is
        // also given the file without that line.
        let without_include: String = main.lines().skip(1).map(|l| format!("{l}\n")).collect();
        for (label, text) in [
            ("russh-config 0.65.3", main.as_str()),
            (
                "russh-config 0.65.3, Include removed",
                without_include.as_str(),
            ),
        ] {
            let r = russh_config::parse(text, host).map(|c| Fields {
                hostname: c.host_config.hostname.clone(),
                port: c.host_config.port.map(|v| v.to_string()),
                user: c.host_config.user.clone(),
                proxyjump: c.host_config.proxy_jump.clone(),
                identityfile: c
                    .host_config
                    .identity_file
                    .as_ref()
                    .and_then(|v| v.first())
                    .map(|p| p.display().to_string()),
                certificatefile: None,
                serveraliveinterval: None,
                forwardagent: None,
            });
            match r {
                Ok(got) => {
                    let diff = want.diff(&got);
                    report.add(
                        "ssh_config",
                        host,
                        &format!("{label} vs ssh -G"),
                        if diff.is_empty() {
                            Status::Pass
                        } else {
                            Status::Fail
                        },
                        if diff.is_empty() {
                            "same".into()
                        } else {
                            diff.join("; ")
                        },
                    );
                }
                Err(e) => report.add(
                    "ssh_config",
                    host,
                    &format!("{label} parse"),
                    Status::Fail,
                    e.to_string(),
                ),
            }
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[derive(Debug, Default, PartialEq)]
struct Fields {
    hostname: Option<String>,
    port: Option<String>,
    user: Option<String>,
    proxyjump: Option<String>,
    identityfile: Option<String>,
    certificatefile: Option<String>,
    serveraliveinterval: Option<String>,
    forwardagent: Option<String>,
}

impl Fields {
    /// Differences on the fields OpenSSH set from the file (`ssh -G` also prints defaults; a
    /// field the library leaves unset where `ssh -G` shows a default is not counted).
    fn diff(&self, got: &Fields) -> Vec<String> {
        let mut out = vec![];
        let pairs = [
            ("hostname", &self.hostname, &got.hostname),
            ("port", &self.port, &got.port),
            ("user", &self.user, &got.user),
            ("proxyjump", &self.proxyjump, &got.proxyjump),
            ("identityfile", &self.identityfile, &got.identityfile),
            (
                "certificatefile",
                &self.certificatefile,
                &got.certificatefile,
            ),
            (
                "serveraliveinterval",
                &self.serveraliveinterval,
                &got.serveraliveinterval,
            ),
            ("forwardagent", &self.forwardagent, &got.forwardagent),
        ];
        for (name, want, got) in pairs {
            if want != got {
                out.push(format!("{name}: ssh -G {want:?}, library {got:?}"));
            }
        }
        out
    }
}

/// Runs `ssh -G` and keeps the fields that came from the file, not OpenSSH's own defaults.
fn ssh_g(config: &Path, host: &str) -> Result<Fields> {
    let out = Command::new("ssh")
        .arg("-G")
        .arg("-F")
        .arg(config)
        .arg(host)
        .output()
        .context("ssh -G")?;
    if !out.status.success() {
        return Err(anyhow!(
            "ssh -G {host}: {}",
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    let get = |k: &str| {
        text.lines()
            .find_map(|l| l.strip_prefix(&format!("{k} ")).map(str::to_string))
    };
    let dir = config
        .parent()
        .map(|p| p.display().to_string())
        .unwrap_or_default();
    let from_file = |v: Option<String>| v.filter(|s| s.starts_with(&dir));
    let interval = get("serveraliveinterval").filter(|v| v != "0");
    let forward = get("forwardagent").filter(|v| v != "no");
    Ok(Fields {
        hostname: get("hostname").filter(|h| h != host),
        port: get("port").filter(|p| p != "22"),
        user: get("user").filter(|u| u == "tester"),
        proxyjump: get("proxyjump"),
        identityfile: from_file(get("identityfile")),
        certificatefile: from_file(get("certificatefile")),
        serveraliveinterval: interval,
        forwardagent: forward,
    })
}
