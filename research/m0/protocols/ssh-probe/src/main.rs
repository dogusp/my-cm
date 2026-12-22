//! M0 measurement: what russh 0.66.2 supports, checked against real OpenSSH (several versions)
//! and Dropbear servers running in local rootless containers (`tools/servers.sh`).
//!
//! Usage: `ssh-probe <state-dir> [output.json]`, where `<state-dir>` is what
//! `tools/servers.sh state` prints. Every check prints one line; the JSON file holds them all.
//! Research code: it measures, it is not product code.

mod checks;
mod config_files;
mod handler;
mod hostile;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use serde::Serialize;
use zeroize::Zeroizing;

/// One line of the results.
#[derive(Debug, Clone, Serialize)]
pub struct Row {
    pub area: String,
    pub server: String,
    pub check: String,
    pub status: Status,
    pub detail: String,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
pub enum Status {
    /// The check did what it should.
    Pass,
    /// The check failed.
    Fail,
    /// A measured fact, neither pass nor fail (a negotiated name, a timing).
    Info,
}

#[derive(Default)]
pub struct Report {
    rows: Vec<Row>,
}

impl Report {
    pub fn add(
        &mut self,
        area: &str,
        server: &str,
        check: &str,
        status: Status,
        detail: impl Into<String>,
    ) {
        let row = Row {
            area: area.into(),
            server: server.into(),
            check: check.into(),
            status,
            detail: detail.into(),
        };
        println!(
            "{:<5} {:<12} {:<16} {:<44} {}",
            match status {
                Status::Pass => "PASS",
                Status::Fail => "FAIL",
                Status::Info => "INFO",
            },
            row.area,
            row.server,
            row.check,
            row.detail
        );
        self.rows.push(row);
    }

    pub fn result<T>(
        &mut self,
        area: &str,
        server: &str,
        check: &str,
        r: &Result<T>,
        ok: impl Fn(&T) -> String,
    ) {
        match r {
            Ok(v) => self.add(area, server, check, Status::Pass, ok(v)),
            Err(e) => self.add(area, server, check, Status::Fail, format!("{e:#}")),
        }
    }
}

/// What `tools/servers.sh start` wrote: addresses, and paths to the throwaway secrets.
pub struct Env {
    pub state: PathBuf,
    pub servers: BTreeMap<String, (String, u16)>,
    pub password: Zeroizing<String>,
    pub passphrase: Zeroizing<String>,
}

impl Env {
    fn load(state: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(state.join("servers.json")).context("servers.json")?;
        let v: serde_json::Value = serde_json::from_str(&text)?;
        let mut servers = BTreeMap::new();
        let Some(map) = v["servers"].as_object() else {
            bail!("servers.json has no servers");
        };
        for (name, s) in map {
            let host = s["host"].as_str().context("host")?.to_string();
            let port = u16::try_from(s["port"].as_u64().context("port")?)?;
            servers.insert(name.clone(), (host, port));
        }
        let read_secret = |p: &str| -> Result<Zeroizing<String>> {
            Ok(Zeroizing::new(
                std::fs::read_to_string(state.join(p))?.trim().to_string(),
            ))
        };
        Ok(Self {
            state: state.to_path_buf(),
            servers,
            password: read_secret("password")?,
            passphrase: read_secret("user/passphrase")?,
        })
    }

    pub fn addr(&self, name: &str) -> Result<(String, u16)> {
        self.servers
            .get(name)
            .cloned()
            .with_context(|| format!("no server {name}"))
    }

    pub fn path(&self, rel: &str) -> PathBuf {
        self.state.join(rel)
    }
}

pub const USER: &str = "tester";
pub const TIMEOUT: Duration = Duration::from_secs(15);

#[tokio::main]
async fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let state = PathBuf::from(
        args.next()
            .context("usage: ssh-probe <state-dir> [output.json]")?,
    );
    let out = args.next().map(PathBuf::from);
    let env = Env::load(&state)?;
    let mut report = Report::default();

    let started = std::time::Instant::now();
    checks::run_all(&env, &mut report).await;
    hostile::run_all(&env, &mut report).await;
    config_files::run_all(&env, &mut report).await;

    let pass = report
        .rows
        .iter()
        .filter(|r| r.status == Status::Pass)
        .count();
    let fail = report
        .rows
        .iter()
        .filter(|r| r.status == Status::Fail)
        .count();
    println!(
        "\n{} checks: {pass} pass, {fail} fail, {} info, in {:.1} s",
        report.rows.len(),
        report.rows.len() - pass - fail,
        started.elapsed().as_secs_f64()
    );
    if let Some(out) = out {
        std::fs::write(&out, serde_json::to_string_pretty(&report.rows)?)?;
        println!("written to {}", out.display());
    }
    Ok(())
}
