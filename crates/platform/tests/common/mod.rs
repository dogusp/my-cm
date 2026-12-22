//! A private D-Bus session bus for the integration tests, so they never touch the desktop's.
//!
//! The bus is a `dbus-daemon` with a configuration of our own that names **no service
//! directories**: nothing on it can be started by D-Bus activation, so no real portal or other
//! desktop service is ever spawned by a test. The daemon runs under `timeout`, so even a test
//! process killed without unwinding leaves nothing behind for long; dropping the [`PrivateBus`]
//! stops it at once. Its folder is under Cargo's `CARGO_TARGET_TMPDIR`, not the system's.

#![allow(dead_code, unreachable_pub, missing_docs)]

use std::io::{BufRead, BufReader, Read};
use std::process::{Child, Command, Stdio};

/// How long a private bus may live at most, whatever happens to the test process.
const BUS_LIFETIME_SECS: &str = "120";

pub type TestResult = Result<(), Box<dyn std::error::Error>>;

pub struct PrivateBus {
    /// `timeout`, the parent of `dbus-daemon`.
    child: Child,
    address: String,
    _dir: tempfile::TempDir,
}

impl PrivateBus {
    pub fn start() -> Result<Self, Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))?;
        let config = dir.path().join("bus.conf");
        let socket = dir.path().join("bus");
        std::fs::write(
            &config,
            format!(
                r#"<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig>
  <type>session</type>
  <listen>unix:path={}</listen>
  <auth>EXTERNAL</auth>
  <policy context="default">
    <allow send_destination="*"/>
    <allow receive_sender="*"/>
    <allow own="*"/>
  </policy>
</busconfig>
"#,
                socket.display()
            ),
        )?;
        let mut child = Command::new("timeout")
            .args([
                "--signal=TERM",
                "--kill-after=5",
                BUS_LIFETIME_SECS,
                "dbus-daemon",
            ])
            .arg(format!("--config-file={}", config.display()))
            .args(["--nofork", "--print-address=1", "--nopidfile", "--nosyslog"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .env_remove("DBUS_SESSION_BUS_ADDRESS")
            .spawn()?;
        let mut line = String::new();
        let read = match child.stdout.take() {
            Some(stdout) => BufReader::new(stdout).read_line(&mut line),
            None => Ok(0),
        };
        let address = line.trim().to_owned();
        let bus = Self {
            child,
            address,
            _dir: dir,
        };
        if read? == 0 || bus.address.is_empty() {
            return Err("dbus-daemon printed no address".into());
        }
        Ok(bus)
    }

    pub fn address(&self) -> &str {
        &self.address
    }

    /// Stops the bus now, as when the session ends.
    pub fn stop(&mut self) {
        // `timeout` passes TERM on to dbus-daemon and exits with it.
        let terminated = Command::new("kill")
            .args(["-TERM", &self.child.id().to_string()])
            .status()
            .is_ok_and(|status| status.success());
        if !terminated {
            // Without `kill`, end `timeout` itself; dbus-daemon then goes at its deadline.
            let _ = self.child.kill();
        }
        let _ = self.child.wait();
    }
}

impl Drop for PrivateBus {
    fn drop(&mut self) {
        if matches!(self.child.try_wait(), Ok(None)) {
            self.stop();
        }
    }
}

/// A D-Bus peer that owns `name` and then never answers anything: its only runtime thread is
/// blocked, as in a process that hangs. [`HungOwner::release`] lets it go and closes it.
pub struct HungOwner {
    release: std::sync::mpsc::Sender<()>,
    thread: std::thread::JoinHandle<Result<(), String>>,
}

pub fn hung_name_owner(address: &str, name: &str) -> Result<HungOwner, Box<dyn std::error::Error>> {
    let (ready_tx, ready_rx) = std::sync::mpsc::channel::<Result<(), String>>();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let address = address.to_owned();
    let name = name.to_owned();
    let thread = std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| e.to_string())?;
        runtime.block_on(async move {
            let owned = async {
                let connection = zbus::connection::Builder::address(address.as_str())
                    .build()
                    .await?;
                connection.request_name(name.as_str()).await?;
                Ok::<_, zbus::Error>(connection)
            }
            .await;
            match owned {
                Ok(connection) => {
                    let _ = ready_tx.send(Ok(()));
                    // Blocks the only thread of the runtime: nothing on this connection runs
                    // until the test lets go.
                    let _ = release_rx.recv();
                    drop(connection);
                    Ok(())
                }
                Err(error) => {
                    let _ = ready_tx.send(Err(error.to_string()));
                    Err(error.to_string())
                }
            }
        })
    });
    ready_rx.recv()??;
    Ok(HungOwner {
        release: release_tx,
        thread,
    })
}

impl HungOwner {
    pub fn release(self) -> Result<(), Box<dyn std::error::Error>> {
        let _ = self.release.send(());
        self.thread
            .join()
            .map_err(|_| "the hung owner's thread panicked")??;
        Ok(())
    }
}

/// Another program, not this test binary, that owns `name` until it is dropped: a Python
/// process (dbus-python) that never answers calls.
pub struct ForeignOwner {
    child: Child,
    pid: u32,
}

const FOREIGN_OWNER: &str = r#"
import os, sys, dbus
bus = dbus.bus.BusConnection(sys.argv[1])
reply = bus.request_name(sys.argv[2], dbus.bus.NAME_FLAG_DO_NOT_QUEUE)
owned = reply == dbus.bus.REQUEST_NAME_REPLY_PRIMARY_OWNER
print(f"owned {os.getpid()}" if owned else "refused", flush=True)
sys.stdin.read()
"#;

pub fn foreign_name_owner(
    address: &str,
    name: &str,
) -> Result<ForeignOwner, Box<dyn std::error::Error>> {
    let mut child = Command::new("timeout")
        .args([
            "--signal=TERM",
            "--kill-after=5",
            BUS_LIFETIME_SECS,
            "python3",
            "-I",
            "-c",
        ])
        .arg(FOREIGN_OWNER)
        .args([address, name])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut line = String::new();
    if let Some(stdout) = child.stdout.take() {
        BufReader::new(stdout).read_line(&mut line)?;
    }
    let pid = line
        .trim()
        .strip_prefix("owned ")
        .and_then(|pid| pid.parse().ok());
    let mut owner = ForeignOwner { child, pid: 0 };
    match pid {
        Some(pid) => {
            owner.pid = pid;
            Ok(owner)
        }
        None => {
            // Say why (a missing `dbus` module, a refused name), so a broken test environment
            // is not mistaken for a broken claim.
            // Closing its stdin ends it (it may be waiting there after "refused"), so reading
            // its stderr to the end cannot hang.
            drop(owner.child.stdin.take());
            let mut why = String::new();
            if let Some(stderr) = owner.child.stderr.take() {
                stderr.take(4096).read_to_string(&mut why)?;
            }
            Err(format!("the foreign owner did not get the name: {line:?}; stderr: {why:?}").into())
        }
    }
}

impl ForeignOwner {
    /// The process ID of the Python process itself.
    pub fn pid(&self) -> u32 {
        self.pid
    }
}

impl Drop for ForeignOwner {
    fn drop(&mut self) {
        // Closing its stdin ends it; `timeout` then exits with it.
        drop(self.child.stdin.take());
        let _ = self.child.wait();
    }
}
