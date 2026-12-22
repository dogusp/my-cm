//! A private D-Bus session bus for the integration tests, so they never touch the desktop's.
//!
//! The bus is a `dbus-daemon` with a configuration of our own that names **no service
//! directories**: nothing on it can be started by D-Bus activation, so no real portal or other
//! desktop service is ever spawned by a test. The daemon runs under `timeout`, so even a test
//! process killed without unwinding leaves nothing behind for long; dropping the [`PrivateBus`]
//! stops it at once. Its folder is under Cargo's `CARGO_TARGET_TMPDIR`, not the system's.
//! (The same helper as `crates/platform`'s tests; each crate keeps its own.)

#![allow(dead_code, unreachable_pub, missing_docs)]

use std::io::{BufRead, BufReader};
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

    /// Stops the bus now.
    pub fn stop(&mut self) {
        // `timeout` passes TERM on to dbus-daemon and exits with it.
        let terminated = Command::new("kill")
            .args(["-TERM", &self.child.id().to_string()])
            .status()
            .is_ok_and(|status| status.success());
        if !terminated {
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
