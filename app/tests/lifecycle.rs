//! The program itself, headless (Qt's offscreen platform) on a private session bus: it becomes
//! the instance, a second start hands over and exits, and SIGTERM closes the window cleanly
//! and gives the name up.

mod common;

use std::io::{BufRead, BufReader};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use common::{PrivateBus, TestResult};
use my_cm::APP_ID;

/// How long anything here may take.
const PROMPTLY: Duration = Duration::from_secs(20);

/// A my-cm process that is killed if the test ends early.
struct Program(Child);

impl Drop for Program {
    fn drop(&mut self) {
        if matches!(self.0.try_wait(), Ok(None)) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

fn my_cm(bus: &PrivateBus) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_my-cm"));
    command
        .env("DBUS_SESSION_BUS_ADDRESS", bus.address())
        .env("QT_QPA_PLATFORM", "offscreen")
        .env_remove("WAYLAND_DISPLAY")
        .env_remove("DISPLAY")
        .env_remove("XDG_ACTIVATION_TOKEN")
        .env_remove("DESKTOP_STARTUP_ID")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    command
}

fn wait(child: &mut Child) -> Result<ExitStatus, Box<dyn std::error::Error>> {
    let deadline = Instant::now() + PROMPTLY;
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(status);
        }
        if Instant::now() > deadline {
            return Err("my-cm did not exit in time".into());
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

async fn name_owned(bus: &PrivateBus) -> Result<bool, Box<dyn std::error::Error>> {
    let connection = zbus::connection::Builder::address(bus.address())
        .build()
        .await?;
    let dbus = zbus::fdo::DBusProxy::new(&connection).await?;
    Ok(dbus.name_has_owner(APP_ID.try_into()?).await?)
}

async fn until_owned(bus: &PrivateBus, owned: bool) -> TestResult {
    let deadline = Instant::now() + PROMPTLY;
    while name_owned(bus).await? != owned {
        if Instant::now() > deadline {
            return Err(format!(
                "the name was not {} in time",
                if owned { "taken" } else { "given up" }
            )
            .into());
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn starts_hands_over_and_ends_cleanly_on_sigterm() -> TestResult {
    let bus = PrivateBus::start()?;
    let mut first = Program(my_cm(&bus).spawn()?);
    // Its log, line by line, as it comes.
    let (lines, log) = mpsc::channel();
    let stderr = first.0.stderr.take().ok_or("no stderr")?;
    let reader = std::thread::spawn(move || {
        for line in BufReader::new(stderr).lines().map_while(Result::ok) {
            if lines.send(line).is_err() {
                break;
            }
        }
    });
    until_owned(&bus, true).await?;
    let deadline = Instant::now() + PROMPTLY;
    while !log.recv_timeout(PROMPTLY)?.contains("the window is open") {
        if Instant::now() > deadline {
            return Err("the window did not open".into());
        }
    }

    let mut second = Program(my_cm(&bus).spawn()?);
    assert!(
        wait(&mut second.0)?.success(),
        "the second start hands over and exits"
    );
    assert!(first.0.try_wait()?.is_none(), "the first keeps running");

    rustix::process::kill_process(
        rustix::process::Pid::from_raw(i32::try_from(first.0.id())?).ok_or("a pid")?,
        rustix::process::Signal::TERM,
    )?;
    let status = wait(&mut first.0)?;
    reader.join().map_err(|_| "the log reader panicked")?;
    let log: Vec<String> = log.try_iter().collect();
    let log = log.join("\n");
    assert!(
        status.success(),
        "SIGTERM closes the window like its Close button: {status}\n{log}"
    );
    assert!(log.contains("SIGTERM: my-cm is quitting"), "{log}");
    assert!(!name_owned(&bus).await?, "the name is given up");
    Ok(())
}
