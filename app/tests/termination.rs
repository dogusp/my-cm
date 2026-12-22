//! SIGTERM and SIGINT close the window (`my_cm::desktop::Termination`), and a second one while
//! quitting ends the process at once. The handlers stay installed for the rest of a process, so
//! each case that sends more than one signal runs in a child process of its own: this test
//! executable again, with `MY_CM_TERMINATION_CHILD` naming the test to run there.

#![allow(
    clippy::expect_used,
    clippy::panic,
    clippy::print_stdout,
    reason = "a test stops at the line that failed; a child process reports on stdout"
)]

use std::io::{BufRead, BufReader, Lines};
use std::process::{Child, ChildStdout, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use my_cm::desktop::Termination;
use rustix::process::{Pid, Signal, getpid, kill_process};

/// Names the test a child process runs.
const CHILD: &str = "MY_CM_TERMINATION_CHILD";
const PROMPTLY: Duration = Duration::from_secs(10);

/// Whether this process is the child for `test`.
fn is_child_for(test: &str) -> bool {
    std::env::var(CHILD).is_ok_and(|name| name == test)
}

/// Runs `test` again in a child process; its stdout comes back line by line.
fn spawn_child(test: &str) -> (Child, Lines<BufReader<ChildStdout>>) {
    let mut child = Command::new(std::env::current_exe().expect("the test executable"))
        .args(["--exact", test, "--nocapture", "--test-threads=1"])
        .env(CHILD, test)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("the child process");
    let lines = BufReader::new(child.stdout.take().expect("its stdout")).lines();
    (child, lines)
}

/// Waits for a line ending in `wanted` (the test runner may have started the line with the
/// test's name).
fn wait_for(lines: &mut Lines<BufReader<ChildStdout>>, wanted: &str) {
    for line in lines.by_ref() {
        if line.expect("a line").ends_with(wanted) {
            return;
        }
    }
    panic!("the child never said {wanted:?}");
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .expect("a runtime")
}

fn until_requested(termination: &Termination) {
    let deadline = Instant::now() + PROMPTLY;
    while !termination.requested() {
        assert!(Instant::now() < deadline, "the signal was not noticed");
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn sigterm_before_the_window_closes_it_once_it_is_there() {
    const TEST: &str = "sigterm_before_the_window_closes_it_once_it_is_there";
    if !is_child_for(TEST) {
        let (mut child, _lines) = spawn_child(TEST);
        let status = child.wait().expect("the child's status");
        assert!(status.success(), "{status}");
        return;
    }
    let runtime = runtime();
    let termination = Termination::install(runtime.handle()).expect("installing the handlers");
    assert!(!termination.requested());
    kill_process(getpid(), Signal::TERM).expect("signalling ourselves");
    until_requested(&termination);

    let (closes, closed) = mpsc::channel();
    termination.on_close(move || closes.send(()).is_ok());
    closed
        .recv_timeout(PROMPTLY)
        .expect("the earlier SIGTERM closes the window once it is there");
    // Still running: the signal was handled, not fatal.
}

#[test]
fn sigint_closes_the_window() {
    const TEST: &str = "sigint_closes_the_window";
    if !is_child_for(TEST) {
        let (mut child, _lines) = spawn_child(TEST);
        let status = child.wait().expect("the child's status");
        assert!(status.success(), "{status}");
        return;
    }
    let runtime = runtime();
    let termination = Termination::install(runtime.handle()).expect("installing the handlers");
    let (closes, closed) = mpsc::channel();
    termination.on_close(move || closes.send(()).is_ok());
    kill_process(getpid(), Signal::INT).expect("signalling ourselves");
    closed
        .recv_timeout(PROMPTLY)
        .expect("SIGINT closes the window");
}

#[test]
fn a_second_signal_while_quitting_ends_the_process_at_once() {
    const TEST: &str = "a_second_signal_while_quitting_ends_the_process_at_once";
    if !is_child_for(TEST) {
        let (mut child, mut lines) = spawn_child(TEST);
        let pid = Pid::from_child(&child);
        wait_for(&mut lines, "ready");
        kill_process(pid, Signal::TERM).expect("the first SIGTERM");
        wait_for(&mut lines, "quitting");
        kill_process(pid, Signal::TERM).expect("the second SIGTERM");
        let status = child.wait().expect("the child's status");
        assert_eq!(status.code(), Some(128 + 15), "{status}");
        return;
    }
    // Quits so slowly that only the second signal can end it.
    let runtime = runtime();
    let termination = Termination::install(runtime.handle()).expect("installing the handlers");
    println!("ready");
    until_requested(&termination);
    println!("quitting");
    std::thread::sleep(Duration::from_secs(30));
    panic!("the second signal did not end the process");
}
