//! What both harness-less test binaries share: a small runner (filters by substring like libtest,
//! `--list`, a watchdog), and the resolver helper roles the binary plays when the broker starts
//! it again as its resolver helper: the real one, and hostile ones.

#![allow(clippy::print_stderr, reason = "a harness-less test reports on stderr")]

use std::os::fd::{FromRawFd, OwnedFd};
use std::process::ExitCode;
use std::time::Duration;

use my_cm_broker::{RESOLVER_HELPER_FD, ResolverHelper, run_resolver_helper};

pub(crate) type TestResult = Result<(), Box<dyn std::error::Error>>;

/// A named scenario.
pub(crate) type Scenario = (&'static str, fn() -> TestResult);

const HELPER_ROLE: &str = "--resolver-helper";

/// The resolver helper as the tests start it: this binary, in the role `role` (`honest`, or one
/// of the scripted roles in `helper_role`).
pub(crate) fn helper(role: &str) -> Result<ResolverHelper, Box<dyn std::error::Error>> {
    helper_from(&std::env::current_exe()?, role)
}

/// The resolver helper `program` (this binary or a copy of it), in the role `role`.
pub(crate) fn helper_from(
    program: &std::path::Path,
    role: &str,
) -> Result<ResolverHelper, Box<dyn std::error::Error>> {
    Ok(ResolverHelper::new(
        my_cm_sandbox::WorkerProgram::open(program)?,
        [HELPER_ROLE, role],
    ))
}

/// Runs the binary: a helper role if the broker started it as one, the scenarios otherwise.
pub(crate) fn main(binary: &str, scenarios: &[Scenario]) -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some(HELPER_ROLE) {
        return helper_role(args.get(1).map(String::as_str).unwrap_or(""));
    }
    if args.iter().any(|a| a == "--list") {
        for (name, _) in scenarios {
            eprintln!("{name}: test");
        }
        return ExitCode::SUCCESS;
    }
    // A hung scenario must fail the run, not stall it.
    let binary_name = binary.to_owned();
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(120));
        eprintln!("{binary_name}: timed out after 120 s");
        std::process::exit(1);
    });
    let filters: Vec<&String> = args.iter().filter(|a| !a.starts_with('-')).collect();
    let (mut ran, mut failed) = (0, 0);
    for (name, scenario) in scenarios {
        if !filters.is_empty() && !filters.iter().any(|f| name.contains(f.as_str())) {
            continue;
        }
        ran += 1;
        match scenario() {
            Ok(()) => eprintln!("test {name} ... ok"),
            Err(e) => {
                failed += 1;
                eprintln!("test {name} ... FAILED: {e}");
            }
        }
    }
    eprintln!("{binary}: {} passed, {failed} failed", ran - failed);
    if failed == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

/// A current-thread runtime with I/O and time, as the main process's.
pub(crate) fn block_on<F: std::future::Future>(future: F) -> Result<F::Output, std::io::Error> {
    Ok(tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(future))
}

fn helper_role(role: &str) -> ExitCode {
    // SAFETY: the broker started this process with its channel on RESOLVER_HELPER_FD and
    // nothing else in this process owns that descriptor.
    let channel = unsafe { OwnedFd::from_raw_fd(RESOLVER_HELPER_FD) };
    let send = |bytes: &[u8]| {
        let mut request = [0u8; 512];
        let _ = rustix::net::recv(&channel, &mut request[..], rustix::net::RecvFlags::empty());
        let _ = rustix::net::send(&channel, bytes, rustix::net::SendFlags::empty());
    };
    match role {
        "honest" => run_resolver_helper(channel),
        // Bytes that are no answer.
        "garbage" => {
            send(b"\x00\x05junk");
            ExitCode::SUCCESS
        }
        // An IPv4 record whatever was asked (the tests ask names of both families).
        "wrong-family" => {
            let mut answer = vec![0u8, 1, 4, 192, 0, 2, 1];
            answer.extend_from_slice(&[0; 12 + 4]);
            let mut ipv6_answer = vec![0u8, 1, 6];
            ipv6_answer.extend_from_slice(
                &std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1).octets(),
            );
            ipv6_answer.extend_from_slice(&[0; 4]);
            let mut request = [0u8; 512];
            let received =
                rustix::net::recv(&channel, &mut request[..], rustix::net::RecvFlags::empty());
            let asked_v6 = received.is_ok() && request[0] == 6;
            let reply = if asked_v6 { answer } else { ipv6_answer };
            let _ = rustix::net::send(&channel, &reply, rustix::net::SendFlags::empty());
            ExitCode::SUCCESS
        }
        // Every name is unknown (a hermetic stand-in for a name server's NXDOMAIN).
        "not-found" => {
            send(&[1]);
            ExitCode::SUCCESS
        }
        // Scripted answers: 127.0.0.1 for A, "no address" for AAAA, delivered in a hostile way.
        "twice" | "answer-then-hang" | "fdpass" | "huge" | "empty" | "flood" => {
            scripted(role, &channel);
            ExitCode::SUCCESS
        }
        // Never answers.
        "hang" => {
            std::thread::sleep(Duration::from_secs(60));
            ExitCode::SUCCESS
        }
        // Exits without a word.
        "silent-exit" => ExitCode::FAILURE,
        _ => ExitCode::from(9),
    }
}

/// The hostile ways of answering, for a request read from `channel`.
fn scripted(role: &str, channel: &OwnedFd) {
    use rustix::net::{SendFlags, recv, send};
    let mut request = [0u8; 512];
    let received = recv(channel, &mut request[..], rustix::net::RecvFlags::empty());
    let asked_v6 = received.is_ok() && request[0] == 6;
    let record = |last: u8| {
        let mut answer = vec![0u8, 1, 4, 127, 0, 0, last];
        answer.extend_from_slice(&[0; 12 + 4]);
        answer
    };
    let honest = if asked_v6 { vec![1u8] } else { record(1) };
    let say = |bytes: &[u8]| {
        let _ = send(channel, bytes, SendFlags::NOSIGNAL);
    };
    match role {
        // A second answer after the first: only the first is read.
        "twice" => {
            say(&honest);
            say(&if asked_v6 { vec![1u8] } else { record(2) });
        }
        // Answers, then stays: it is killed once its grace is over.
        "answer-then-hang" => {
            say(&honest);
            std::thread::sleep(Duration::from_secs(60));
        }
        // Descriptors attached to the answer: never accepted by the main side.
        "fdpass" => {
            use std::mem::MaybeUninit;
            use std::os::fd::AsFd;
            let Ok(null) = std::fs::File::open("/dev/null") else {
                return;
            };
            let fds = [null.as_fd(); 8];
            let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(8))];
            let mut control = rustix::net::SendAncillaryBuffer::new(&mut space);
            if !control.push(rustix::net::SendAncillaryMessage::ScmRights(&fds)) {
                return;
            }
            let _ = rustix::net::sendmsg(
                channel,
                &[std::io::IoSlice::new(&honest)],
                &mut control,
                SendFlags::NOSIGNAL,
            );
        }
        // One packet far longer than any answer.
        "huge" => say(&vec![0u8; 100_000]),
        // An empty packet.
        "empty" => say(&[]),
        // Packets as fast as the socket takes them, then stays.
        "flood" => {
            for _ in 0..100_000 {
                if send(
                    channel,
                    &[0u8; 4000],
                    SendFlags::DONTWAIT | SendFlags::NOSIGNAL,
                )
                .is_err()
                {
                    break;
                }
            }
            std::thread::sleep(Duration::from_secs(60));
        }
        _ => {}
    }
}

/// The descriptors this process has open.
pub(crate) fn open_fds() -> Result<usize, std::io::Error> {
    Ok(std::fs::read_dir("/proc/self/fd")?.count())
}

/// The processes this process started that still exist (zombies included).
pub(crate) fn children() -> Result<Vec<String>, std::io::Error> {
    let mut children = Vec::new();
    for task in std::fs::read_dir("/proc/self/task")? {
        let text = std::fs::read_to_string(task?.path().join("children")).unwrap_or_default();
        children.extend(text.split_whitespace().map(str::to_owned));
    }
    Ok(children)
}

/// Waits up to 2 s for every child process to be gone (a killed helper is reaped in the
/// background, a moment later); the ones left otherwise.
pub(crate) fn children_after_grace() -> Result<Vec<String>, std::io::Error> {
    for _ in 0..100 {
        let left = children()?;
        if left.is_empty() {
            return Ok(left);
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    children()
}
