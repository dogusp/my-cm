//! The writers' lock: the order of threads, the deadline, fairness against other processes,
//! and nothing left locked by a waiter that gave up.
//!
//! The other processes are this test binary run again: a child sees
//! `MY_CM_HOSTKEYS_LOCK_HOLDER` and runs only [`holder_process`].

use super::*;

use std::path::PathBuf;
use std::process::{Child, Command};
use std::sync::mpsc::channel;

const CHILD_ENV: &str = "MY_CM_HOSTKEYS_LOCK_HOLDER";
/// A child never outlives this, even if the parent test died without stopping it.
const CHILD_LIFETIME: Duration = Duration::from_secs(60);

fn paths(dir: &Path) -> (PathBuf, PathBuf) {
    (dir.join(".known_hosts.gate"), dir.join(".known_hosts.lock"))
}

fn far() -> Instant {
    Instant::now() + Duration::from_secs(60)
}

/// Waits until `path` exists (a child's signal).
fn wait_for(path: &Path) {
    let start = Instant::now();
    while !path.exists() {
        assert!(
            start.elapsed() < CHILD_LIFETIME,
            "{} never came",
            path.display()
        );
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// A child process, killed if the test stops before it ends.
struct ChildGuard(Option<Child>);

impl ChildGuard {
    fn spawn(mode: &str, dir: &Path, id: usize) -> Self {
        let child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "store::lock::tests::holder_process",
                "--test-threads=1",
                "--quiet",
            ])
            .env(CHILD_ENV, format!("{mode}\n{id}\n{}", dir.display()))
            .spawn()
            .unwrap();
        Self(Some(child))
    }

    fn wait_success(mut self) -> bool {
        self.0.take().unwrap().wait().unwrap().success()
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

#[test]
fn holder_process() {
    // Only does something in a child process started by the tests below.
    let Ok(spec) = std::env::var(CHILD_ENV) else {
        return;
    };
    static CHILD: Queue = Queue::new();
    let mut parts = spec.splitn(3, '\n');
    let (mode, id, dir) = (
        parts.next().unwrap(),
        parts.next().unwrap(),
        PathBuf::from(parts.next().unwrap()),
    );
    let (gate, lock) = paths(&dir);
    let ready = dir.join(format!("ready-{id}"));
    let end = Instant::now() + CHILD_LIFETIME;
    match mode {
        // The hardest rival that keeps to the protocol: the gate, the lock, the gate let go,
        // 2 ms of work, and the lock let go and asked for again at once, on descriptors kept
        // open (no thread, no queue, no open between two holds), until told to stop.
        "loop" => {
            let gate = open_lock_file(&gate).unwrap();
            let lock = open_lock_file(&lock).unwrap();
            let mut stop = false;
            while !stop {
                flock_blocking(&gate).unwrap();
                flock_blocking(&lock).unwrap();
                rustix::fs::flock(&gate, FlockOperation::Unlock).unwrap();
                if !ready.exists() {
                    File::create(&ready).unwrap();
                }
                stop = dir.join("stop").exists() || Instant::now() >= end;
                let until = Instant::now() + Duration::from_millis(2);
                while Instant::now() < until {
                    std::hint::spin_loop();
                }
                rustix::fs::flock(&lock, FlockOperation::Unlock).unwrap();
            }
        }
        // Holds the lock until told to let it go.
        "hold" => {
            let held = WritersLock::acquire(&CHILD, &gate, &lock, far()).unwrap();
            File::create(&ready).unwrap();
            while !dir.join("release").exists() && Instant::now() < end {
                std::thread::sleep(Duration::from_millis(1));
            }
            drop(held);
        }
        // Both files can be locked once the abandoned waiter of the other process has run and
        // let go: retried for at most 20 s (it stops at the first success), so a loaded
        // machine is not mistaken for a leak, while a leaked lock still fails.
        "try" => {
            let gate = open_lock_file(&gate).unwrap();
            let lock = open_lock_file(&lock).unwrap();
            let give_up = Instant::now() + Duration::from_secs(20);
            for file in [&gate, &lock] {
                loop {
                    match rustix::fs::flock(file, FlockOperation::NonBlockingLockExclusive) {
                        Ok(()) => break,
                        Err(rustix::io::Errno::WOULDBLOCK | rustix::io::Errno::INTR)
                            if Instant::now() < give_up =>
                        {
                            std::thread::sleep(Duration::from_millis(1));
                        }
                        Err(errno) => panic!("still locked: {errno}"),
                    }
                }
            }
        }
        other => panic!("unknown mode {other}"),
    }
}

#[test]
fn turns_are_taken_in_arrival_order() {
    static QUEUE: Queue = Queue::new();
    let first = QUEUE.take(far()).unwrap();
    let (order, record) = channel();
    let threads: Vec<_> = (0..8)
        .map(|index| {
            let order = order.clone();
            let thread = std::thread::spawn(move || {
                let turn = QUEUE.take(far()).unwrap();
                order.send(index).unwrap();
                drop(turn);
            });
            // The next thread is started only once this one is queued.
            while QUEUE.waiting() <= index {
                assert!(
                    !thread.is_finished(),
                    "thread {index} ended without queueing"
                );
                std::thread::yield_now();
            }
            thread
        })
        .collect();
    drop(first);
    for thread in threads {
        thread.join().unwrap();
    }
    drop(order);
    assert_eq!(
        record.iter().collect::<Vec<_>>(),
        (0..8).collect::<Vec<_>>()
    );
}

#[test]
fn a_thread_gives_up_at_its_deadline_and_the_queue_moves_on() {
    static QUEUE: Queue = Queue::new();
    const PATIENCE: Duration = Duration::from_secs(2);
    let first = QUEUE.take(far()).unwrap();
    let patient = std::thread::spawn(|| {
        // Queued first, gives up after 2 s.
        let start = Instant::now();
        let outcome = QUEUE.take(start + PATIENCE);
        (outcome.err(), start.elapsed())
    });
    while QUEUE.waiting() < 1 {
        assert!(!patient.is_finished(), "gave up before it was seen queued");
        std::thread::yield_now();
    }
    let second = std::thread::spawn(|| QUEUE.take(far()).is_ok());
    // The second must queue while the first still waits, or the test proves nothing.
    while QUEUE.waiting() < 2 {
        assert!(
            !patient.is_finished(),
            "the second thread was not queued in time"
        );
        std::thread::yield_now();
    }
    let (failure, waited) = patient.join().unwrap();
    assert!(matches!(failure, Some(Failure::Busy)));
    // One deadline: less than two of them.
    assert!(waited >= PATIENCE, "{waited:?}");
    assert!(waited < PATIENCE * 2, "{waited:?}");
    // The ticket that gave up does not hold up the next one.
    drop(first);
    assert!(second.join().unwrap());
    assert_eq!(QUEUE.waiting(), 0);
}

#[test]
fn a_waiter_is_not_starved_by_a_process_relocking_at_once() {
    static QUEUE: Queue = Queue::new();
    let dir = tempfile::tempdir().unwrap();
    let (gate, lock) = paths(dir.path());
    let holder = ChildGuard::spawn("loop", dir.path(), 0);
    wait_for(&dir.path().join("ready-0"));
    let mut total = Duration::ZERO;
    for _ in 0..50 {
        let start = Instant::now();
        let held = WritersLock::acquire(&QUEUE, &gate, &lock, start + LOCK_TIMEOUT);
        let waited = start.elapsed();
        assert!(held.is_ok(), "gave up after {waited:?}");
        total += waited;
        drop(held);
    }
    // Well within the deadline, every time: all 50 waits together take less than a quarter
    // of one deadline. Measured at load 130 on 24 cores (2026-12-22): 0.11 to 0.14 s; the
    // former 10 ms poll took 11 to 17 s here, and a blocking `flock` without the gate
    // 0.02 to 0.58 s.
    assert!(total < LOCK_TIMEOUT / 4, "50 waits took {total:?}");
    File::create(dir.path().join("stop")).unwrap();
    assert!(holder.wait_success());
}

#[test]
fn a_waiter_gives_up_at_the_deadline_and_leaves_nothing_locked() {
    static QUEUE: Queue = Queue::new();
    let dir = tempfile::tempdir().unwrap();
    let (gate, lock) = paths(dir.path());
    let holder = ChildGuard::spawn("hold", dir.path(), 0);
    wait_for(&dir.path().join("ready-0"));

    let start = Instant::now();
    let outcome = WritersLock::acquire(&QUEUE, &gate, &lock, start + Duration::from_secs(1));
    let waited = start.elapsed();
    assert!(matches!(outcome, Err(Failure::Busy)));
    assert!(waited >= Duration::from_secs(1), "{waited:?}");
    assert!(waited < Duration::from_secs(6), "{waited:?}");
    // The abandoned waiter keeps this process's turn while it still waits for the holder.
    assert!(matches!(
        WritersLock::acquire(
            &QUEUE,
            &gate,
            &lock,
            Instant::now() + Duration::from_millis(200)
        ),
        Err(Failure::Busy)
    ));

    // The holder lets go: another process gets both files without waiting for this one.
    File::create(dir.path().join("release")).unwrap();
    assert!(holder.wait_success());
    assert!(ChildGuard::spawn("try", dir.path(), 1).wait_success());
    // And the turn here has passed on.
    let start = Instant::now();
    let held = WritersLock::acquire(&QUEUE, &gate, &lock, start + LOCK_TIMEOUT);
    assert!(held.is_ok());
    assert!(start.elapsed() < LOCK_TIMEOUT / 4);
}

#[test]
fn lock_files_are_private_and_never_followed() {
    use std::os::unix::fs::PermissionsExt;
    static QUEUE: Queue = Queue::new();
    let dir = tempfile::tempdir().unwrap();
    let (gate, lock) = paths(dir.path());
    let held = WritersLock::acquire(&QUEUE, &gate, &lock, far()).unwrap();
    for path in [&gate, &lock] {
        let mode = std::fs::metadata(path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "{}", path.display());
    }
    drop(held);
    // A link in place of a lock file is refused, and its target is not created.
    std::fs::remove_file(&lock).unwrap();
    std::os::unix::fs::symlink(dir.path().join("elsewhere"), &lock).unwrap();
    assert!(matches!(
        WritersLock::acquire(&QUEUE, &gate, &lock, far()),
        Err(Failure::Io(_))
    ));
    assert!(!dir.path().join("elsewhere").exists());
    // The turn was given back after the failure.
    std::fs::remove_file(&lock).unwrap();
    assert!(WritersLock::acquire(&QUEUE, &gate, &lock, Instant::now() + LOCK_TIMEOUT).is_ok());
}
