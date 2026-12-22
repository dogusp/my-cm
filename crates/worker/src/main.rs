//! `my-cm-worker`: one confined process per session (ARCHITECTURE section 2.2), and the broker's
//! resolver helper (ARCHITECTURE section 2.3).
//!
//! The main process starts it through `my_cm_sandbox::WorkerCommand` with the command line of
//! [`my_cm_worker::Invocation`], no environment, and its channel on
//! [`my_cm_worker::CHANNEL_FD`]. Started by `my_cm_sandbox::confine` with
//! `my_cm_sandbox::MAP_WRITER_ROLE` as its first argument, it is the sandbox's map writer and
//! does nothing else (`my_cm_sandbox::run_map_writer`). Otherwise, in order, the worker:
//!
//! 1. makes itself non-dumpable with no core dumps, then installs its panic hook
//!    (`worker::panic`): from then on a panic reports where it happened on the channel (never
//!    what it said) and ends the process at once, so it can never hang;
//! 2. reads its role from the command line; anything else ends it with
//!    [`my_cm_worker::exit_code::USAGE`] before it touches the channel;
//! 3. as the resolver, hands the channel to `my_cm_broker::run_resolver_helper`, which does one
//!    lookup and returns;
//! 4. as a session worker: takes the channel and does the blocking version handshake; confines
//!    itself with `my_cm_sandbox::confine` before it reads anything a server could have written,
//!    on its only thread; reports `Ready` with what the sandbox enforced, or `Fatal` if it could
//!    not confine itself; then runs the session on a current-thread Tokio runtime and exits when
//!    the main process asks, or when the channel closes (there is no `PR_SET_PDEATHSIG`: the
//!    closed channel is the signal).
//!
//! The runtime is current-thread: confinement needs a single thread, a session's work is I/O
//! that one thread serves, and fewer threads mean less to reason about inside the sandbox. A
//! session kind with CPU-heavy decoding (RDP codecs, M5) revisits this.
//!
//! This binary contains no test behaviour: the misbehaving workers the tests need are the
//! separate `my-cm-test-worker` binary.

mod worker;

use std::process::ExitCode;

/// The shipped worker's hooks: none, so every hook is the trait's empty default.
struct NoHooks;

impl worker::Hooks for NoHooks {}

fn main() -> ExitCode {
    worker::run(&NoHooks)
}
