//! The session role after confinement: the lifecycle every session kind shares.
//!
//! No protocol runs here yet (SSH arrives in M3, RDP in M5, VNC in M6). What runs is the real
//! skeleton they will be added to: answer liveness checks, end when asked, end when the channel
//! closes. A session cannot be started without a protocol, so the one message that starts one, a
//! connected socket from the broker, is answered with a fatal "no protocol" report and the worker
//! ends; it never pretends to run a session.

use my_cm_ipc::{BoundedString, Error, FatalKind, FatalReport, MainCommand, WorkerEndpoint};
use my_cm_worker::exit_code;

use super::Hooks;
use super::report;

/// The report for a connected socket that no protocol can use.
pub(crate) const NO_PROTOCOL: &str = "no protocol for this session kind: this build of the worker \
     runs no session protocol, so it cannot use the connected socket it was given";

/// What a session's commands lead to.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Step {
    /// Answer a liveness check.
    Pong(u64),
    /// End normally.
    End,
    /// Report this and end.
    Fatal(FatalReport),
}

/// Decides what to do with a received command, or a receive error.
pub(crate) fn step(received: Result<MainCommand, Error>) -> Step {
    match received {
        Ok(MainCommand::Ping { nonce }) => Step::Pong(nonce),
        Ok(MainCommand::Shutdown) | Err(Error::Closed) => Step::End,
        // Dropped with the command: the socket closes here and now.
        Ok(MainCommand::ConnectedSocket { .. }) => Step::Fatal(FatalReport {
            kind: FatalKind::Protocol,
            detail: BoundedString::truncating(NO_PROTOCOL),
        }),
        Ok(MainCommand::BufferReleased { .. }) => Step::Fatal(FatalReport {
            kind: FatalKind::Protocol,
            detail: BoundedString::truncating(
                "a framebuffer was released, but this session has no screen",
            ),
        }),
        Err(error) => Step::Fatal(FatalReport {
            kind: FatalKind::Protocol,
            detail: report::detail(&error),
        }),
    }
}

/// The exit status after a send failed: the main process closed the channel (it is gone, or
/// ended the session), or the channel broke.
pub(crate) fn exit_after_send_error(error: &Error) -> u8 {
    match error {
        Error::Closed => exit_code::SUCCESS,
        _ => exit_code::FATAL,
    }
}

/// Serves the session until it ends; returns the exit status. The panic hook stops reporting on
/// the channel before the channel closes.
pub(crate) async fn serve(endpoint: WorkerEndpoint, hooks: &impl Hooks) -> u8 {
    // `into_async` closes the channel if it fails, so the panic hook lets go of it first and
    // takes it again once the async endpoint holds it (the same descriptor, CHANNEL_FD).
    // Inside `block_on` the only failure (no runtime) cannot happen; the endpoint is gone with
    // it, so the exit status is the report.
    super::panic::stop_reporting();
    let Ok(mut endpoint) = endpoint.into_async() else {
        return exit_code::FATAL;
    };
    super::panic::report_to(my_cm_worker::CHANNEL_FD);
    let code = loop {
        match step(endpoint.recv().await) {
            Step::Pong(nonce) => {
                hooks.on_ping();
                if let Err(error) = endpoint.pong(nonce).await {
                    break exit_after_send_error(&error);
                }
            }
            Step::End => break exit_code::SUCCESS,
            Step::Fatal(report) => {
                let _ = endpoint.fatal(report).await;
                break exit_code::FATAL;
            }
        }
    };
    super::panic::stop_reporting();
    code
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pings_are_answered_and_shutdown_or_close_ends() {
        assert_eq!(step(Ok(MainCommand::Ping { nonce: 7 })), Step::Pong(7));
        assert_eq!(step(Ok(MainCommand::Shutdown)), Step::End);
        assert_eq!(step(Err(Error::Closed)), Step::End);
    }

    #[test]
    fn channel_errors_are_fatal_protocol_reports() {
        let Step::Fatal(report) = step(Err(Error::EmptyPacket)) else {
            panic!("an empty packet must end the session");
        };
        assert_eq!(report.kind, FatalKind::Protocol);
        assert_eq!(report.detail.as_str(), "an empty packet arrived");
    }

    #[test]
    fn a_connected_socket_without_a_protocol_is_refused_plainly()
    -> Result<(), Box<dyn std::error::Error>> {
        // The broker hands over connected TCP sockets; a loopback pair stands in for one.
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        let client = std::net::TcpStream::connect(listener.local_addr()?)?;
        let socket = my_cm_ipc::ConnectedSocket::from_fd(client.into())?;
        let Step::Fatal(report) = step(Ok(MainCommand::ConnectedSocket {
            id: my_cm_ipc::SocketId(1),
            socket,
        })) else {
            panic!("a connected socket must be refused");
        };
        assert_eq!(report.kind, FatalKind::Protocol);
        assert!(
            report
                .detail
                .starts_with("no protocol for this session kind")
        );
        Ok(())
    }
}
