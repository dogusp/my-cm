//! The typed ends of a channel: [`AsyncMainEndpoint`] in the main process; [`WorkerEndpoint`]
//! (blocking, for the worker's start) and [`AsyncWorkerEndpoint`] in a worker.
//!
//! An endpoint exists only after the version handshake succeeded and sends only its own
//! direction's messages, through one method per message, so a message that needs a descriptor
//! cannot be sent without it. Every received descriptor is checked before it is handed out.
//!
//! The handshake: the main process sends [`ToWorker::Hello`] with its version; the worker answers
//! [`FromWorker::HelloAck`] with its own, also when they differ, so both sides can say which
//! versions met; each side then refuses a different version with [`Error::VersionMismatch`].
//!
//! The main process's endpoint also keeps the order of the session: after the handshake only
//! [`FromWorker::Ready`] or [`FromWorker::Fatal`]; then pongs that answer its pings, buffers and
//! frames; nothing after `Fatal`. A frame is handed out only after it was checked against its
//! buffer. The main process never waits on a worker: its sends are tried once
//! ([`Error::PeerBacklogged`] if the worker is not reading), and the handshake has a deadline.

use std::os::fd::{AsFd, OwnedFd};
use std::time::Duration;

use crate::PROTOCOL_VERSION;
use crate::channel::{AsyncChannel, Channel, Packet};
use crate::error::Error;
use crate::fds::ConnectedSocket;
use crate::frames::{FrameReceiver, FrameSender, FrameTarget, HeldFrame};
use crate::message::{
    BufferId, DamageRect, FatalReport, FromWorker, SandboxReport, SocketId, ToWorker, hello_version,
};
use crate::shm::{BufferGeometry, ReadOnlyBuffer};

/// What the main process receives from a worker, checked: in protocol order, descriptors
/// verified and mapped, frames checked against their buffers.
#[derive(Debug)]
pub enum WorkerEvent {
    /// The worker confined itself ([`FromWorker::Ready`]); always the first event.
    Ready(SandboxReport),
    /// The answer to the last [`AsyncMainEndpoint::ping`].
    Pong {
        /// The ping's nonce.
        nonce: u64,
    },
    /// The worker stopped ([`FromWorker::Fatal`]); nothing follows but the end of the channel.
    Fatal(FatalReport),
    /// The worker sent a framebuffer (at the start, and on a resize); the endpoint mapped it.
    /// The screen's size is now `geometry`.
    BufferAttached {
        /// Which buffer.
        id: BufferId,
        /// Its size and pixel format.
        geometry: BufferGeometry,
    },
    /// A frame to draw. Copy its rectangles, then hand it back with
    /// [`AsyncMainEndpoint::release`]: until then the worker cannot reuse the buffer.
    Frame(HeldFrame),
}

/// What a worker receives from the main process, checked.
#[derive(Debug)]
pub enum MainCommand {
    /// Answer with [`AsyncWorkerEndpoint::pong`] and the same nonce.
    Ping {
        /// The nonce to echo.
        nonce: u64,
    },
    /// End the session and exit.
    Shutdown,
    /// A connected TCP socket from the broker.
    ConnectedSocket {
        /// Names the socket.
        id: SocketId,
        /// The socket, checked.
        socket: ConnectedSocket,
    },
    /// The main process handed this buffer back; the endpoint has already taken note, so the
    /// next [`AsyncWorkerEndpoint::present`] may use it.
    BufferReleased {
        /// The buffer.
        buffer: BufferId,
    },
}

/// What the protocol expects after the handshake, for [`Error::Unexpected`].
const AFTER_HANDSHAKE: &str = "a message after the handshake";

/// Refuses a packet whose descriptor count differs from what `message` carries (closing them);
/// returns its single descriptor, if it carries one.
fn take_fds(
    message: &'static str,
    expected: usize,
    fds: Vec<OwnedFd>,
) -> Result<Option<OwnedFd>, Error> {
    if fds.len() != expected {
        return Err(Error::FdCount {
            message,
            expected,
            actual: fds.len(),
        });
    }
    Ok(fds.into_iter().next())
}

/// The single descriptor of a message that carries exactly one, after `take_fds` checked it.
fn the_fd(message: &'static str, fd: Option<OwnedFd>) -> Result<OwnedFd, Error> {
    fd.ok_or(Error::FdCount {
        message,
        expected: 1,
        actual: 0,
    })
}

/// The name of whatever a packet holds, for an [`Error::Unexpected`].
fn packet_name<M>(
    bytes: &[u8],
    decode: fn(&[u8]) -> Result<M, Error>,
    name: fn(&M) -> &'static str,
) -> &'static str {
    decode(bytes)
        .map(|m| name(&m))
        .unwrap_or("a malformed packet")
}

/// The main process's check of the worker's answer to its hello.
fn check_hello_ack(packet: Packet) -> Result<(), Error> {
    let Some(theirs) = hello_version(&packet.bytes) else {
        return Err(Error::Unexpected {
            expected: "HelloAck",
            actual: packet_name(&packet.bytes, FromWorker::decode, FromWorker::name),
        });
    };
    if theirs != PROTOCOL_VERSION {
        return Err(Error::VersionMismatch {
            ours: PROTOCOL_VERSION,
            theirs,
        });
    }
    // Same version, so the whole packet must decode as exactly a hello acknowledgement.
    let message = FromWorker::decode(&packet.bytes)?;
    take_fds(message.name(), 0, packet.fds)?;
    Ok(())
}

/// The worker's reading of the main process's hello: the version it carries.
fn read_hello(packet: &Packet) -> Result<u32, Error> {
    hello_version(&packet.bytes).ok_or_else(|| Error::Unexpected {
        expected: "Hello",
        actual: packet_name(&packet.bytes, ToWorker::decode, ToWorker::name),
    })
}

/// The worker's check of the hello, after answering it.
fn check_hello(theirs: u32, packet: Packet) -> Result<(), Error> {
    if theirs != PROTOCOL_VERSION {
        return Err(Error::VersionMismatch {
            ours: PROTOCOL_VERSION,
            theirs,
        });
    }
    let message = ToWorker::decode(&packet.bytes)?;
    take_fds(message.name(), 0, packet.fds)?;
    Ok(())
}

fn hello_ack_bytes() -> Result<Vec<u8>, Error> {
    FromWorker::HelloAck {
        version: PROTOCOL_VERSION,
    }
    .encode()
}

/// Where the main process's side of a session stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// Handshake done; the worker is confining itself.
    AwaitingReady,
    /// The session runs.
    Running,
    /// The worker reported a fatal error.
    Stopped,
}

impl Phase {
    fn expects(self) -> &'static str {
        match self {
            Phase::AwaitingReady => "Ready or Fatal",
            Phase::Running => "Pong, Buffer, Damage or Fatal",
            Phase::Stopped => "nothing after Fatal",
        }
    }
}

/// The main process's end of a worker's channel.
///
/// Receiving is async and cancel safe; sending never waits (the main process sends only small,
/// rare messages, and a worker that does not read them is ended, not waited for). Use it from one
/// task, `select!`ing [`recv`](Self::recv) against the session's other events.
#[derive(Debug)]
pub struct AsyncMainEndpoint {
    channel: AsyncChannel,
    phase: Phase,
    frames: FrameReceiver,
    outstanding_ping: Option<u64>,
}

impl AsyncMainEndpoint {
    /// Does the main process's side of the handshake on `channel`: sends the hello, and waits at
    /// most `deadline` for the worker's answer ([`Error::Timeout`]).
    ///
    /// # Errors
    ///
    /// [`Error::NoRuntime`] outside a Tokio runtime; the handshake errors of the module docs.
    ///
    /// # Panics
    ///
    /// Tokio panics if the runtime was built without I/O or time; my-cm's runtimes enable both.
    pub async fn handshake(channel: Channel, deadline: Duration) -> Result<Self, Error> {
        let channel = channel.into_async()?;
        let hello = ToWorker::Hello {
            version: PROTOCOL_VERSION,
        }
        .encode()?;
        channel.try_send_packet(&hello, &[])?;
        let answer = tokio::time::timeout(deadline, channel.recv_packet())
            .await
            .map_err(|_| Error::Timeout)??;
        check_hello_ack(answer)?;
        Ok(Self {
            channel,
            phase: Phase::AwaitingReady,
            frames: FrameReceiver::default(),
            outstanding_ping: None,
        })
    }

    fn send(&self, message: &ToWorker) -> Result<(), Error> {
        self.channel.try_send_packet(&message.encode()?, &[])
    }

    /// Asks the worker whether it is alive; it answers [`WorkerEvent::Pong`] with `nonce`. A new
    /// ping replaces an unanswered one, whose pong is then refused.
    pub fn ping(&mut self, nonce: u64) -> Result<(), Error> {
        self.send(&ToWorker::Ping { nonce })?;
        self.outstanding_ping = Some(nonce);
        Ok(())
    }

    /// Asks the worker to end the session and exit.
    pub fn shutdown(&mut self) -> Result<(), Error> {
        self.send(&ToWorker::Shutdown)
    }

    /// Hands a connected socket to the worker (the broker's part). Only once the worker reported
    /// [`WorkerEvent::Ready`]: before that it may not have confined itself, and a socket must
    /// never reach an unconfined worker ([`Error::NotRunning`]).
    pub fn send_socket(&mut self, id: SocketId, socket: impl AsFd) -> Result<(), Error> {
        self.require_running("ConnectedSocket")?;
        let bytes = ToWorker::ConnectedSocket { id }.encode()?;
        self.channel.try_send_packet(&bytes, &[socket.as_fd()])
    }

    /// Hands a frame's buffer back to the worker, once its rectangles are copied. Only while the
    /// session runs ([`Error::NotRunning`]).
    pub fn release(&mut self, frame: HeldFrame) -> Result<(), Error> {
        self.require_running("BufferReleased")?;
        let message = self.frames.release(frame)?;
        self.send(&message)
    }

    fn require_running(&self, message: &'static str) -> Result<(), Error> {
        if self.phase == Phase::Running {
            Ok(())
        } else {
            Err(Error::NotRunning { message })
        }
    }

    /// Receives the next event from the worker, checked. Cancel safe: a dropped call has taken
    /// nothing from the channel.
    pub async fn recv(&mut self) -> Result<WorkerEvent, Error> {
        let packet = self.channel.recv_packet().await?;
        self.accept(packet)
    }

    /// Checks a packet against the message types, its descriptors and the session's order.
    /// A refused packet changes no state.
    fn accept(&mut self, packet: Packet) -> Result<WorkerEvent, Error> {
        let message = FromWorker::decode(&packet.bytes)?;
        let fd = take_fds(message.name(), message.fd_count(), packet.fds)?;
        let unexpected = |phase: Phase, actual: &'static str| Error::Unexpected {
            expected: phase.expects(),
            actual,
        };
        match (self.phase, message) {
            (_, FromWorker::HelloAck { .. }) => Err(Error::Unexpected {
                expected: AFTER_HANDSHAKE,
                actual: "HelloAck",
            }),
            (Phase::Stopped, other) => Err(unexpected(Phase::Stopped, other.name())),
            (_, FromWorker::Fatal { report }) => {
                self.phase = Phase::Stopped;
                Ok(WorkerEvent::Fatal(report))
            }
            (Phase::AwaitingReady, FromWorker::Ready { sandbox }) => {
                self.phase = Phase::Running;
                Ok(WorkerEvent::Ready(sandbox))
            }
            (Phase::AwaitingReady, other) => Err(unexpected(Phase::AwaitingReady, other.name())),
            (Phase::Running, FromWorker::Ready { .. }) => {
                Err(unexpected(Phase::Running, "a second Ready"))
            }
            (Phase::Running, FromWorker::Pong { nonce }) => {
                if self.outstanding_ping != Some(nonce) {
                    return Err(Error::Unexpected {
                        expected: "a Pong answering the last Ping",
                        actual: "another Pong",
                    });
                }
                self.outstanding_ping = None;
                Ok(WorkerEvent::Pong { nonce })
            }
            (Phase::Running, FromWorker::Buffer { id, geometry }) => {
                // Refuse before mapping: a buffer that cannot be attached is never mapped.
                self.frames.check_attach(id)?;
                let buffer = ReadOnlyBuffer::from_fd(the_fd("Buffer", fd)?, geometry)?;
                self.frames.attach(id, buffer)?;
                Ok(WorkerEvent::BufferAttached { id, geometry })
            }
            (Phase::Running, FromWorker::Damage { buffer, rects }) => {
                Ok(WorkerEvent::Frame(self.frames.damage(buffer, rects)?))
            }
        }
    }
}

/// Handles a received packet on the worker's side (both endpoints).
fn main_command(frames: &mut FrameSender, packet: Packet) -> Result<MainCommand, Error> {
    let message = ToWorker::decode(&packet.bytes)?;
    let fd = take_fds(message.name(), message.fd_count(), packet.fds)?;
    match message {
        ToWorker::Hello { .. } => Err(Error::Unexpected {
            expected: AFTER_HANDSHAKE,
            actual: "Hello",
        }),
        ToWorker::Ping { nonce } => Ok(MainCommand::Ping { nonce }),
        ToWorker::Shutdown => Ok(MainCommand::Shutdown),
        ToWorker::ConnectedSocket { id } => {
            let socket = ConnectedSocket::from_fd(the_fd("ConnectedSocket", fd)?)?;
            Ok(MainCommand::ConnectedSocket { id, socket })
        }
        ToWorker::BufferReleased { buffer } => {
            frames.released(buffer)?;
            Ok(MainCommand::BufferReleased { buffer })
        }
    }
}

/// A worker's end of its channel, blocking: for the start of the worker, before it confines
/// itself and starts a runtime. Frames are sent only through the async endpoint
/// ([`into_async`](Self::into_async)).
#[derive(Debug)]
pub struct WorkerEndpoint {
    channel: Channel,
    frames: FrameSender,
}

impl WorkerEndpoint {
    /// Does the worker's side of the handshake on `channel`: reads the hello, answers with this
    /// worker's version (whatever the main process's), then refuses a mismatch.
    pub fn handshake(channel: Channel) -> Result<Self, Error> {
        let packet = channel.recv_packet()?;
        let theirs = read_hello(&packet)?;
        channel.send_packet(&hello_ack_bytes()?, &[])?;
        check_hello(theirs, packet)?;
        Ok(Self {
            channel,
            frames: FrameSender::default(),
        })
    }

    fn send(&self, message: &FromWorker) -> Result<(), Error> {
        self.channel.send_packet(&message.encode()?, &[])
    }

    /// Reports the confinement achieved; the first message after the handshake.
    pub fn ready(&self, sandbox: SandboxReport) -> Result<(), Error> {
        self.send(&FromWorker::Ready { sandbox })
    }

    /// Answers a ping.
    pub fn pong(&self, nonce: u64) -> Result<(), Error> {
        self.send(&FromWorker::Pong { nonce })
    }

    /// Reports a fatal error; the worker exits after it.
    pub fn fatal(&self, report: FatalReport) -> Result<(), Error> {
        self.send(&FromWorker::Fatal { report })
    }

    /// Receives the next command from the main process, checked.
    pub fn recv(&mut self) -> Result<MainCommand, Error> {
        let packet = self.channel.recv_packet()?;
        main_command(&mut self.frames, packet)
    }

    /// Turns this endpoint into an async one. Must be called inside a Tokio runtime with I/O
    /// enabled ([`Error::NoRuntime`] otherwise).
    pub fn into_async(self) -> Result<AsyncWorkerEndpoint, Error> {
        Ok(AsyncWorkerEndpoint {
            channel: self.channel.into_async()?,
            frames: self.frames,
        })
    }
}

/// A worker's end of its channel, async. It owns the session's framebuffers: the worker sets the
/// screen size ([`resize`](Self::resize)), reports what changed
/// ([`add_damage`](Self::add_damage)) and draws when a buffer is free
/// ([`present`](Self::present)); intermediate frames are dropped, never queued.
#[derive(Debug)]
pub struct AsyncWorkerEndpoint {
    channel: AsyncChannel,
    frames: FrameSender,
}

impl AsyncWorkerEndpoint {
    /// Does the worker's side of the handshake (as [`WorkerEndpoint::handshake`]).
    pub async fn handshake(channel: Channel) -> Result<Self, Error> {
        let channel = channel.into_async()?;
        let packet = channel.recv_packet().await?;
        let theirs = read_hello(&packet)?;
        channel.send_packet(&hello_ack_bytes()?, &[]).await?;
        check_hello(theirs, packet)?;
        Ok(Self {
            channel,
            frames: FrameSender::default(),
        })
    }

    async fn send(&self, message: &FromWorker) -> Result<(), Error> {
        let bytes = message.encode()?;
        self.channel.send_packet(&bytes, &[]).await
    }

    /// Reports the confinement achieved; the first message after the handshake.
    pub async fn ready(&self, sandbox: SandboxReport) -> Result<(), Error> {
        self.send(&FromWorker::Ready { sandbox }).await
    }

    /// Answers a ping.
    pub async fn pong(&self, nonce: u64) -> Result<(), Error> {
        self.send(&FromWorker::Pong { nonce }).await
    }

    /// Reports a fatal error; the worker exits after it.
    pub async fn fatal(&self, report: FatalReport) -> Result<(), Error> {
        self.send(&FromWorker::Fatal { report }).await
    }

    /// Receives the next command from the main process, checked. Cancel safe.
    pub async fn recv(&mut self) -> Result<MainCommand, Error> {
        let packet = self.channel.recv_packet().await?;
        main_command(&mut self.frames, packet)
    }

    /// Sends the buffers made but not yet sent.
    async fn announce(&mut self) -> Result<(), Error> {
        for id in self.frames.unannounced() {
            let Some(buffer) = self.frames.buffer(id) else {
                continue;
            };
            let bytes = FromWorker::Buffer {
                id,
                geometry: buffer.geometry(),
            }
            .encode()?;
            self.channel.send_packet(&bytes, &[buffer.fd()]).await?;
            self.frames.mark_announced(id);
        }
        Ok(())
    }

    /// Sets the screen size: makes the framebuffers (the ones the main process holds are
    /// replaced when it hands them back) and sends them. The whole screen becomes damage.
    pub async fn resize(&mut self, geometry: BufferGeometry) -> Result<(), Error> {
        self.frames.resize(geometry)?;
        self.announce().await
    }

    /// Records that `rect` of the screen changed. It is sent with the next frame.
    pub fn add_damage(&mut self, rect: DamageRect) -> Result<(), Error> {
        self.frames.add_damage(rect)
    }

    /// If something changed and a buffer is free: calls `draw` to write the changed rectangles
    /// into it and hands it to the main process; returns whether a frame was sent. Without a
    /// free buffer the changes wait for the next call (call it again after
    /// [`MainCommand::BufferReleased`]).
    pub async fn present(&mut self, draw: impl FnOnce(FrameTarget<'_>)) -> Result<bool, Error> {
        self.announce().await?;
        match self.frames.present(draw)? {
            Some(message) => {
                self.send(&message).await?;
                Ok(true)
            }
            None => Ok(false),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::thread;

    use proptest::prelude::*;

    use super::*;
    use crate::BoundedString;
    use crate::bounded::BoundedVec;
    use crate::error::FdRejection;
    use crate::message::{FatalKind, LandlockStatus, NamespaceStatus};
    use crate::shm::{PixelFormat, WritableBuffer};

    const DEADLINE: Duration = Duration::from_secs(10);

    const REPORT: SandboxReport = SandboxReport {
        landlock: LandlockStatus::Enforced { abi: 6 },
        seccomp: true,
        namespaces: NamespaceStatus::NetworkOnly { step: 3, errno: 1 },
    };

    /// A main endpoint after the handshake, and the worker's raw channel.
    async fn main_with_raw_worker() -> Result<(AsyncMainEndpoint, Channel), Error> {
        let (main, worker) = Channel::pair()?;
        let worker = tokio::task::spawn_blocking(move || -> Result<Channel, Error> {
            let hello = worker.recv_packet()?;
            check_hello(read_hello(&hello)?, hello)?;
            worker.send_packet(&hello_ack_bytes()?, &[])?;
            Ok(worker)
        });
        let main = AsyncMainEndpoint::handshake(main, DEADLINE).await?;
        let worker = worker.await.map_err(|_| Error::Closed)??;
        Ok((main, worker))
    }

    /// A main endpoint and a worker endpoint, both async, after the handshake.
    async fn both() -> Result<(AsyncMainEndpoint, AsyncWorkerEndpoint), Error> {
        let (main, worker) = Channel::pair()?;
        let worker = tokio::spawn(AsyncWorkerEndpoint::handshake(worker));
        let main = AsyncMainEndpoint::handshake(main, DEADLINE).await?;
        let worker = worker.await.map_err(|_| Error::Closed)??;
        Ok((main, worker))
    }

    fn raw(
        worker: &Channel,
        message: &FromWorker,
        fds: &[std::os::fd::BorrowedFd<'_>],
    ) -> Result<(), Error> {
        worker.send_packet(&message.encode()?, fds)
    }

    fn id(index: u8) -> Result<BufferId, Error> {
        BufferId::new(index).ok_or(Error::Closed)
    }

    fn rect(x: u32, y: u32, w: u32, h: u32) -> Result<DamageRect, Error> {
        DamageRect::new(x, y, w, h).ok_or(Error::Closed)
    }

    #[tokio::test]
    async fn a_session_both_ways() -> Result<(), Error> {
        let (mut main, mut worker) = both().await?;
        worker.ready(REPORT).await?;
        assert!(matches!(main.recv().await?, WorkerEvent::Ready(r) if r == REPORT));
        main.ping(42)?;
        assert!(matches!(
            worker.recv().await?,
            MainCommand::Ping { nonce: 42 }
        ));
        worker.pong(42).await?;
        assert!(matches!(
            main.recv().await?,
            WorkerEvent::Pong { nonce: 42 }
        ));

        let geometry = BufferGeometry::new(4, 2, PixelFormat::Xrgb8888)?;
        worker.resize(geometry).await?;
        for expected in [id(0)?, id(1)?] {
            assert!(matches!(main.recv().await?,
                WorkerEvent::BufferAttached { id, geometry: g } if id == expected && g == geometry));
        }
        assert!(worker.present(|mut t| t.pixels_mut().fill(7)).await?);
        let WorkerEvent::Frame(frame) = main.recv().await? else {
            return Err(Error::Closed);
        };
        assert_eq!(frame.rects(), &[geometry.full_rect()]);
        let mut pixels = vec![0u8; geometry.byte_len()];
        frame.buffer().copy_rect(&frame.rects()[0], &mut pixels)?;
        assert!(pixels.iter().all(|&b| b == 7));
        let held = frame.id();
        main.release(frame)?;
        assert!(
            matches!(worker.recv().await?, MainCommand::BufferReleased { buffer } if buffer == held)
        );

        worker
            .fatal(FatalReport {
                kind: FatalKind::Internal,
                detail: BoundedString::truncating("stopped"),
            })
            .await?;
        assert!(
            matches!(main.recv().await?, WorkerEvent::Fatal(r) if r.detail.as_str() == "stopped")
        );
        main.shutdown()?;
        assert!(matches!(worker.recv().await?, MainCommand::Shutdown));
        drop(worker);
        assert!(matches!(main.recv().await, Err(Error::Closed)));
        Ok(())
    }

    #[tokio::test]
    async fn a_worker_that_dies_without_reading_still_delivers_its_last_message()
    -> Result<(), Error> {
        let (mut main, worker) = both().await?;
        worker.ready(REPORT).await?;
        assert!(matches!(main.recv().await?, WorkerEvent::Ready(_)));
        // The worker never reads this ping: its end closes with it unread.
        main.ping(1)?;
        worker
            .fatal(FatalReport {
                kind: FatalKind::SandboxSetup,
                detail: BoundedString::truncating("last words"),
            })
            .await?;
        drop(worker);
        assert!(matches!(main.recv().await?, WorkerEvent::Fatal(_)));
        assert!(matches!(main.recv().await, Err(Error::Closed)));
        Ok(())
    }

    #[test]
    fn a_blocking_worker_that_dies_without_reading_still_delivers_its_last_message()
    -> Result<(), Error> {
        let (main, worker) = Channel::pair()?;
        let (pinged, wait_for_ping) = std::sync::mpsc::channel();
        let (closed, wait_for_close) = std::sync::mpsc::channel();
        let main_thread = thread::spawn(move || -> Result<(), Error> {
            let hello = ToWorker::Hello {
                version: PROTOCOL_VERSION,
            };
            main.send_packet(&hello.encode()?, &[])?;
            check_hello_ack(main.recv_packet()?)?;
            main.send_packet(&ToWorker::Ping { nonce: 1 }.encode()?, &[])?;
            pinged.send(()).map_err(|_| Error::Closed)?;
            // The worker closes with the ping unread before this side reads.
            wait_for_close.recv().map_err(|_| Error::Closed)?;
            assert_eq!(
                FromWorker::decode(&main.recv_packet()?.bytes)?.name(),
                "Fatal"
            );
            assert!(matches!(main.recv_packet(), Err(Error::Closed)));
            Ok(())
        });
        let worker = WorkerEndpoint::handshake(worker)?;
        wait_for_ping.recv().map_err(|_| Error::Closed)?;
        worker.fatal(FatalReport {
            kind: FatalKind::Internal,
            detail: BoundedString::truncating("bye"),
        })?;
        drop(worker);
        closed.send(()).map_err(|_| Error::Closed)?;
        main_thread.join().map_err(|_| Error::Closed)?
    }

    #[tokio::test]
    async fn the_main_side_never_waits_on_a_worker_that_does_not_read() -> Result<(), Error> {
        let (mut main, _worker) = main_with_raw_worker().await?;
        let mut sent = 0u32;
        let result = loop {
            match main.ping(u64::from(sent)) {
                Ok(()) => sent += 1,
                Err(e) => break e,
            }
            assert!(sent < 1_000_000, "the queue never filled");
        };
        assert!(matches!(result, Error::PeerBacklogged));
        Ok(())
    }

    #[tokio::test]
    async fn a_silent_worker_misses_the_handshake_deadline() -> Result<(), Error> {
        let (main, _worker) = Channel::pair()?;
        assert!(matches!(
            AsyncMainEndpoint::handshake(main, Duration::from_millis(20)).await,
            Err(Error::Timeout)
        ));
        Ok(())
    }

    #[tokio::test]
    async fn order_is_enforced() -> Result<(), Error> {
        let (mut main, worker) = main_with_raw_worker().await?;
        let geometry = BufferGeometry::new(1, 1, PixelFormat::Xrgb8888)?;
        let buffer = WritableBuffer::new(geometry)?;
        // Before Ready: no buffer, no pong, no frame.
        raw(
            &worker,
            &FromWorker::Buffer {
                id: id(0)?,
                geometry,
            },
            &[buffer.fd()],
        )?;
        assert!(matches!(
            main.recv().await,
            Err(Error::Unexpected {
                expected: "Ready or Fatal",
                actual: "Buffer"
            })
        ));
        raw(&worker, &FromWorker::Pong { nonce: 0 }, &[])?;
        assert!(matches!(
            main.recv().await,
            Err(Error::Unexpected { actual: "Pong", .. })
        ));
        raw(&worker, &FromWorker::Ready { sandbox: REPORT }, &[])?;
        assert!(matches!(main.recv().await?, WorkerEvent::Ready(_)));
        raw(&worker, &FromWorker::Ready { sandbox: REPORT }, &[])?;
        assert!(matches!(
            main.recv().await,
            Err(Error::Unexpected {
                actual: "a second Ready",
                ..
            })
        ));
        // A pong nobody asked for, and one with the wrong nonce.
        raw(&worker, &FromWorker::Pong { nonce: 5 }, &[])?;
        assert!(matches!(main.recv().await, Err(Error::Unexpected { .. })));
        main.ping(6)?;
        raw(&worker, &FromWorker::Pong { nonce: 5 }, &[])?;
        assert!(matches!(main.recv().await, Err(Error::Unexpected { .. })));
        raw(&worker, &FromWorker::Pong { nonce: 6 }, &[])?;
        assert!(matches!(main.recv().await?, WorkerEvent::Pong { nonce: 6 }));
        // A frame for a buffer never sent.
        let rects = BoundedVec::new(vec![rect(0, 0, 1, 1)?])?;
        raw(
            &worker,
            &FromWorker::Damage {
                buffer: id(0)?,
                rects,
            },
            &[],
        )?;
        assert!(matches!(main.recv().await, Err(Error::Frame(_))));
        raw(
            &worker,
            &FromWorker::HelloAck {
                version: PROTOCOL_VERSION,
            },
            &[],
        )?;
        assert!(matches!(
            main.recv().await,
            Err(Error::Unexpected {
                actual: "HelloAck",
                ..
            })
        ));
        // After Fatal, nothing.
        let report = FatalReport {
            kind: FatalKind::Protocol,
            detail: BoundedString::default(),
        };
        raw(&worker, &FromWorker::Fatal { report }, &[])?;
        assert!(matches!(main.recv().await?, WorkerEvent::Fatal(_)));
        raw(&worker, &FromWorker::Pong { nonce: 0 }, &[])?;
        assert!(matches!(
            main.recv().await,
            Err(Error::Unexpected {
                expected: "nothing after Fatal",
                ..
            })
        ));
        Ok(())
    }

    #[tokio::test]
    async fn descriptor_counts_are_enforced() -> Result<(), Error> {
        let (mut main, worker) = main_with_raw_worker().await?;
        let (stray, _keep) = std::io::pipe()?;
        raw(
            &worker,
            &FromWorker::Ready { sandbox: REPORT },
            &[stray.as_fd()],
        )?;
        assert!(matches!(
            main.recv().await,
            Err(Error::FdCount {
                message: "Ready",
                expected: 0,
                actual: 1
            })
        ));
        raw(&worker, &FromWorker::Ready { sandbox: REPORT }, &[])?;
        main.recv().await?;
        let geometry = BufferGeometry::new(1, 1, PixelFormat::Xrgb8888)?;
        raw(
            &worker,
            &FromWorker::Buffer {
                id: id(0)?,
                geometry,
            },
            &[],
        )?;
        assert!(matches!(
            main.recv().await,
            Err(Error::FdCount {
                message: "Buffer",
                expected: 1,
                actual: 0
            })
        ));
        Ok(())
    }

    #[tokio::test]
    async fn the_worker_refuses_a_non_socket_as_a_socket() -> Result<(), Error> {
        let (mut main, worker) = both().await?;
        let mut worker = worker;
        worker.ready(REPORT).await?;
        assert!(matches!(main.recv().await?, WorkerEvent::Ready(REPORT)));
        let (pipe, _keep) = std::io::pipe()?;
        main.send_socket(SocketId(1), &pipe)?;
        assert!(matches!(
            worker.recv().await,
            Err(Error::FdRejected(FdRejection::NotASocket))
        ));
        Ok(())
    }

    #[tokio::test]
    async fn no_socket_reaches_a_worker_before_it_is_ready() -> Result<(), Error> {
        let (mut main, mut worker) = both().await?;
        let (pipe, _keep) = std::io::pipe()?;
        assert!(matches!(
            main.send_socket(SocketId(1), &pipe),
            Err(Error::NotRunning {
                message: "ConnectedSocket"
            })
        ));
        // Nothing was sent: the worker's next message is the shutdown.
        main.shutdown()?;
        assert!(matches!(worker.recv().await?, MainCommand::Shutdown));
        // After a fatal report the session no longer runs either.
        worker
            .fatal(FatalReport {
                kind: FatalKind::Internal,
                detail: BoundedString::truncating("stop"),
            })
            .await?;
        assert!(matches!(main.recv().await?, WorkerEvent::Fatal(_)));
        assert!(matches!(
            main.send_socket(SocketId(1), &pipe),
            Err(Error::NotRunning { .. })
        ));
        Ok(())
    }

    #[tokio::test]
    async fn version_mismatch_is_reported_on_both_sides() -> Result<(), Error> {
        let (main, worker) = Channel::pair()?;
        let worker = tokio::task::spawn_blocking(move || WorkerEndpoint::handshake(worker));
        // A main process of a future version, whose hello also carries a field this one lacks.
        let mut hello = ToWorker::Hello {
            version: PROTOCOL_VERSION + 1,
        }
        .encode()?;
        hello.extend_from_slice(&[7, 7, 7]);
        main.send_packet(&hello, &[])?;
        let answer = main.recv_packet()?;
        assert_eq!(hello_version(&answer.bytes), Some(PROTOCOL_VERSION));
        assert!(matches!(
            worker.await.map_err(|_| Error::Closed)?,
            Err(Error::VersionMismatch { ours: PROTOCOL_VERSION, theirs }) if theirs == PROTOCOL_VERSION + 1
        ));
        // And the main side refuses a worker of another version.
        let (main, worker) = Channel::pair()?;
        let fake = tokio::task::spawn_blocking(move || -> Result<(), Error> {
            worker.recv_packet()?;
            worker.send_packet(&FromWorker::HelloAck { version: 0 }.encode()?, &[])
        });
        assert!(matches!(
            AsyncMainEndpoint::handshake(main, DEADLINE).await,
            Err(Error::VersionMismatch { theirs: 0, .. })
        ));
        fake.await.map_err(|_| Error::Closed)??;
        Ok(())
    }

    #[tokio::test]
    async fn anything_but_a_hello_first_is_refused() -> Result<(), Error> {
        let (main, worker) = Channel::pair()?;
        main.send_packet(&ToWorker::Shutdown.encode()?, &[])?;
        assert!(matches!(
            AsyncWorkerEndpoint::handshake(worker).await,
            Err(Error::Unexpected {
                expected: "Hello",
                actual: "Shutdown"
            })
        ));
        let (main, worker) = Channel::pair()?;
        let fake = tokio::task::spawn_blocking(move || -> Result<(), Error> {
            worker.recv_packet()?;
            worker.send_packet(&FromWorker::Pong { nonce: 1 }.encode()?, &[])
        });
        assert!(matches!(
            AsyncMainEndpoint::handshake(main, DEADLINE).await,
            Err(Error::Unexpected {
                expected: "HelloAck",
                actual: "Pong"
            })
        ));
        fake.await.map_err(|_| Error::Closed)??;
        Ok(())
    }

    #[tokio::test]
    async fn a_cancelled_receive_loses_nothing() -> Result<(), Error> {
        let (mut main, worker) = both().await?;
        tokio::select! {
            _ = main.recv() => return Err(Error::Unexpected { expected: "nothing yet", actual: "an event" }),
            () = tokio::time::sleep(Duration::from_millis(20)) => {}
        }
        worker.ready(REPORT).await?;
        assert!(matches!(main.recv().await?, WorkerEvent::Ready(_)));
        Ok(())
    }

    /// What a worker does, in the state-machine test.
    #[derive(Debug, Clone)]
    enum Step {
        Ready,
        Pong(u64),
        Fatal,
        Buffer(u8),
        Damage(u8, bool),
        MainPing(u64),
        MainRelease(u8),
    }

    fn step() -> impl Strategy<Value = Step> {
        prop_oneof![
            Just(Step::Ready),
            (0u64..3).prop_map(Step::Pong),
            Just(Step::Fatal),
            (0u8..2).prop_map(Step::Buffer),
            (0u8..2, any::<bool>()).prop_map(|(b, inside)| Step::Damage(b, inside)),
            (0u64..3).prop_map(Step::MainPing),
            (0u8..2).prop_map(Step::MainRelease),
        ]
    }

    /// The protocol as a model: what the main side must accept.
    #[derive(Debug, Default)]
    struct Model {
        ready: bool,
        stopped: bool,
        ping: Option<u64>,
        attached: [bool; 2],
        held: [bool; 2],
    }

    async fn run_steps(steps: Vec<Step>) -> Result<(), TestCaseError> {
        let fail = |e: Error| TestCaseError::fail(e.to_string());
        let (mut main, worker) = main_with_raw_worker().await.map_err(fail)?;
        let geometry =
            BufferGeometry::new(4, 4, PixelFormat::Xrgb8888).map_err(|e| fail(e.into()))?;
        let mut model = Model::default();
        let mut frames: [Option<HeldFrame>; 2] = [None, None];
        for step in steps {
            let message = match step {
                Step::MainPing(nonce) => {
                    main.ping(nonce).map_err(fail)?;
                    model.ping = Some(nonce);
                    continue;
                }
                Step::MainRelease(b) => {
                    if let Some(frame) = frames[usize::from(b)].take() {
                        let released = main.release(frame);
                        if model.stopped {
                            // A worker that stopped gets nothing more; the frame is dropped.
                            prop_assert!(
                                matches!(released, Err(Error::NotRunning { .. })),
                                "a release after the worker stopped gave {:?}",
                                released
                            );
                        } else {
                            released.map_err(fail)?;
                        }
                        model.held[usize::from(b)] = false;
                    }
                    continue;
                }
                Step::Ready => FromWorker::Ready { sandbox: REPORT },
                Step::Pong(nonce) => FromWorker::Pong { nonce },
                Step::Fatal => FromWorker::Fatal {
                    report: FatalReport {
                        kind: FatalKind::Internal,
                        detail: BoundedString::default(),
                    },
                },
                Step::Buffer(b) => FromWorker::Buffer {
                    id: id(b).map_err(fail)?,
                    geometry,
                },
                Step::Damage(b, inside) => {
                    let r = if inside {
                        rect(1, 1, 3, 3)
                    } else {
                        rect(2, 2, 3, 3)
                    }
                    .map_err(fail)?;
                    FromWorker::Damage {
                        buffer: id(b).map_err(fail)?,
                        rects: BoundedVec::new(vec![r]).map_err(|e| fail(e.into()))?,
                    }
                }
            };
            let expect_ok = match &step {
                _ if model.stopped => false,
                Step::Fatal => true,
                Step::Ready => !model.ready,
                _ if !model.ready => false,
                Step::Pong(nonce) => model.ping == Some(*nonce),
                Step::Buffer(b) => !model.held[usize::from(*b)],
                Step::Damage(b, inside) => {
                    let b = usize::from(*b);
                    model.attached[b] && !model.held[b] && *inside
                }
                Step::MainPing(_) | Step::MainRelease(_) => true,
            };
            let buffer = WritableBuffer::new(geometry).map_err(fail)?;
            let fds: Vec<_> = if let FromWorker::Buffer { .. } = message {
                vec![buffer.fd()]
            } else {
                vec![]
            };
            raw(&worker, &message, &fds).map_err(fail)?;
            let result = main.recv().await;
            prop_assert_eq!(result.is_ok(), expect_ok, "{:?} gave {:?}", step, result);
            if let Ok(event) = result {
                match (step, event) {
                    (Step::Fatal, _) => model.stopped = true,
                    (Step::Ready, _) => model.ready = true,
                    (Step::Pong(_), _) => model.ping = None,
                    (Step::Buffer(b), _) => model.attached[usize::from(b)] = true,
                    (Step::Damage(b, _), WorkerEvent::Frame(frame)) => {
                        model.held[usize::from(b)] = true;
                        frames[usize::from(b)] = Some(frame);
                    }
                    (step, event) => prop_assert!(false, "{:?} gave {:?}", step, event),
                }
            }
        }
        Ok(())
    }

    proptest! {
        #![proptest_config(ProptestConfig { cases: 64, ..ProptestConfig::default() })]

        #[test]
        fn the_main_side_follows_the_protocol_model(steps in proptest::collection::vec(step(), 1..24)) {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|e| TestCaseError::fail(e.to_string()))?;
            runtime.block_on(run_steps(steps))?;
        }
    }
}
