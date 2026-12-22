//! Typed channels to the main process's long-lived helpers (ARCHITECTURE section 2.3), such as
//! the portal helper: the same packets, bounds and handshake as a session worker's channel, for a
//! message pair the helper's crate defines.
//!
//! A helper's protocol is two message types, one per direction, that implement
//! [`HelperMessage`]: `serde` types whose every variable-length field is bounded while it is
//! decoded ([`crate::BoundedString`], [`crate::BoundedVec`], or a type of the helper's crate
//! that checks itself the same way). This module adds what every such channel needs:
//!
//! - **the handshake**, frozen like a session worker's: the main process sends a hello packet
//!   holding `0` and its protocol version (two `postcard` varints); the helper answers with
//!   `0` and its own version, also when they differ, and each side refuses a different version
//!   with [`Error::VersionMismatch`]. Anything appended to a hello by a later version is
//!   ignored, so two builds always report a mismatch, never a decoding error. The hello is not a
//!   message: messages start after it;
//! - **descriptors counted by type**: each message states how many descriptors travel with it
//!   ([`HelperMessage::fd_count`], none unless the protocol says otherwise); a packet that brings
//!   any other number is refused ([`Error::FdCount`]) and its descriptors are closed. Most
//!   helpers' messages carry none and use [`AsyncHelperClient::send`] and
//!   [`AsyncHelperClient::recv`]; a protocol whose messages carry descriptors (the vault-client
//!   helper's, [`crate::vault`]) uses the `_with_fds` methods, which hand the descriptors over
//!   owned, to be checked by the receiver for what its message says they are;
//! - **one message per packet**, decoded whole ([`Error::TrailingBytes`] otherwise), at most
//!   [`crate::MAX_PACKET_BYTES`];
//! - on the main side, **sends that never wait** ([`Error::PeerBacklogged`] when the helper is
//!   not reading) and a deadline on the handshake: the main process never waits on a helper.
//!
//! What the messages mean, and their order, is the helper crate's business; it treats every
//! message from a helper as it treats a worker's: as written by someone else.

use std::marker::PhantomData;
use std::os::fd::{BorrowedFd, OwnedFd};
use std::time::Duration;

use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::channel::{AsyncChannel, Channel, Packet};
use crate::error::{CodecError, Error};
use crate::message::hello_version;

/// A message type of a helper's protocol: one direction's `enum`.
pub trait HelperMessage: Serialize + DeserializeOwned {
    /// The variant's name, for errors and logs (never its contents).
    fn name(&self) -> &'static str;

    /// How many file descriptors travel with this message: none unless the protocol's message
    /// says so. A packet with any other number is refused and its descriptors closed.
    fn fd_count(&self) -> usize {
        0
    }

    /// Encodes the message into one packet's bytes.
    ///
    /// # Errors
    ///
    /// [`Error::Encode`], or [`Error::PacketSize`] when it does not fit in one packet.
    fn encode(&self) -> Result<Vec<u8>, Error> {
        crate::message::encode(self)
    }

    /// Decodes one packet's bytes; the whole packet must be exactly one message.
    ///
    /// # Errors
    ///
    /// [`Error::Decode`] or [`Error::TrailingBytes`].
    fn decode(bytes: &[u8]) -> Result<Self, Error> {
        crate::message::decode(bytes)
    }
}

/// The hello packet: `0`, then the version.
fn hello(version: u32) -> Result<Vec<u8>, Error> {
    postcard::to_allocvec(&(0_u32, version)).map_err(|e| Error::Encode(CodecError(e)))
}

/// Checks a hello packet against `ours`.
fn check_hello(packet: &Packet, ours: u32, expected: &'static str) -> Result<(), Error> {
    if !packet.fds.is_empty() {
        return Err(Error::FdCount {
            message: expected,
            expected: 0,
            actual: packet.fds.len(),
        });
    }
    match hello_version(&packet.bytes) {
        Some(theirs) if theirs == ours => Ok(()),
        Some(theirs) => Err(Error::VersionMismatch { ours, theirs }),
        None => Err(Error::Unexpected {
            expected,
            actual: "a malformed packet",
        }),
    }
}

/// Decodes a received packet as one message with exactly the descriptors its type states.
fn message_with_fds<M: HelperMessage>(packet: Packet) -> Result<(M, Vec<OwnedFd>), Error> {
    let message = M::decode(&packet.bytes)?;
    if packet.fds.len() != message.fd_count() {
        return Err(Error::FdCount {
            message: message.name(),
            expected: message.fd_count(),
            actual: packet.fds.len(),
        });
    }
    Ok((message, packet.fds))
}

/// Decodes a received packet as one message that carries no descriptor: a message whose type
/// states descriptors is refused here too ([`Error::FdCount`] with `expected` 0), its
/// descriptors closed, since this receiver would drop them unchecked.
fn message<M: HelperMessage>(packet: Packet) -> Result<M, Error> {
    let (message, fds) = message_with_fds::<M>(packet)?;
    if !fds.is_empty() {
        return Err(Error::FdCount {
            message: message.name(),
            expected: 0,
            actual: fds.len(),
        });
    }
    Ok(message)
}

/// Checks that `fds` are as many as `message` states, before it is sent.
fn check_outgoing<M: HelperMessage>(message: &M, fds: &[BorrowedFd<'_>]) -> Result<(), Error> {
    if fds.len() != message.fd_count() {
        return Err(Error::FdCount {
            message: message.name(),
            expected: message.fd_count(),
            actual: fds.len(),
        });
    }
    Ok(())
}

/// The main process's end of a helper's channel: sends `Out`, receives `In`.
///
/// Sending never waits; receiving is async and cancel safe. Both take `&self`, so one task may
/// receive while others send (share it behind an `Arc`).
#[derive(Debug)]
pub struct AsyncHelperClient<Out, In> {
    channel: AsyncChannel,
    _messages: PhantomData<fn(Out) -> In>,
}

impl<Out: HelperMessage, In: HelperMessage> AsyncHelperClient<Out, In> {
    /// Does the main process's side of the handshake on `channel` with protocol `version`:
    /// sends the hello and waits at most `deadline` for the helper's ([`Error::Timeout`]).
    ///
    /// # Errors
    ///
    /// [`Error::NoRuntime`] outside a Tokio runtime; [`Error::VersionMismatch`] for another
    /// build's helper; [`Error::Closed`] if it ended; the channel's errors.
    pub async fn handshake(
        channel: Channel,
        version: u32,
        deadline: Duration,
    ) -> Result<Self, Error> {
        let channel = channel.into_async()?;
        channel.try_send_packet(&hello(version)?, &[])?;
        let answer = tokio::time::timeout(deadline, channel.recv_packet())
            .await
            .map_err(|_| Error::Timeout)??;
        check_hello(&answer, version, "the helper's hello")?;
        Ok(Self {
            channel,
            _messages: PhantomData,
        })
    }

    /// Sends a message without waiting: [`Error::PeerBacklogged`] if the helper is not reading.
    ///
    /// # Errors
    ///
    /// [`Error::PeerBacklogged`], [`Error::Closed`], or the message does not encode;
    /// [`Error::FdCount`] for a message that carries descriptors (use
    /// [`send_with_fds`](Self::send_with_fds)).
    pub fn send(&self, message: &Out) -> Result<(), Error> {
        self.send_with_fds(message, &[])
    }

    /// Sends a message with its descriptors, without waiting. The descriptors are duplicated
    /// into the helper by the kernel; the caller closes its own copies afterwards.
    ///
    /// # Errors
    ///
    /// [`Error::FdCount`] when `fds` are not as many as the message states; as
    /// [`send`](Self::send) otherwise.
    pub fn send_with_fds(&self, message: &Out, fds: &[BorrowedFd<'_>]) -> Result<(), Error> {
        check_outgoing(message, fds)?;
        self.channel.try_send_packet(&message.encode()?, fds)
    }

    /// Receives the next message. Cancel safe: a dropped call has taken nothing.
    ///
    /// # Errors
    ///
    /// [`Error::Closed`] once the helper ended and everything it sent was received; any other
    /// error is a helper that broke the protocol, a message with descriptors included.
    pub async fn recv(&self) -> Result<In, Error> {
        message(self.channel.recv_packet().await?)
    }

    /// Receives the next message with exactly the descriptors its type states, owned (closed
    /// when dropped) and not yet checked: the caller checks each for what the message says it
    /// is before using it. Cancel safe.
    ///
    /// # Errors
    ///
    /// As [`recv`](Self::recv); [`Error::FdCount`] for another number of descriptors.
    pub async fn recv_with_fds(&self) -> Result<(In, Vec<OwnedFd>), Error> {
        message_with_fds(self.channel.recv_packet().await?)
    }
}

/// A helper's end of its channel, blocking: for its start, before it confines itself and starts
/// a runtime. Receives `In`, sends `Out`.
#[derive(Debug)]
pub struct HelperEndpoint<In, Out> {
    channel: Channel,
    _messages: PhantomData<fn(Out) -> In>,
}

impl<In: HelperMessage, Out: HelperMessage> HelperEndpoint<In, Out> {
    /// Does the helper's side of the handshake with protocol `version`: waits for the main
    /// process's hello and answers with its own version, also when they differ.
    ///
    /// # Errors
    ///
    /// [`Error::VersionMismatch`] (after answering), [`Error::Closed`], the channel's errors.
    pub fn handshake(channel: Channel, version: u32) -> Result<Self, Error> {
        let packet = channel.recv_packet()?;
        let theirs = check_hello(&packet, version, "the main process's hello");
        if !matches!(
            theirs,
            Err(Error::Unexpected { .. } | Error::FdCount { .. })
        ) {
            channel.send_packet(&hello(version)?, &[])?;
        }
        theirs?;
        Ok(Self {
            channel,
            _messages: PhantomData,
        })
    }

    /// Sends a message, waiting while the main process's queue is full.
    ///
    /// # Errors
    ///
    /// [`Error::Closed`], or the message does not encode; [`Error::FdCount`] for a message
    /// that carries descriptors.
    pub fn send(&self, message: &Out) -> Result<(), Error> {
        self.send_with_fds(message, &[])
    }

    /// Sends a message with its descriptors, waiting while the main process's queue is full.
    ///
    /// # Errors
    ///
    /// [`Error::FdCount`] when `fds` are not as many as the message states; as
    /// [`send`](Self::send) otherwise.
    pub fn send_with_fds(&self, message: &Out, fds: &[BorrowedFd<'_>]) -> Result<(), Error> {
        check_outgoing(message, fds)?;
        self.channel.send_packet(&message.encode()?, fds)
    }

    /// Receives the next message, waiting for it.
    ///
    /// # Errors
    ///
    /// [`Error::Closed`] once the main process closed its end; a malformed message, or one with
    /// descriptors.
    pub fn recv(&self) -> Result<In, Error> {
        message(self.channel.recv_packet()?)
    }

    /// Receives the next message with exactly the descriptors its type states, owned and not
    /// yet checked.
    ///
    /// # Errors
    ///
    /// As [`recv`](Self::recv); [`Error::FdCount`] for another number of descriptors.
    pub fn recv_with_fds(&self) -> Result<(In, Vec<OwnedFd>), Error> {
        message_with_fds(self.channel.recv_packet()?)
    }

    /// Turns this end into an async one; inside a Tokio runtime with I/O.
    ///
    /// # Errors
    ///
    /// [`Error::NoRuntime`] outside a runtime.
    pub fn into_async(self) -> Result<AsyncHelperEndpoint<In, Out>, Error> {
        Ok(AsyncHelperEndpoint {
            channel: self.channel.into_async()?,
            _messages: PhantomData,
        })
    }
}

impl<In, Out> std::os::fd::AsFd for HelperEndpoint<In, Out> {
    fn as_fd(&self) -> std::os::fd::BorrowedFd<'_> {
        self.channel.as_fd()
    }
}

/// A helper's end of its channel, async. Both methods take `&self`.
#[derive(Debug)]
pub struct AsyncHelperEndpoint<In, Out> {
    channel: AsyncChannel,
    _messages: PhantomData<fn(Out) -> In>,
}

impl<In: HelperMessage, Out: HelperMessage> AsyncHelperEndpoint<In, Out> {
    /// Sends a message, waiting while the main process's queue is full.
    ///
    /// # Errors
    ///
    /// [`Error::Closed`], or the message does not encode; [`Error::FdCount`] for a message
    /// that carries descriptors.
    pub async fn send(&self, message: &Out) -> Result<(), Error> {
        self.send_with_fds(message, &[]).await
    }

    /// Sends a message with its descriptors, waiting while the main process's queue is full.
    ///
    /// # Errors
    ///
    /// [`Error::FdCount`] when `fds` are not as many as the message states; as
    /// [`send`](Self::send) otherwise.
    pub async fn send_with_fds(&self, message: &Out, fds: &[BorrowedFd<'_>]) -> Result<(), Error> {
        check_outgoing(message, fds)?;
        self.channel.send_packet(&message.encode()?, fds).await
    }

    /// Receives the next message. Cancel safe.
    ///
    /// # Errors
    ///
    /// [`Error::Closed`] once the main process closed its end; a malformed message, or one with
    /// descriptors.
    pub async fn recv(&self) -> Result<In, Error> {
        message(self.channel.recv_packet().await?)
    }

    /// Receives the next message with exactly the descriptors its type states, owned and not
    /// yet checked. Cancel safe.
    ///
    /// # Errors
    ///
    /// As [`recv`](Self::recv); [`Error::FdCount`] for another number of descriptors.
    pub async fn recv_with_fds(&self) -> Result<(In, Vec<OwnedFd>), Error> {
        message_with_fds(self.channel.recv_packet().await?)
    }
}

#[cfg(test)]
mod tests {
    use std::os::fd::AsFd;

    use serde::{Deserialize, Serialize};

    use super::*;
    use crate::BoundedString;

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    enum Up {
        Text(BoundedString<8>),
        Stop,
        /// Carries two descriptors.
        Carry,
    }

    impl HelperMessage for Up {
        fn name(&self) -> &'static str {
            match self {
                Self::Text(_) => "Text",
                Self::Stop => "Stop",
                Self::Carry => "Carry",
            }
        }

        fn fd_count(&self) -> usize {
            match self {
                Self::Carry => 2,
                Self::Text(_) | Self::Stop => 0,
            }
        }
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    enum Down {
        Echo(BoundedString<8>),
    }

    impl HelperMessage for Down {
        fn name(&self) -> &'static str {
            "Echo"
        }
    }

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn runtime() -> std::io::Result<tokio::runtime::Runtime> {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
    }

    #[test]
    fn messages_cross_after_the_handshake() -> TestResult {
        let (main, helper) = Channel::pair()?;
        let thread = std::thread::spawn(move || -> Result<(), Error> {
            let endpoint = HelperEndpoint::<Up, Down>::handshake(helper, 7)?;
            while let Up::Text(text) = endpoint.recv()? {
                endpoint.send(&Down::Echo(text))?;
            }
            Ok(())
        });
        runtime()?.block_on(async {
            let client =
                AsyncHelperClient::<Up, Down>::handshake(main, 7, Duration::from_secs(5)).await?;
            client.send(&Up::Text(BoundedString::new("hi")?))?;
            assert_eq!(client.recv().await?, Down::Echo(BoundedString::new("hi")?));
            client.send(&Up::Stop)?;
            Ok::<_, Box<dyn std::error::Error>>(())
        })?;
        thread.join().map_err(|_| "the helper thread panicked")??;
        Ok(())
    }

    #[test]
    fn both_sides_refuse_another_version() -> TestResult {
        let (main, helper) = Channel::pair()?;
        let thread = std::thread::spawn(move || HelperEndpoint::<Up, Down>::handshake(helper, 2));
        let result = runtime()?.block_on(AsyncHelperClient::<Up, Down>::handshake(
            main,
            1,
            Duration::from_secs(5),
        ));
        assert!(matches!(
            result,
            Err(Error::VersionMismatch { ours: 1, theirs: 2 })
        ));
        let helper = thread.join().map_err(|_| "the helper thread panicked")?;
        assert!(matches!(
            helper,
            Err(Error::VersionMismatch { ours: 2, theirs: 1 })
        ));
        Ok(())
    }

    #[test]
    fn a_silent_helper_times_out() -> TestResult {
        let (main, _helper) = Channel::pair()?;
        let result = runtime()?.block_on(AsyncHelperClient::<Up, Down>::handshake(
            main,
            1,
            Duration::from_millis(50),
        ));
        assert!(matches!(result, Err(Error::Timeout)));
        Ok(())
    }

    #[test]
    fn descriptors_bounds_and_trailing_bytes_are_refused() -> TestResult {
        let (main, helper) = Channel::pair()?;
        main.send_packet(&hello(1)?, &[])?;
        let endpoint = HelperEndpoint::<Up, Down>::handshake(helper, 1)?;
        // A descriptor with a message that carries none.
        let file = std::fs::File::open("/dev/null")?;
        main.send_packet(&Up::Stop.encode()?, &[file.as_fd()])?;
        assert!(matches!(
            endpoint.recv(),
            Err(Error::FdCount { expected: 0, .. })
        ));
        // A text over its bound: the stated length is 9.
        main.send_packet(
            &[0, 9, b'a', b'b', b'c', b'd', b'e', b'f', b'g', b'h', b'i'],
            &[],
        )?;
        assert!(matches!(endpoint.recv(), Err(Error::Decode(_))));
        // A message, then a byte that belongs to none.
        let mut bytes = Up::Stop.encode()?;
        bytes.push(0);
        main.send_packet(&bytes, &[])?;
        assert!(matches!(
            endpoint.recv(),
            Err(Error::TrailingBytes { extra: 1 })
        ));
        // The channel goes on.
        main.send_packet(&Up::Stop.encode()?, &[])?;
        assert_eq!(endpoint.recv()?, Up::Stop);
        Ok(())
    }

    #[test]
    fn descriptors_travel_only_with_messages_that_state_them() -> TestResult {
        let (main, helper) = Channel::pair()?;
        main.send_packet(&hello(1)?, &[])?;
        let endpoint = HelperEndpoint::<Up, Down>::handshake(helper, 1)?;
        let first = std::fs::File::open("/dev/null")?;
        let (second, _peer) = std::os::unix::net::UnixStream::pair()?;

        // Exactly the stated number arrives with the message, owned.
        main.send_packet(&Up::Carry.encode()?, &[first.as_fd(), second.as_fd()])?;
        let (message, fds) = endpoint.recv_with_fds()?;
        assert_eq!(message, Up::Carry);
        assert_eq!(fds.len(), 2);

        // One too few, one too many, or descriptors with a message that states none.
        main.send_packet(&Up::Carry.encode()?, &[first.as_fd()])?;
        assert!(matches!(
            endpoint.recv_with_fds(),
            Err(Error::FdCount {
                expected: 2,
                actual: 1,
                ..
            })
        ));
        main.send_packet(&Up::Stop.encode()?, &[first.as_fd()])?;
        assert!(matches!(
            endpoint.recv_with_fds(),
            Err(Error::FdCount {
                expected: 0,
                actual: 1,
                ..
            })
        ));
        // `recv` refuses a message that carries descriptors: it would drop them unchecked.
        main.send_packet(&Up::Carry.encode()?, &[first.as_fd(), second.as_fd()])?;
        assert!(matches!(
            endpoint.recv(),
            Err(Error::FdCount {
                expected: 0,
                actual: 2,
                ..
            })
        ));

        // The sending side counts too, before anything is sent.
        let client_side = HelperEndpoint::<Down, Up> {
            channel: main,
            _messages: PhantomData,
        };
        assert!(matches!(
            client_side.send(&Up::Carry),
            Err(Error::FdCount {
                expected: 2,
                actual: 0,
                ..
            })
        ));
        assert!(matches!(
            client_side.send_with_fds(&Up::Stop, &[first.as_fd()]),
            Err(Error::FdCount {
                expected: 0,
                actual: 1,
                ..
            })
        ));
        client_side.send_with_fds(&Up::Carry, &[first.as_fd(), second.as_fd()])?;
        let (message, fds) = endpoint.recv_with_fds()?;
        assert_eq!((message, fds.len()), (Up::Carry, 2));
        Ok(())
    }

    #[test]
    fn a_hello_with_descriptors_or_garbage_is_not_answered() -> TestResult {
        let (main, helper) = Channel::pair()?;
        main.send_packet(&[0xff, 0xff, 0xff, 0xff, 0xff, 0xff], &[])?;
        assert!(matches!(
            HelperEndpoint::<Up, Down>::handshake(helper, 1),
            Err(Error::Unexpected { .. })
        ));
        Ok(())
    }

    #[test]
    fn the_hello_is_frozen() -> TestResult {
        // `0`, then the version, as two postcard varints; never to change.
        assert_eq!(hello(1)?, [0, 1]);
        assert_eq!(hello(300)?, [0, 0xac, 0x02]);
        Ok(())
    }
}
