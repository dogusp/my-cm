//! The worker's panic hook: a panic ends the session, never the main process, and never hangs.
//!
//! It replaces the standard hook, which would print the panic's message to standard error. A
//! message can carry anything the panicking code formatted (a server's data, a credential in an
//! error's `Debug`), so the hook reports only **where** the panic happened, in a `Fatal` report
//! of kind `Internal` sent on the channel once the handshake is done, and then ends the process
//! with `_exit` at once: no unwinding through state that may be broken, no destructors that could
//! block, no lock that could already be held.
//!
//! The hook allocates nothing: a panic may come from the allocator itself (out of memory, a
//! corrupted heap). It writes the report into a fixed buffer on its stack and encodes the message
//! by hand in `postcard`'s format, which a unit test checks against the real encoder.

use std::fmt::Write as _;
use std::os::fd::{BorrowedFd, RawFd};
use std::panic::PanicHookInfo;
use std::sync::atomic::{AtomicI32, AtomicU8, Ordering};

use my_cm_worker::exit_code;
use rustix::net::SendFlags;

/// The channel's descriptor number while the hook may report on it; -1 otherwise.
static CHANNEL: AtomicI32 = AtomicI32::new(-1);

/// The longest detail the hook writes, in bytes: below `MAX_FATAL_DETAIL_BYTES` and below 16,384
/// so its length is a varint of at most two bytes.
const DETAIL_CAPACITY: usize = 256;

/// `FromWorker::Fatal`'s variant index: the message's first byte in `postcard` (variant indices
/// are varints, here single bytes).
pub(crate) const SESSION_FATAL: u8 = 3;
/// `FromVaultClient::Fatal`'s variant index, for the vault-client helper's channel.
pub(crate) const VAULT_CLIENT_FATAL: u8 = 1;
/// `FatalKind::Internal`'s variant index: the message's second byte.
const INTERNAL: u8 = 2;

/// The variant index of the `Fatal` message of the protocol on the channel.
static FATAL_VARIANT: AtomicU8 = AtomicU8::new(SESSION_FATAL);

/// Installs the hook. First thing in `main`, after the dump settings.
pub(crate) fn install() {
    std::panic::set_hook(Box::new(hook));
}

/// Lets the hook report on `fd`, the channel, after the handshake.
pub(crate) fn report_to(fd: RawFd) {
    CHANNEL.store(fd, Ordering::SeqCst);
}

/// Sets which protocol's `Fatal` message the hook sends (its variant index, [`SESSION_FATAL`] by
/// default), before [`report_to`]: a role speaking another message pair on its channel
/// (the vault-client helper) reports in its own protocol.
pub(crate) fn fatal_variant(variant: u8) {
    FATAL_VARIANT.store(variant, Ordering::SeqCst);
}

/// Stops reporting, before the channel closes.
pub(crate) fn stop_reporting() {
    CHANNEL.store(-1, Ordering::SeqCst);
}

/// The last three components of a source path: enough to find the line, without the home
/// folder a dependency's absolute path (`~/.cargo/registry/...`) would carry.
pub(crate) fn short_path(file: &str) -> &str {
    let mut rest = file;
    for _ in 0..3 {
        match rest.rsplit_once('/') {
            Some((before, _)) => rest = before,
            None => return file,
        }
    }
    // `rest` is a prefix of `file` that ends just before a '/'.
    file.get(rest.len() + 1..).unwrap_or(file)
}

/// A fixed buffer that takes what fits and drops the rest, never cutting a character.
pub(crate) struct StackText {
    bytes: [u8; DETAIL_CAPACITY],
    len: usize,
}

impl StackText {
    pub(crate) fn new() -> Self {
        Self {
            bytes: [0; DETAIL_CAPACITY],
            len: 0,
        }
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        self.bytes.get(..self.len).unwrap_or_default()
    }
}

impl std::fmt::Write for StackText {
    fn write_str(&mut self, text: &str) -> std::fmt::Result {
        let room = DETAIL_CAPACITY - self.len;
        let mut take = text.len().min(room);
        while !text.is_char_boundary(take) {
            take -= 1;
        }
        if let (Some(to), Some(from)) = (
            self.bytes.get_mut(self.len..self.len + take),
            text.as_bytes().get(..take),
        ) {
            to.copy_from_slice(from);
            self.len += take;
        }
        Ok(())
    }
}

/// Writes the report's detail for a panic at `location`.
pub(crate) fn write_detail(out: &mut StackText, location: Option<(&str, u32, u32)>) {
    let _ = match location {
        Some((file, line, column)) => write!(
            out,
            "the worker panicked at {}:{line}:{column}",
            short_path(file)
        ),
        None => out.write_str("the worker panicked"),
    };
}

/// The longest message: the two variant bytes, a length of at most two bytes, the detail.
const MESSAGE_CAPACITY: usize = 2 + 2 + DETAIL_CAPACITY;

/// An encoded `Fatal` message in a fixed buffer.
pub(crate) struct FatalMessage {
    bytes: [u8; MESSAGE_CAPACITY],
    len: usize,
}

impl FatalMessage {
    pub(crate) fn as_bytes(&self) -> &[u8] {
        self.bytes.get(..self.len).unwrap_or_default()
    }
}

/// Encodes `FromWorker::Fatal { report: FatalReport { kind: Internal, detail } }` (or the same
/// message of the protocol [`fatal_variant`] names) as `postcard` does, without allocating and
/// without an index that could panic.
pub(crate) fn encode_fatal(detail: &StackText) -> FatalMessage {
    encode_fatal_as(FATAL_VARIANT.load(Ordering::SeqCst), detail)
}

/// [`encode_fatal`] for the `Fatal` variant `variant`.
fn encode_fatal_as(variant: u8, detail: &StackText) -> FatalMessage {
    let detail = detail.as_bytes();
    // The detail's length as a varint (7 bits a byte, low first). It is at most
    // DETAIL_CAPACITY, below 16,384, so two bytes always hold it.
    let len = detail.len();
    let low = (len & 0x7f) as u8;
    let high = ((len >> 7) & 0x7f) as u8;
    let (length, length_len) = if high == 0 {
        ([low, 0], 1)
    } else {
        ([low | 0x80, high], 2)
    };
    let mut message = FatalMessage {
        bytes: [0; MESSAGE_CAPACITY],
        len: 0,
    };
    let prefix = [variant, INTERNAL];
    let source = prefix
        .iter()
        .chain(length.iter().take(length_len))
        .chain(detail);
    for (slot, byte) in message.bytes.iter_mut().zip(source) {
        *slot = *byte;
        message.len += 1;
    }
    message
}

fn hook(info: &PanicHookInfo<'_>) {
    // Taken, not read: a panic inside the hook does not send twice.
    let fd = CHANNEL.swap(-1, Ordering::SeqCst);
    if fd >= 0 {
        let location = info
            .location()
            .map(|location| (location.file(), location.line(), location.column()));
        let mut detail = StackText::new();
        write_detail(&mut detail, location);
        let message = encode_fatal(&detail);
        // SAFETY: `fd` is the channel's descriptor, which stays open while it is stored in
        // CHANNEL (`stop_reporting` runs before the endpoint that owns it is dropped). The
        // packet is one whole message; a sequenced-packet socket sends it atomically, so it
        // cannot interleave with a send of the endpoint.
        let channel = unsafe { BorrowedFd::borrow_raw(fd) };
        // Tried once without waiting: a full channel must not make the hook hang.
        let _ = rustix::net::send(
            channel,
            message.as_bytes(),
            SendFlags::DONTWAIT | SendFlags::NOSIGNAL,
        );
    }
    // SAFETY: `_exit` ends the process at once without running any of its code again; nothing
    // here relies on destructors (the kernel closes descriptors and frees memory).
    unsafe { libc::_exit(i32::from(exit_code::PANIC)) }
}

#[cfg(test)]
mod tests {
    use my_cm_ipc::vault::FromVaultClient;
    use my_cm_ipc::{BoundedString, FatalKind, FatalReport, FromWorker, HelperMessage as _};

    use super::*;

    #[test]
    fn paths_keep_their_last_three_components() {
        assert_eq!(
            short_path("/home/someone/.cargo/registry/src/index/crate-1.0/src/lib.rs"),
            "crate-1.0/src/lib.rs"
        );
        assert_eq!(
            short_path("crates/worker/src/session.rs"),
            "worker/src/session.rs"
        );
        assert_eq!(short_path("a/b/c"), "a/b/c");
        assert_eq!(short_path("main.rs"), "main.rs");
        assert_eq!(short_path(""), "");
    }

    #[test]
    fn the_detail_names_the_place_only() {
        let mut text = StackText::new();
        write_detail(
            &mut text,
            Some(("/home/someone/x/crates/worker/src/a.rs", 7, 3)),
        );
        assert_eq!(
            text.as_bytes(),
            b"the worker panicked at worker/src/a.rs:7:3"
        );
        let mut text = StackText::new();
        write_detail(&mut text, None);
        assert_eq!(text.as_bytes(), b"the worker panicked");
    }

    #[test]
    fn the_stack_text_cuts_at_a_character() {
        let mut text = StackText::new();
        let _ = text.write_str(&"é".repeat(DETAIL_CAPACITY));
        assert_eq!(text.as_bytes().len(), DETAIL_CAPACITY);
        let mut odd = StackText::new();
        let _ = odd.write_str("x");
        let _ = odd.write_str(&"é".repeat(DETAIL_CAPACITY));
        assert_eq!(odd.as_bytes().len(), DETAIL_CAPACITY - 1);
        assert!(std::str::from_utf8(odd.as_bytes()).is_ok());
    }

    #[test]
    fn the_hand_encoding_is_postcards() {
        for detail in [
            "",
            "x",
            &"a".repeat(127),
            &"b".repeat(128),
            &"c".repeat(DETAIL_CAPACITY),
            &"d".repeat(DETAIL_CAPACITY + 10),
        ] {
            let mut text = StackText::new();
            let _ = text.write_str(detail);
            let detail = std::str::from_utf8(text.as_bytes()).expect("whole characters");
            let encoded = encode_fatal(&text);
            let message = FromWorker::Fatal {
                report: FatalReport {
                    kind: FatalKind::Internal,
                    detail: BoundedString::new(detail).expect("within the limit"),
                },
            };
            assert_eq!(encoded.as_bytes(), &message.encode().expect("encodes")[..]);
            assert_eq!(FromWorker::decode(encoded.as_bytes()).ok(), Some(message));

            // The vault-client helper's protocol.
            let encoded = encode_fatal_as(VAULT_CLIENT_FATAL, &text);
            let message = FromVaultClient::Fatal {
                report: FatalReport {
                    kind: FatalKind::Internal,
                    detail: BoundedString::new(detail).expect("within the limit"),
                },
            };
            assert_eq!(encoded.as_bytes(), &message.encode().expect("encodes")[..]);
            assert_eq!(
                FromVaultClient::decode(encoded.as_bytes()).ok(),
                Some(message)
            );
        }
    }
}
