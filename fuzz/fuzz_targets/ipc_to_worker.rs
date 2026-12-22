//! Decodes arbitrary bytes as a message from the main process to a worker: never a panic, and a
//! message that decodes encodes back to the same message, within one packet.

#![no_main]

use libfuzzer_sys::fuzz_target;
use my_cm_ipc::{MAX_PACKET_BYTES, ToWorker};

fuzz_target!(|bytes: &[u8]| {
    if let Ok(message) = ToWorker::decode(bytes) {
        // Re-encoding gives the same message. Not necessarily the same bytes: postcard also
        // accepts varints with redundant continuation bytes, which encode the same value.
        let encoded = message.encode();
        assert!(matches!(&encoded, Ok(e) if e.len() <= bytes.len() && e.len() <= MAX_PACKET_BYTES));
        let decoded = encoded.ok().map(|e| ToWorker::decode(&e).ok());
        assert_eq!(decoded, Some(Some(message.clone())));
        let _ = message.fd_count();
    }
});
