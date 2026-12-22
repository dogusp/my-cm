//! Decodes arbitrary bytes as a message from a worker, the input a compromised worker controls:
//! never a panic, values within their bounds, and a message that decodes encodes back to the
//! same message, within one packet.

#![no_main]

use libfuzzer_sys::fuzz_target;
use my_cm_ipc::{
    FromWorker, MAX_BUFFER_BYTES, MAX_DAMAGE_RECTS, MAX_DIMENSION, MAX_FATAL_DETAIL_BYTES,
    MAX_PACKET_BYTES,
};

fuzz_target!(|bytes: &[u8]| {
    if let Ok(message) = FromWorker::decode(bytes) {
        match &message {
            FromWorker::Buffer { geometry, .. } => {
                assert!(geometry.width() <= MAX_DIMENSION && geometry.height() <= MAX_DIMENSION);
                assert!(geometry.byte_len() <= MAX_BUFFER_BYTES);
            }
            FromWorker::Damage { rects, .. } => {
                assert!(rects.len() <= MAX_DAMAGE_RECTS);
                for rect in rects.iter() {
                    assert!(rect.width() > 0 && rect.height() > 0);
                    assert!(
                        u64::from(rect.x()) + u64::from(rect.width()) <= u64::from(MAX_DIMENSION)
                    );
                    assert!(
                        u64::from(rect.y()) + u64::from(rect.height()) <= u64::from(MAX_DIMENSION)
                    );
                }
            }
            FromWorker::Fatal { report } => assert!(report.detail.len() <= MAX_FATAL_DETAIL_BYTES),
            _ => {}
        }
        // Re-encoding gives the same message. Not necessarily the same bytes: postcard also
        // accepts varints with redundant continuation bytes, which encode the same value.
        let encoded = message.encode();
        assert!(matches!(&encoded, Ok(e) if e.len() <= bytes.len() && e.len() <= MAX_PACKET_BYTES));
        let decoded = encoded.ok().map(|e| FromWorker::decode(&e).ok());
        assert_eq!(decoded, Some(Some(message.clone())));
    }
});
