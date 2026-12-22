//! Entry points for the cargo-fuzz targets in `fuzz/`, behind the `fuzzing` feature. Not part of
//! the API.

use std::net::SocketAddr;

use crate::error::Family;
use crate::helper::{decode_answer, encode_answer};

/// What a resolver helper's answer to a request for `family` decodes to: `None` if it is refused,
/// `Some(None)` for "no address" or a failure, `Some(Some(addresses))` for addresses.
pub fn decode_resolver_answer(bytes: &[u8], family: Family) -> Option<Option<Vec<SocketAddr>>> {
    decode_answer(bytes, family).map(Result::ok)
}

/// Whether an answer that decodes encodes back to exactly the same bytes (every accepted answer
/// has one encoding); true for bytes that do not decode.
pub fn resolver_answer_round_trips(bytes: &[u8], family: Family) -> bool {
    match decode_answer(bytes, family) {
        None => true,
        Some(answer) => encode_answer(&answer) == bytes,
    }
}
