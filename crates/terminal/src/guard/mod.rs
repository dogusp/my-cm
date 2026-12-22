//! The defences between a server's bytes and the emulator (the `untrusted-remote` skill): the
//! OSC length filter in front of the parser and the handler wrapper behind it.

mod handler;
mod osc;

pub(crate) use handler::{Guard, GuardEvents};
pub(crate) use osc::OscFilter;
