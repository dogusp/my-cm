//! A test window: it hands a terminal's messages to a `TerminalSession` exactly as the main
//! process does (every check on), and compares the result with the terminal's own picture of
//! the screen.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test helpers outside `#[test]` functions stop at the line that failed"
)]
#![allow(dead_code, unreachable_pub)]

use std::time::{Duration, Instant};

use my_cm_ipc::{BoundedVec, MAX_PACKET_BYTES};
use my_cm_terminal::wire::{
    FrameEnd, GridModel, GridSize, RowPatch, RowsChunk, SessionEvent, Span, TerminalCommand,
    TerminalOutput, TerminalSession, TerminalSize,
};
use my_cm_terminal::{Outbox, Terminal, TerminalConfig};

/// Room for `my-cm-ipc`'s envelope around a terminal message.
pub const ENVELOPE: usize = 64;

pub fn size(columns: u16, rows: u16) -> TerminalSize {
    TerminalSize {
        columns,
        rows,
        cell_width: 9,
        cell_height: 18,
    }
}

pub fn terminal(columns: u16, rows: u16) -> Terminal {
    Terminal::new(TerminalConfig {
        size: size(columns, rows),
        ..TerminalConfig::default()
    })
}

/// Feeding without a deadline, for tests.
pub trait FeedAll {
    /// Feeds all of `bytes`, step after step.
    fn feed_all(&mut self, bytes: &[u8]);
}

impl FeedAll for Terminal {
    fn feed_all(&mut self, bytes: &[u8]) {
        let mut rest = bytes;
        while !rest.is_empty() || self.output_pending() {
            let taken = self.feed(rest, Instant::now() + Duration::from_secs(600));
            // With a deadline this far, one call finishes everything.
            assert_eq!(taken, rest.len(), "feed stopped early");
            assert!(!self.output_pending(), "feed left work behind");
            rest = &rest[taken..];
        }
    }
}

/// The window side of one terminal.
pub struct Window {
    pub session: TerminalSession,
    pub titles: Vec<Option<String>>,
    pub bells: usize,
    pub clipboard_refusals: usize,
    pub other: Vec<SessionEvent>,
}

impl Window {
    /// The window of a terminal that has sent no frame and had no resize yet.
    pub fn new(t: &Terminal) -> Self {
        let GridSize { columns, rows } = t.size();
        Self {
            session: TerminalSession::new(size(columns, rows)),
            titles: Vec::new(),
            bells: 0,
            clipboard_refusals: 0,
            other: Vec::new(),
        }
    }

    pub fn model(&self) -> &GridModel {
        self.session.model()
    }

    /// Hands messages to the session, checking that each fits a packet and passes the
    /// session's checks.
    pub fn apply(&mut self, messages: Vec<TerminalOutput>) {
        for m in messages {
            let encoded = postcard::to_allocvec(&m).expect("encodes");
            assert!(
                encoded.len() + ENVELOPE <= MAX_PACKET_BYTES,
                "{}",
                encoded.len()
            );
            match self.session.receive(m, Instant::now()).expect("accepted") {
                Some(SessionEvent::Title(t)) => self.titles.push(t),
                Some(SessionEvent::Bell) => self.bells += 1,
                Some(SessionEvent::ClipboardRefused) => self.clipboard_refusals += 1,
                Some(SessionEvent::Frame) | None => {}
                Some(other) => self.other.push(other),
            }
        }
    }

    /// Sends a command through the session to the terminal and applies the answer.
    pub fn command(&mut self, t: &mut Terminal, command: TerminalCommand) -> Vec<u8> {
        self.session
            .command(&command)
            .expect("the session allows it");
        let mut out = Outbox::default();
        t.handle(command, &mut out).expect("command");
        self.apply(out.messages);
        out.to_remote
    }

    pub fn resize(&mut self, t: &mut Terminal, columns: u16, rows: u16) {
        self.command(t, TerminalCommand::Resize(size(columns, rows)));
    }

    /// Takes a frame from the terminal, applies it and acknowledges it, through the session as
    /// the window does.
    pub fn sync(&mut self, t: &mut Terminal) {
        let mut out = Vec::new();
        t.take_frame(&mut out);
        self.apply(out);
        if let Some(end) = self.model().frame() {
            let shown = TerminalCommand::FrameShown(end.frame);
            self.command(t, shown);
        }
    }

    pub fn frame(&self) -> &FrameEnd {
        self.model().frame().expect("a frame was drawn")
    }

    /// Asserts the model shows exactly what the terminal holds.
    pub fn assert_matches(&self, t: &Terminal) {
        let size = t.size();
        assert_eq!(self.model().size(), size);
        let mut fresh = GridModel::new(size);
        let patches = t
            .full_snapshot()
            .into_iter()
            .enumerate()
            .map(|(line, spans)| RowPatch {
                line: line as u16,
                column: 0,
                spans: BoundedVec::new(spans).expect("spans"),
            })
            .collect();
        fresh
            .apply_rows(&RowsChunk {
                frame: 1,
                size,
                patches: BoundedVec::new(patches).expect("patches"),
            })
            .expect("snapshot rows");
        for line in 0..size.rows {
            for column in 0..size.columns {
                assert_eq!(
                    self.model().cell(line, column),
                    fresh.cell(line, column),
                    "cell {line},{column}"
                );
            }
        }
    }
}

/// The text of every row of a terminal, trailing blanks removed.
pub fn screen(t: &Terminal) -> Vec<String> {
    (0..t.size().rows)
        .map(|r| t.row_text(r).trim_end().to_owned())
        .collect()
}

/// Feeds and returns the replies.
pub fn replies(t: &mut Terminal, input: &[u8]) -> Vec<u8> {
    t.feed_all(input);
    t.take_replies()
}

/// Runs one command and returns its outbox.
pub fn run(t: &mut Terminal, command: TerminalCommand) -> Outbox {
    let mut out = Outbox::default();
    t.handle(command, &mut out).expect("command");
    out
}

pub fn span_text(spans: &[Span]) -> String {
    spans
        .iter()
        .map(|s| match s {
            Span::Text { text, .. } => text.as_str().to_owned(),
            Span::Cluster { text, .. } => text.as_str().to_owned(),
            Span::Blank { count, .. } => " ".repeat(usize::from(*count)),
        })
        .collect()
}
