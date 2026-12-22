//! [`TerminalSession`]: the main process's end of one terminal, which accepts from the worker
//! only what the window asked for and what the rules allow.
//!
//! The window tells the session every command before sending it ([`TerminalSession::command`])
//! and hands it every message that comes back ([`TerminalSession::receive`]). The session then
//! holds the worker to the protocol:
//!
//! - frames go to the [`GridModel`], which checks them, and only while the window is at most
//!   [`MAX_FRAMES_IN_FLIGHT`] frames behind: a frame numbered beyond the last one the window
//!   reported shown ([`TerminalCommand::FrameShown`]) plus that many is refused;
//! - copied text is accepted only after the window's own [`TerminalCommand::Copy`], one copy at
//!   a time, at most [`MAX_COPY_BYTES`] of it;
//! - a hyperlink answer only after [`TerminalCommand::HyperlinkAt`], for that cell, inside the
//!   grid the worker has when it answers, its target checked again ([`crate::link::hyperlink_allowed`]);
//! - a search report only after a [`TerminalCommand::Search`], with counts that agree;
//! - a title made plain again ([`crate::text::plain`]), at most one between two frames; the
//!   bell and a refused clipboard access at most once per [`EVENT_INTERVAL`].
//!
//! An error means the worker broke the protocol (or the window did, for the command errors);
//! the window ends the session and says so.

use std::time::Instant;

use thiserror::Error;

use crate::command::{TerminalCommand, TerminalSize};
use crate::grid::{CellPosition, GridSize};
use crate::limits::{
    EVENT_INTERVAL, MAX_COPY_BYTES, MAX_COUNTED_MATCHES, MAX_FRAMES_IN_FLIGHT,
    MAX_PENDING_SEARCHES, MAX_TITLE_BYTES,
};
use crate::link::hyperlink_allowed;
use crate::model::{GridModel, ModelError};
use crate::output::{CopyRefusal, HyperlinkInfo, SearchReport, TerminalOutput};
use crate::text::plain;

/// Text copied from the terminal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CopiedText {
    /// The text.
    pub text: String,
    /// It includes cells the user could not see (concealed, or in the background colour);
    /// pass this to [`crate::paste::inspect_paste`] when the text is pasted into a terminal.
    pub concealed: bool,
}

/// What the window should do after a message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionEvent {
    /// A frame is complete: draw the model.
    Frame,
    /// Show this title (plain text), or the connection's name for `None`.
    Title(Option<String>),
    /// Ring the bell (visually, as DESIGN says).
    Bell,
    /// Say that the server's clipboard access was refused.
    ClipboardRefused,
    /// The copy is complete: put it on the clipboard.
    Copied(CopiedText),
    /// The selection could not be copied.
    CopyRefused(CopyRefusal),
    /// Where the search stands.
    Search(SearchReport),
    /// The hyperlink under the cell asked about (its target checked again).
    Hyperlink(HyperlinkInfo),
}

/// The worker or the window broke the protocol.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SessionError {
    /// A frame or a resize was refused by the model.
    #[error(transparent)]
    Model(#[from] ModelError),
    /// The window asked for a copy while one was still arriving.
    #[error("a copy is already in progress")]
    CopyInProgress,
    /// The window asked about a hyperlink while the last answer had not come.
    #[error("a hyperlink question is already open")]
    HyperlinkInProgress,
    /// The window sent more than [`MAX_PENDING_SEARCHES`] search commands without answers.
    #[error("too many search commands wait for an answer")]
    TooManySearches,
    /// The worker sent an answer to a question the window did not ask.
    #[error("the worker sent an unrequested {0}")]
    Unrequested(&'static str),
    /// The copied text grew past [`MAX_COPY_BYTES`].
    #[error("the copied text is larger than allowed")]
    CopyTooLarge,
    /// A hyperlink answer names another cell, or cells outside the grid.
    #[error("the hyperlink answer does not fit the question or the grid")]
    InvalidHyperlink,
    /// A search report whose counts do not agree.
    #[error("the search report is inconsistent")]
    InvalidSearchReport,
    /// A frame came while [`MAX_FRAMES_IN_FLIGHT`] frames already waited for the window.
    #[error("frame {frame} came before the window showed frame {shown}")]
    FrameNotShown {
        /// The frame received.
        frame: u64,
        /// The last frame the window reported shown.
        shown: u64,
    },
    /// A second title came before the next frame.
    #[error("a second title came before a frame")]
    TitleWithoutFrame,
}

/// A copy the window asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
enum CopyState {
    Idle,
    Arriving { text: String, concealed: bool },
}

/// The main process's end of one terminal.
#[derive(Debug, Clone)]
pub struct TerminalSession {
    model: GridModel,
    copy: CopyState,
    /// The cell asked about, and the worker's size when it answers.
    hyperlink: Option<(CellPosition, GridSize)>,
    searches: usize,
    /// The last frame the window reported shown, never beyond the last one it received.
    shown: u64,
    /// A title came since the last frame.
    titled: bool,
    last_bell: Option<Instant>,
    last_clipboard: Option<Instant>,
}

impl TerminalSession {
    /// A session for a terminal started with `size` (the size in the worker's configuration).
    pub fn new(size: TerminalSize) -> Self {
        Self {
            model: GridModel::new(GridSize {
                columns: size.columns,
                rows: size.rows,
            }),
            copy: CopyState::Idle,
            hyperlink: None,
            searches: 0,
            shown: 0,
            titled: false,
            last_bell: None,
            last_clipboard: None,
        }
    }

    /// The grid to draw.
    pub fn model(&self) -> &GridModel {
        &self.model
    }

    /// The last complete frame received.
    fn received(&self) -> u64 {
        self.model.frame().map_or(0, |end| end.frame)
    }

    /// Refuses a frame beyond what the window allowed: more than [`MAX_FRAMES_IN_FLIGHT`]
    /// after the last one it showed. The worker never sends one (it counts the same way, and
    /// hears of a shown frame only after the session did).
    fn check_in_flight(&self, frame: u64) -> Result<(), SessionError> {
        if frame > self.shown.saturating_add(MAX_FRAMES_IN_FLIGHT) {
            return Err(SessionError::FrameNotShown {
                frame,
                shown: self.shown,
            });
        }
        Ok(())
    }

    /// Records a command the window is about to send. An error means the window must not send
    /// it now (a copy, a hyperlink question or too many searches are in flight, or too many
    /// resizes wait for a frame). [`TerminalCommand::FrameShown`] must come through here too:
    /// it is what allows the worker further frames.
    pub fn command(&mut self, command: &TerminalCommand) -> Result<(), SessionError> {
        match command {
            TerminalCommand::Copy => {
                if self.copy != CopyState::Idle {
                    return Err(SessionError::CopyInProgress);
                }
                self.copy = CopyState::Arriving {
                    text: String::new(),
                    concealed: false,
                };
            }
            TerminalCommand::HyperlinkAt(position) => {
                if self.hyperlink.is_some() {
                    return Err(SessionError::HyperlinkInProgress);
                }
                self.hyperlink = Some((*position, self.model.latest_size()));
            }
            TerminalCommand::Search(_) => {
                if self.searches == MAX_PENDING_SEARCHES {
                    return Err(SessionError::TooManySearches);
                }
                self.searches += 1;
            }
            TerminalCommand::Resize(size) => self.model.request_size(GridSize {
                columns: size.columns,
                rows: size.rows,
            })?,
            TerminalCommand::FrameShown(frame) => {
                self.shown = self.shown.max((*frame).min(self.received()));
            }
            _ => {}
        }
        Ok(())
    }

    /// Takes one message from the worker. `now` paces the bell and the clipboard notice.
    pub fn receive(
        &mut self,
        output: TerminalOutput,
        now: Instant,
    ) -> Result<Option<SessionEvent>, SessionError> {
        Ok(match output {
            TerminalOutput::Rows(chunk) => {
                self.check_in_flight(chunk.frame)?;
                self.model.apply_rows(&chunk)?;
                None
            }
            TerminalOutput::Frame(end) => {
                self.check_in_flight(end.frame)?;
                self.model.apply_frame(&end)?;
                self.titled = false;
                Some(SessionEvent::Frame)
            }
            TerminalOutput::Title(title) => {
                if self.titled {
                    return Err(SessionError::TitleWithoutFrame);
                }
                self.titled = true;
                Some(SessionEvent::Title(
                    title.map(|t| plain(&t, MAX_TITLE_BYTES)),
                ))
            }
            TerminalOutput::Bell => paced(&mut self.last_bell, now).then_some(SessionEvent::Bell),
            TerminalOutput::ClipboardRefused => {
                paced(&mut self.last_clipboard, now).then_some(SessionEvent::ClipboardRefused)
            }
            TerminalOutput::Copy(chunk) => {
                let CopyState::Arriving { text, concealed } = &mut self.copy else {
                    return Err(SessionError::Unrequested("copy"));
                };
                if text.len() + chunk.text.len() > MAX_COPY_BYTES {
                    return Err(SessionError::CopyTooLarge);
                }
                text.push_str(&chunk.text);
                *concealed |= chunk.concealed;
                if !chunk.last {
                    return Ok(None);
                }
                let CopyState::Arriving { text, concealed } =
                    std::mem::replace(&mut self.copy, CopyState::Idle)
                else {
                    return Ok(None);
                };
                Some(SessionEvent::Copied(CopiedText { text, concealed }))
            }
            TerminalOutput::CopyRefused(refusal) => {
                // Only before any text of the copy came.
                if !matches!(&self.copy, CopyState::Arriving { text, .. } if text.is_empty()) {
                    return Err(SessionError::Unrequested("copy refusal"));
                }
                self.copy = CopyState::Idle;
                Some(SessionEvent::CopyRefused(refusal))
            }
            TerminalOutput::Search(report) => {
                if self.searches == 0 {
                    return Err(SessionError::Unrequested("search report"));
                }
                self.searches -= 1;
                let focused_ok = report
                    .focused
                    .is_none_or(|n| (1..=report.matches).contains(&n));
                if report.matches > MAX_COUNTED_MATCHES || !focused_ok {
                    return Err(SessionError::InvalidSearchReport);
                }
                Some(SessionEvent::Search(report))
            }
            TerminalOutput::Hyperlink(mut info) => {
                let Some((asked, size)) = self.hyperlink.take() else {
                    return Err(SessionError::Unrequested("hyperlink"));
                };
                let inside = info
                    .segments
                    .iter()
                    .all(|s| s.line < size.rows && s.first <= s.last && s.last < size.columns);
                if info.position != asked || !inside {
                    return Err(SessionError::InvalidHyperlink);
                }
                if info
                    .uri
                    .as_ref()
                    .is_some_and(|uri| !hyperlink_allowed(uri, None))
                {
                    info.uri = None;
                }
                if info.uri.is_none() {
                    info.segments = Default::default();
                }
                Some(SessionEvent::Hyperlink(info))
            }
        })
    }
}

/// Whether an event may be reported at `now`, at most once per [`EVENT_INTERVAL`].
fn paced(last: &mut Option<Instant>, now: Instant) -> bool {
    if last.is_some_and(|t| now.saturating_duration_since(t) < EVENT_INTERVAL) {
        return false;
    }
    *last = Some(now);
    true
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use my_cm_ipc::{BoundedString, BoundedVec};

    use super::*;
    use crate::grid::RowSegment;
    use crate::output::{CopyChunk, SearchStatus};
    use crate::{SearchCommand, SearchQuery};

    fn session() -> TerminalSession {
        TerminalSession::new(TerminalSize {
            columns: 10,
            rows: 2,
            cell_width: 8,
            cell_height: 16,
        })
    }

    fn copy_chunk(text: &str, last: bool, concealed: bool) -> TerminalOutput {
        TerminalOutput::Copy(CopyChunk {
            text: BoundedString::new(text).unwrap(),
            last,
            concealed,
        })
    }

    #[test]
    fn copies_only_when_asked_and_one_at_a_time() {
        let mut s = session();
        let now = Instant::now();
        assert_eq!(
            s.receive(copy_chunk("x", true, false), now),
            Err(SessionError::Unrequested("copy"))
        );
        s.command(&TerminalCommand::Copy).unwrap();
        assert_eq!(
            s.command(&TerminalCommand::Copy),
            Err(SessionError::CopyInProgress)
        );
        assert_eq!(s.receive(copy_chunk("ab", false, true), now), Ok(None));
        assert_eq!(
            s.receive(TerminalOutput::CopyRefused(CopyRefusal::NoSelection), now),
            Err(SessionError::Unrequested("copy refusal"))
        );
        assert_eq!(
            s.receive(copy_chunk("c", true, false), now),
            Ok(Some(SessionEvent::Copied(CopiedText {
                text: "abc".into(),
                concealed: true
            })))
        );
        s.command(&TerminalCommand::Copy).unwrap();
        assert_eq!(
            s.receive(TerminalOutput::CopyRefused(CopyRefusal::NoSelection), now),
            Ok(Some(SessionEvent::CopyRefused(CopyRefusal::NoSelection)))
        );
    }

    #[test]
    fn a_copy_cannot_outgrow_its_bound() {
        let mut s = session();
        let now = Instant::now();
        s.command(&TerminalCommand::Copy).unwrap();
        let chunk = "x".repeat(crate::limits::MAX_TEXT_CHUNK_BYTES);
        let chunks = MAX_COPY_BYTES / chunk.len();
        for _ in 0..chunks {
            s.receive(copy_chunk(&chunk, false, false), now).unwrap();
        }
        assert_eq!(
            s.receive(copy_chunk("y", false, false), now),
            Err(SessionError::CopyTooLarge)
        );
    }

    #[test]
    fn hyperlinks_answer_the_question_and_are_checked_again() {
        let mut s = session();
        let now = Instant::now();
        let at = CellPosition { line: 0, column: 1 };
        let info = |uri: &str, last: u16| HyperlinkInfo {
            position: at,
            uri: Some(BoundedString::new(uri).unwrap()),
            segments: BoundedVec::new(vec![RowSegment {
                line: 0,
                first: 0,
                last,
            }])
            .unwrap(),
        };
        let ok = info("https://example.org", 3);
        assert_eq!(
            s.receive(TerminalOutput::Hyperlink(ok.clone()), now),
            Err(SessionError::Unrequested("hyperlink"))
        );
        s.command(&TerminalCommand::HyperlinkAt(at)).unwrap();
        assert_eq!(
            s.receive(TerminalOutput::Hyperlink(ok.clone()), now),
            Ok(Some(SessionEvent::Hyperlink(ok)))
        );
        s.command(&TerminalCommand::HyperlinkAt(at)).unwrap();
        let Ok(Some(SessionEvent::Hyperlink(got))) = s.receive(
            TerminalOutput::Hyperlink(info("mailto:a@example.org?attach=/etc/passwd", 3)),
            now,
        ) else {
            panic!("no answer");
        };
        assert_eq!((got.uri, got.segments.len()), (None, 0));
        s.command(&TerminalCommand::HyperlinkAt(at)).unwrap();
        assert_eq!(
            s.receive(
                TerminalOutput::Hyperlink(info("https://example.org", 10)),
                now
            ),
            Err(SessionError::InvalidHyperlink)
        );
        // After a resize the window sent, the answer is checked against the new size, before a
        // frame shows it.
        s.command(&TerminalCommand::Resize(TerminalSize {
            columns: 20,
            rows: 2,
            cell_width: 8,
            cell_height: 16,
        }))
        .unwrap();
        s.command(&TerminalCommand::HyperlinkAt(at)).unwrap();
        let wide = info("https://example.org", 15);
        assert_eq!(
            s.receive(TerminalOutput::Hyperlink(wide.clone()), now),
            Ok(Some(SessionEvent::Hyperlink(wide)))
        );
    }

    #[test]
    fn search_reports_answer_searches_and_agree() {
        let mut s = session();
        let now = Instant::now();
        let report = |matches, focused| {
            TerminalOutput::Search(SearchReport {
                status: SearchStatus::Found,
                matches,
                complete: true,
                focused,
            })
        };
        assert_eq!(
            s.receive(report(1, Some(1)), now),
            Err(SessionError::Unrequested("search report"))
        );
        let start = TerminalCommand::Search(SearchCommand::Start(SearchQuery {
            pattern: BoundedString::new("x").unwrap(),
            regex: false,
            case: crate::CaseMode::Smart,
        }));
        for _ in 0..3 {
            s.command(&start).unwrap();
        }
        assert!(s.receive(report(3, Some(2)), now).unwrap().is_some());
        assert_eq!(
            s.receive(report(3, Some(4)), now),
            Err(SessionError::InvalidSearchReport)
        );
        assert_eq!(
            s.receive(report(MAX_COUNTED_MATCHES + 1, None), now),
            Err(SessionError::InvalidSearchReport)
        );
        for _ in 0..MAX_PENDING_SEARCHES {
            s.command(&start).unwrap();
        }
        assert_eq!(s.command(&start), Err(SessionError::TooManySearches));
    }

    fn frame_end(frame: u64) -> TerminalOutput {
        TerminalOutput::Frame(crate::FrameEnd {
            frame,
            size: GridSize {
                columns: 10,
                rows: 2,
            },
            resizes: 0,
            viewport: crate::Viewport::default(),
            cursor: crate::Cursor::default(),
            modes: crate::Modes::default(),
            selection: crate::SelectionOverlay::default(),
            search: crate::SearchOverlay::default(),
        })
    }

    fn rows(frame: u64) -> TerminalOutput {
        TerminalOutput::Rows(crate::RowsChunk {
            frame,
            size: GridSize {
                columns: 10,
                rows: 2,
            },
            patches: BoundedVec::new(vec![crate::RowPatch {
                line: 0,
                column: 0,
                spans: BoundedVec::new(vec![crate::Span::Blank {
                    style: crate::Style::default(),
                    count: 10,
                }])
                .unwrap(),
            }])
            .unwrap(),
        })
    }

    #[test]
    fn frames_wait_for_the_window_to_show_them() {
        let mut s = session();
        let now = Instant::now();
        for frame in 1..=MAX_FRAMES_IN_FLIGHT {
            s.receive(rows(frame), now).unwrap();
            assert_eq!(
                s.receive(frame_end(frame), now),
                Ok(Some(SessionEvent::Frame))
            );
        }
        // One more, rows or end, before the window showed one: a compromised worker.
        let next = MAX_FRAMES_IN_FLIGHT + 1;
        let refused = Err(SessionError::FrameNotShown {
            frame: next,
            shown: 0,
        });
        assert_eq!(s.receive(rows(next), now), refused);
        assert_eq!(s.receive(frame_end(next), now), refused);
        // A frame shown that was never received counts only up to the last one received.
        s.command(&TerminalCommand::FrameShown(u64::MAX)).unwrap();
        for frame in next..next + MAX_FRAMES_IN_FLIGHT {
            s.receive(frame_end(frame), now).unwrap();
        }
        assert_eq!(
            s.receive(frame_end(next + MAX_FRAMES_IN_FLIGHT), now),
            Err(SessionError::FrameNotShown {
                frame: next + MAX_FRAMES_IN_FLIGHT,
                shown: MAX_FRAMES_IN_FLIGHT,
            })
        );
        // Shown frames never go back.
        s.command(&TerminalCommand::FrameShown(1)).unwrap();
        s.command(&TerminalCommand::FrameShown(next + 1)).unwrap();
        s.receive(frame_end(next + MAX_FRAMES_IN_FLIGHT), now)
            .unwrap();
    }

    #[test]
    fn a_flood_of_frames_without_frame_shown_is_refused() {
        // The probe of the security review: 10,000 frames, no `FrameShown`.
        let mut s = session();
        let now = Instant::now();
        let mut accepted = 0;
        for frame in 1..=10_000 {
            if s.receive(rows(frame), now).is_err() || s.receive(frame_end(frame), now).is_err() {
                break;
            }
            accepted += 1;
        }
        assert_eq!(accepted, MAX_FRAMES_IN_FLIGHT);
    }

    #[test]
    fn at_most_one_title_comes_between_two_frames() {
        let mut s = session();
        let now = Instant::now();
        let title = || TerminalOutput::Title(Some(BoundedString::new("t").unwrap()));
        assert!(s.receive(title(), now).unwrap().is_some());
        assert_eq!(
            s.receive(title(), now),
            Err(SessionError::TitleWithoutFrame)
        );
        let mut s = session();
        s.receive(TerminalOutput::Title(None), now).unwrap();
        s.receive(frame_end(1), now).unwrap();
        assert_eq!(
            s.receive(title(), now),
            Ok(Some(SessionEvent::Title(Some("t".into()))))
        );
    }

    #[test]
    fn titles_are_made_plain_and_events_are_paced() {
        let mut s = session();
        let now = Instant::now();
        let title = BoundedString::new("a\u{202E}b\x07c").unwrap();
        assert_eq!(
            s.receive(TerminalOutput::Title(Some(title)), now),
            Ok(Some(SessionEvent::Title(Some("ab\u{2407}c".into()))))
        );
        assert_eq!(
            s.receive(TerminalOutput::Bell, now),
            Ok(Some(SessionEvent::Bell))
        );
        assert_eq!(s.receive(TerminalOutput::Bell, now), Ok(None));
        assert_eq!(
            s.receive(TerminalOutput::Bell, now + Duration::from_millis(999)),
            Ok(None)
        );
        assert_eq!(
            s.receive(TerminalOutput::Bell, now + EVENT_INTERVAL),
            Ok(Some(SessionEvent::Bell))
        );
        assert_eq!(
            s.receive(TerminalOutput::ClipboardRefused, now),
            Ok(Some(SessionEvent::ClipboardRefused))
        );
    }
}
