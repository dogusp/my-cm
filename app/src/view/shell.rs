//! The main window's own state: the connection pane, the window frame and the status bar.
//!
//! Everything the window shows that is not a design token is decided here: how wide the pane
//! may be, whether the frame is drawn, what the status bar says. The QML side only draws these
//! values and reports input (`crate::bridge::shell`).

use super::appearance::{Appearance, Theme};

/// The pane's width at first start, in logical pixels (`docs/DESIGN.md`, "Size and shape":
/// "Connection pane 264 px wide by default"). It includes the 1 px separator on its right.
pub const PANE_DEFAULT_WIDTH: u32 = 264;
/// The narrowest pane: a tree row still shows its indent, protocol badge (32 px) and about
/// fifteen characters of a name.
pub const PANE_MIN_WIDTH: u32 = 200;
/// The widest pane, so that the session beside it is never squeezed by a stray drag.
pub const PANE_MAX_WIDTH: u32 = 560;
/// The narrowest the session area may become while the pane is resized.
pub const CONTENT_MIN_WIDTH: u32 = 360;
/// One step of the pane's width with the keyboard: one tree indent (`docs/DESIGN.md`).
pub const PANE_STEP: u32 = 16;

/// The smallest window: the widest pane the content still fits beside, and a title bar with
/// room for tabs, the quick-connect field and the window buttons.
pub const WINDOW_MIN_WIDTH: u32 = 640;
/// The smallest window height: title bar, status bar and a dozen tree rows.
pub const WINDOW_MIN_HEIGHT: u32 = 400;
/// The window at first start, the size the screens of `docs/DESIGN.md` are drawn at.
pub const WINDOW_DEFAULT_WIDTH: u32 = 1280;
/// See [`WINDOW_DEFAULT_WIDTH`].
pub const WINDOW_DEFAULT_HEIGHT: u32 = 800;
/// At first start the window takes at most this share of the screen's free area, so it never
/// opens larger than a small screen.
const WINDOW_DEFAULT_SCREEN_SHARE: f64 = 0.9;

/// What the window should do after a request to maximise or restore it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WindowCommand {
    /// Make the window fill the screen's work area.
    Maximize,
    /// Give the window back its normal size.
    Restore,
}

/// The main window's state.
#[derive(Clone, Debug)]
pub struct ShellState {
    appearance: Appearance,
    pane_visible: bool,
    /// The width the user chose; what is shown may be narrower when the window is narrow.
    pane_preferred: u32,
    window_width: Option<f64>,
    maximized: bool,
    full_screen: bool,
    sessions: usize,
}

impl ShellState {
    /// The state at start: the desktop's theme as known then, and the theme the command line
    /// forced, if any.
    #[must_use]
    pub fn new(desktop_theme: Theme, forced_theme: Option<Theme>) -> Self {
        Self {
            appearance: Appearance::new(desktop_theme, forced_theme),
            pane_visible: true,
            pane_preferred: PANE_DEFAULT_WIDTH,
            window_width: None,
            maximized: false,
            full_screen: false,
            sessions: 0,
        }
    }

    /// Whether the interface draws with the dark palette.
    #[must_use]
    pub fn dark(&self) -> bool {
        self.appearance.theme() == Theme::Dark
    }

    /// Records a change of the desktop's light or dark preference. Returns whether the theme
    /// in force changed.
    pub fn set_desktop_theme(&mut self, theme: Theme) -> bool {
        self.appearance.set_desktop(theme)
    }

    /// Whether the window draws its rounded corners and border: not while it is maximised or
    /// full screen, where the edges meet the screen's (`docs/DESIGN.md`, "Window").
    #[must_use]
    pub fn framed(&self) -> bool {
        !self.maximized && !self.full_screen
    }

    /// Whether the window can be resized from its edges: only while it is framed, as a
    /// maximised or full-screen window has no free edge.
    #[must_use]
    pub fn resizable(&self) -> bool {
        self.framed()
    }

    /// Records the window's state as the window system reports it.
    pub fn set_window_state(&mut self, maximized: bool, full_screen: bool) {
        self.maximized = maximized;
        self.full_screen = full_screen;
    }

    /// What a click on the maximise button, or a double click on the title bar, does.
    #[must_use]
    pub fn maximize_toggle(&self) -> WindowCommand {
        if self.maximized {
            WindowCommand::Restore
        } else {
            WindowCommand::Maximize
        }
    }

    /// The accessible name and tooltip of the maximise button, which says what it will do.
    #[must_use]
    pub fn maximize_label(&self) -> &'static str {
        match self.maximize_toggle() {
            WindowCommand::Maximize => "Maximize",
            WindowCommand::Restore => "Restore",
        }
    }

    /// Whether the window may close now. Always, while there are no sessions; open sessions
    /// will be asked about here when they exist (M3).
    #[must_use]
    pub fn may_close(&self) -> bool {
        true
    }

    /// Whether the connection pane is shown.
    #[must_use]
    pub fn pane_visible(&self) -> bool {
        self.pane_visible
    }

    /// Shows the pane if it is hidden, hides it if it is shown.
    pub fn toggle_pane(&mut self) {
        self.pane_visible = !self.pane_visible;
    }

    /// The pane's width as drawn: the user's choice, kept within what the window allows.
    #[must_use]
    pub fn pane_width(&self) -> u32 {
        let (min, max) = self.pane_bounds();
        self.pane_preferred.clamp(min, max)
    }

    /// The narrowest and widest the pane may be in the current window.
    #[must_use]
    pub fn pane_bounds(&self) -> (u32, u32) {
        let max = match self.window_width {
            Some(window) => {
                let room = window - f64::from(CONTENT_MIN_WIDTH);
                // The window may be narrower than its minimum for a moment (a compositor
                // configures it first); the pane then keeps its minimum.
                to_pixels(room).clamp(PANE_MIN_WIDTH, PANE_MAX_WIDTH)
            }
            None => PANE_MAX_WIDTH,
        };
        (PANE_MIN_WIDTH, max)
    }

    /// Records the window's width, which bounds the pane.
    pub fn set_window_width(&mut self, width: f64) {
        if width.is_finite() && width > 0.0 {
            self.window_width = Some(width);
        }
    }

    /// Sets the pane's width from a drag: `requested` is the pointer's distance from the
    /// pane's left edge. Values outside the bounds stop at them; a value that is not a number
    /// changes nothing.
    pub fn drag_pane_to(&mut self, requested: f64) {
        if !requested.is_finite() {
            return;
        }
        let (min, max) = self.pane_bounds();
        self.pane_preferred = to_pixels(requested).clamp(min, max);
    }

    /// Widens (positive) or narrows (negative) the pane by whole keyboard steps.
    pub fn step_pane(&mut self, steps: i32) {
        let (min, max) = self.pane_bounds();
        let delta = i64::from(steps).saturating_mul(i64::from(PANE_STEP));
        let width = i64::from(self.pane_width()).saturating_add(delta);
        let width = width.clamp(i64::from(min), i64::from(max));
        // In range by the clamp above, which is within u32.
        self.pane_preferred = u32::try_from(width).unwrap_or(min);
    }

    /// Makes the pane as narrow as it may be.
    pub fn pane_to_minimum(&mut self) {
        self.pane_preferred = self.pane_bounds().0;
    }

    /// Makes the pane as wide as it may be in this window.
    pub fn pane_to_maximum(&mut self) {
        self.pane_preferred = self.pane_bounds().1;
    }

    /// The pane's width in words, for its resize handle's accessible description.
    #[must_use]
    pub fn pane_width_text(&self) -> String {
        format!("{} pixels wide", self.pane_width())
    }

    /// The number of open sessions (none until sessions exist, M3).
    #[must_use]
    pub fn sessions(&self) -> usize {
        self.sessions
    }

    /// What the status bar says about the sessions (`docs/DESIGN.md`: "No sessions",
    /// "3 sessions").
    #[must_use]
    pub fn sessions_label(&self) -> String {
        match self.sessions {
            0 => "No sessions".to_owned(),
            1 => "1 session".to_owned(),
            n => format!("{n} sessions"),
        }
    }
}

/// The window's size at first start, given the free area of the screen it opens on: the size
/// the design is drawn at, smaller on a small screen, never below the window's minimum.
#[must_use]
pub fn initial_window_size(available_width: f64, available_height: f64) -> (u32, u32) {
    let fit = |available: f64, preferred: u32, minimum: u32| {
        if available.is_finite() && available > 0.0 {
            to_pixels(available * WINDOW_DEFAULT_SCREEN_SHARE).clamp(minimum, preferred)
        } else {
            preferred
        }
    };
    (
        fit(available_width, WINDOW_DEFAULT_WIDTH, WINDOW_MIN_WIDTH),
        fit(available_height, WINDOW_DEFAULT_HEIGHT, WINDOW_MIN_HEIGHT),
    )
}

/// Rounds a length in logical pixels to whole pixels; negative and not-a-number become 0,
/// and anything past `u32::MAX` saturates.
fn to_pixels(value: f64) -> u32 {
    // `as` from f64 to u32 saturates and maps NaN to 0, which is exactly the rule above.
    value.round() as u32
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn starts_with_the_designed_pane_and_no_sessions() {
        let shell = ShellState::new(Theme::Dark, None);
        assert!(shell.pane_visible());
        assert_eq!(shell.pane_width(), PANE_DEFAULT_WIDTH);
        assert_eq!(shell.sessions(), 0);
        assert_eq!(shell.sessions_label(), "No sessions");
        assert!(shell.framed());
        assert!(shell.may_close());
    }

    #[test]
    fn the_command_line_theme_is_used() {
        assert!(ShellState::new(Theme::Light, Some(Theme::Dark)).dark());
        assert!(!ShellState::new(Theme::Dark, Some(Theme::Light)).dark());
    }

    #[test]
    fn follows_the_desktop_theme() {
        let mut shell = ShellState::new(Theme::Light, None);
        assert!(!shell.dark());
        assert!(shell.set_desktop_theme(Theme::Dark));
        assert!(shell.dark());
    }

    #[test]
    fn sessions_label_counts_in_words() {
        let mut shell = ShellState::new(Theme::Dark, None);
        shell.sessions = 1;
        assert_eq!(shell.sessions_label(), "1 session");
        shell.sessions = 3;
        assert_eq!(shell.sessions_label(), "3 sessions");
    }

    #[test]
    fn toggling_hides_and_shows_the_pane() {
        let mut shell = ShellState::new(Theme::Dark, None);
        shell.toggle_pane();
        assert!(!shell.pane_visible());
        shell.toggle_pane();
        assert!(shell.pane_visible());
    }

    #[test]
    fn the_frame_goes_away_when_maximised_or_full_screen() {
        let mut shell = ShellState::new(Theme::Dark, None);
        assert_eq!(shell.maximize_toggle(), WindowCommand::Maximize);
        assert_eq!(shell.maximize_label(), "Maximize");

        shell.set_window_state(true, false);
        assert!(!shell.framed());
        assert!(!shell.resizable());
        assert_eq!(shell.maximize_toggle(), WindowCommand::Restore);
        assert_eq!(shell.maximize_label(), "Restore");

        shell.set_window_state(false, true);
        assert!(!shell.framed());
        assert_eq!(shell.maximize_toggle(), WindowCommand::Maximize);

        shell.set_window_state(false, false);
        assert!(shell.framed());
        assert!(shell.resizable());
    }

    #[test]
    fn a_drag_is_kept_within_the_bounds() {
        let mut shell = ShellState::new(Theme::Dark, None);
        shell.set_window_width(1280.0);
        shell.drag_pane_to(300.4);
        assert_eq!(shell.pane_width(), 300);
        shell.drag_pane_to(10.0);
        assert_eq!(shell.pane_width(), PANE_MIN_WIDTH);
        shell.drag_pane_to(5000.0);
        assert_eq!(shell.pane_width(), PANE_MAX_WIDTH);
        shell.drag_pane_to(-40.0);
        assert_eq!(shell.pane_width(), PANE_MIN_WIDTH);
    }

    #[test]
    fn a_drag_that_is_not_a_number_changes_nothing() {
        let mut shell = ShellState::new(Theme::Dark, None);
        shell.drag_pane_to(f64::NAN);
        shell.drag_pane_to(f64::INFINITY);
        assert_eq!(shell.pane_width(), PANE_DEFAULT_WIDTH);
    }

    #[test]
    fn a_narrow_window_narrows_the_pane_and_a_wide_one_gives_it_back() {
        let mut shell = ShellState::new(Theme::Dark, None);
        shell.set_window_width(1280.0);
        shell.drag_pane_to(500.0);
        assert_eq!(shell.pane_width(), 500);

        shell.set_window_width(700.0);
        assert_eq!(shell.pane_bounds(), (PANE_MIN_WIDTH, 340));
        assert_eq!(shell.pane_width(), 340);

        shell.set_window_width(1280.0);
        assert_eq!(shell.pane_width(), 500, "the user's choice comes back");
    }

    #[test]
    fn a_window_below_its_minimum_keeps_the_pane_at_its_minimum() {
        let mut shell = ShellState::new(Theme::Dark, None);
        shell.set_window_width(300.0);
        assert_eq!(shell.pane_bounds(), (PANE_MIN_WIDTH, PANE_MIN_WIDTH));
        assert_eq!(shell.pane_width(), PANE_MIN_WIDTH);
    }

    #[test]
    fn bad_window_widths_are_ignored() {
        let mut shell = ShellState::new(Theme::Dark, None);
        shell.set_window_width(700.0);
        shell.set_window_width(f64::NAN);
        shell.set_window_width(0.0);
        shell.set_window_width(-5.0);
        assert_eq!(shell.pane_bounds(), (PANE_MIN_WIDTH, 340));
    }

    #[test]
    fn keyboard_steps_move_by_one_indent_and_stop_at_the_bounds() {
        let mut shell = ShellState::new(Theme::Dark, None);
        shell.set_window_width(1280.0);
        shell.step_pane(1);
        assert_eq!(shell.pane_width(), PANE_DEFAULT_WIDTH + PANE_STEP);
        shell.step_pane(-2);
        assert_eq!(shell.pane_width(), PANE_DEFAULT_WIDTH - PANE_STEP);
        shell.step_pane(i32::MIN);
        assert_eq!(shell.pane_width(), PANE_MIN_WIDTH);
        shell.step_pane(i32::MAX);
        assert_eq!(shell.pane_width(), PANE_MAX_WIDTH);
    }

    #[test]
    fn home_and_end_go_to_the_bounds() {
        let mut shell = ShellState::new(Theme::Dark, None);
        shell.set_window_width(800.0);
        shell.pane_to_maximum();
        assert_eq!(shell.pane_width(), 440);
        shell.pane_to_minimum();
        assert_eq!(shell.pane_width(), PANE_MIN_WIDTH);
        assert_eq!(shell.pane_width_text(), "200 pixels wide");
    }

    #[test]
    fn the_minimum_window_fits_the_widest_pane_it_allows() {
        let mut shell = ShellState::new(Theme::Dark, None);
        shell.set_window_width(f64::from(WINDOW_MIN_WIDTH));
        let (min, max) = shell.pane_bounds();
        assert!(min <= max);
        assert!(f64::from(WINDOW_MIN_WIDTH - max) >= f64::from(CONTENT_MIN_WIDTH));
    }

    #[test]
    fn the_first_window_is_the_designed_size_on_a_large_screen() {
        assert_eq!(initial_window_size(3840.0, 2100.0), (1280, 800));
    }

    #[test]
    fn the_first_window_fits_a_small_screen_but_not_below_the_minimum() {
        assert_eq!(initial_window_size(1024.0, 700.0), (922, 630));
        assert_eq!(
            initial_window_size(500.0, 300.0),
            (WINDOW_MIN_WIDTH, WINDOW_MIN_HEIGHT)
        );
    }

    #[test]
    fn the_first_window_ignores_an_unknown_screen() {
        assert_eq!(initial_window_size(0.0, f64::NAN), (1280, 800));
    }
}
