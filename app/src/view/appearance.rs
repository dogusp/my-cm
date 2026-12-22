//! Light or dark: which of DESIGN.md's palettes the interface draws with.
//!
//! The desktop's preference comes from the Settings portal through `my_cm_platform`
//! (ARCHITECTURE section 6), which also decides the theme when the desktop states none
//! ([`Theme::DEFAULT`]); a theme chosen on the command line overrides it.

pub use my_cm_platform::appearance::Theme;

/// Where the theme comes from, and the one in force.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Appearance {
    desktop: Theme,
    forced: Option<Theme>,
}

impl Appearance {
    /// The desktop's theme as known at start (its preference, or [`Theme::DEFAULT`] when it
    /// could not be asked), and the theme the command line forced, if any.
    #[must_use]
    pub fn new(desktop: Theme, forced: Option<Theme>) -> Self {
        Self { desktop, forced }
    }

    /// Records a change of the desktop's preference. Returns whether the theme in force changed.
    pub fn set_desktop(&mut self, desktop: Theme) -> bool {
        let before = self.theme();
        self.desktop = desktop;
        before != self.theme()
    }

    /// The theme the interface draws with.
    #[must_use]
    pub fn theme(&self) -> Theme {
        self.forced.unwrap_or(self.desktop)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn follows_the_desktop_when_nothing_is_forced() {
        let mut appearance = Appearance::new(Theme::Light, None);
        assert_eq!(appearance.theme(), Theme::Light);
        assert!(appearance.set_desktop(Theme::Dark));
        assert_eq!(appearance.theme(), Theme::Dark);
        assert!(appearance.set_desktop(Theme::Light));
        assert_eq!(appearance.theme(), Theme::Light);
    }

    #[test]
    fn a_forced_theme_wins_and_desktop_changes_do_not_move_it() {
        let mut appearance = Appearance::new(Theme::Light, Some(Theme::Dark));
        assert_eq!(appearance.theme(), Theme::Dark);
        assert!(!appearance.set_desktop(Theme::Dark));
        assert!(!appearance.set_desktop(Theme::Light));
        assert_eq!(appearance.theme(), Theme::Dark);

        let mut appearance = Appearance::new(Theme::Dark, Some(Theme::Light));
        assert_eq!(appearance.theme(), Theme::Light);
        assert!(!appearance.set_desktop(Theme::Light));
        assert_eq!(appearance.theme(), Theme::Light);
    }

    #[test]
    fn reports_no_change_when_the_preference_repeats() {
        let mut appearance = Appearance::new(Theme::Dark, None);
        assert!(!appearance.set_desktop(Theme::Dark));
        assert!(appearance.set_desktop(Theme::Light));
        assert!(!appearance.set_desktop(Theme::Light));
    }
}
