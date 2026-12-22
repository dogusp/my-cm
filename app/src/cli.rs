//! The command line.
//!
//! ```text
//! my-cm [--color-scheme light|dark]
//! my-cm --help | --version
//! ```
//!
//! Qt's own command-line options (`-platform`, `-style`…) are not accepted: the window looks
//! the same everywhere, and the platform is chosen by Qt from the session (`QT_QPA_PLATFORM`
//! still works for testing).

use std::ffi::OsString;

use crate::view::appearance::Theme;

/// What the user asked for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Command {
    /// Open the window.
    Run(Options),
    /// Print the usage and stop.
    Help,
    /// Print the version and stop.
    Version,
}

/// Options for running the window.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Options {
    /// Draw with this scheme instead of following the desktop.
    pub color_scheme: Option<Theme>,
}

/// A command line that cannot be run.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum CliError {
    /// An option this program does not have.
    #[error("unknown option {0:?}")]
    UnknownOption(String),
    /// An option given without the value it needs.
    #[error("{0} needs a value")]
    MissingValue(&'static str),
    /// A value the option does not accept.
    #[error("{option} accepts {accepted}, not {value:?}")]
    BadValue {
        /// The option.
        option: &'static str,
        /// What it accepts.
        accepted: &'static str,
        /// What was given.
        value: String,
    },
    /// The same option twice.
    #[error("{0} is given more than once")]
    Repeated(&'static str),
    /// An argument that is not UTF-8 text (shown with the bytes that are not replaced).
    #[error("{0:?} is not UTF-8 text")]
    NotUnicode(String),
}

/// The usage text for `--help` and after an error.
pub const USAGE: &str = "\
Usage: my-cm [--color-scheme light|dark]
       my-cm --help | --version

Options:
  --color-scheme light|dark  Draw light or dark instead of following the desktop
  --help                     Print this text
  --version                  Print the version
";

const COLOR_SCHEME: &str = "--color-scheme";

/// Reads the arguments that follow the program's name.
///
/// # Errors
///
/// [`CliError`] for an argument that is not UTF-8, an unknown option, a missing or wrong
/// value, or a repeated option.
pub fn parse<I, S>(args: I) -> Result<Command, CliError>
where
    I: IntoIterator<Item = S>,
    S: Into<OsString>,
{
    let mut options = Options::default();
    let mut args = args.into_iter().map(|arg| {
        arg.into()
            .into_string()
            .map_err(|arg| CliError::NotUnicode(arg.to_string_lossy().into_owned()))
    });
    while let Some(arg) = args.next() {
        let arg = arg?;
        let (name, inline) = match arg.split_once('=') {
            Some((name, value)) if name.starts_with("--") => {
                (name.to_owned(), Some(value.to_owned()))
            }
            _ => (arg.clone(), None),
        };
        match name.as_str() {
            "--help" | "-h" if inline.is_none() => return Ok(Command::Help),
            "--version" if inline.is_none() => return Ok(Command::Version),
            COLOR_SCHEME => {
                let value = match inline {
                    Some(value) => value,
                    None => args.next().ok_or(CliError::MissingValue(COLOR_SCHEME))??,
                };
                if options.color_scheme.is_some() {
                    return Err(CliError::Repeated(COLOR_SCHEME));
                }
                options.color_scheme = Some(match value.as_str() {
                    "light" => Theme::Light,
                    "dark" => Theme::Dark,
                    _ => {
                        return Err(CliError::BadValue {
                            option: COLOR_SCHEME,
                            accepted: "light or dark",
                            value,
                        });
                    }
                });
            }
            _ => return Err(CliError::UnknownOption(arg)),
        }
    }
    Ok(Command::Run(options))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(scheme: Option<Theme>) -> Result<Command, CliError> {
        Ok(Command::Run(Options {
            color_scheme: scheme,
        }))
    }

    #[test]
    fn no_arguments_follow_the_desktop() {
        assert_eq!(parse(Vec::<String>::new()), run(None));
    }

    #[test]
    fn color_scheme_in_both_spellings() {
        assert_eq!(parse(["--color-scheme", "dark"]), run(Some(Theme::Dark)));
        assert_eq!(parse(["--color-scheme=light"]), run(Some(Theme::Light)));
    }

    #[test]
    fn help_and_version() {
        assert_eq!(parse(["--help"]), Ok(Command::Help));
        assert_eq!(parse(["-h"]), Ok(Command::Help));
        assert_eq!(parse(["--version"]), Ok(Command::Version));
        assert_eq!(
            parse(["--version=1"]),
            Err(CliError::UnknownOption("--version=1".to_owned()))
        );
    }

    #[test]
    fn wrong_values_are_refused() {
        assert_eq!(
            parse(["--color-scheme"]),
            Err(CliError::MissingValue(COLOR_SCHEME))
        );
        assert_eq!(
            parse(["--color-scheme", "Dark"]),
            Err(CliError::BadValue {
                option: COLOR_SCHEME,
                accepted: "light or dark",
                value: "Dark".to_owned()
            })
        );
        assert_eq!(
            parse(["--color-scheme=dark", "--color-scheme=light"]),
            Err(CliError::Repeated(COLOR_SCHEME))
        );
    }

    #[test]
    fn unknown_options_and_qt_options_are_refused() {
        assert_eq!(
            parse(["-platform", "xcb"]),
            Err(CliError::UnknownOption("-platform".to_owned()))
        );
        assert_eq!(
            parse(["ssh://host"]),
            Err(CliError::UnknownOption("ssh://host".to_owned()))
        );
    }

    #[test]
    fn errors_read_as_sentences() {
        assert_eq!(
            CliError::BadValue {
                option: COLOR_SCHEME,
                accepted: "light or dark",
                value: "blue".to_owned()
            }
            .to_string(),
            "--color-scheme accepts light or dark, not \"blue\""
        );
    }

    #[test]
    fn arguments_that_are_not_utf8_are_refused_not_a_panic() {
        use std::os::unix::ffi::OsStringExt;
        let bad = OsString::from_vec(vec![b'-', b'-', 0xff, b'x']);
        assert_eq!(
            parse([bad.clone()]),
            Err(CliError::NotUnicode("--\u{fffd}x".to_owned()))
        );
        assert_eq!(
            parse([OsString::from("--color-scheme"), bad]),
            Err(CliError::NotUnicode("--\u{fffd}x".to_owned()))
        );
    }
}
