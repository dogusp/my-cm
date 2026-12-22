//! One configuration line into its keyword and arguments, exactly as OpenSSH 10.6p1 reads it:
//! the start of `process_config_line_depth` in `readconf.c`, `strdelim` and `argv_split` in
//! `misc.c`.

use crate::keywords::LineError;

const WHITESPACE: &[u8] = b" \t\r\n";

/// A line's arguments, kept in one string with their end offsets: a line of half a million
/// one-letter words costs a few bytes per word, not an allocation each.
#[derive(Clone, Default, PartialEq, Eq)]
pub(crate) struct Args {
    text: String,
    ends: Vec<u32>,
}

impl std::fmt::Debug for Args {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_list().entries(self.iter()).finish()
    }
}

impl Args {
    /// From separate arguments (tests and expanded values).
    #[cfg(test)]
    pub(crate) fn from_strs(args: &[&str]) -> Self {
        let mut out = Self::default();
        for arg in args {
            out.push(arg);
        }
        out
    }

    fn push(&mut self, arg: &str) {
        self.text.push_str(arg);
        // A line is at most `MAX_FILE_SIZE` bytes, far below `u32::MAX`.
        self.ends
            .push(u32::try_from(self.text.len()).unwrap_or(u32::MAX));
    }

    pub(crate) fn len(&self) -> usize {
        self.ends.len()
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.ends.is_empty()
    }

    pub(crate) fn get(&self, index: usize) -> Option<&str> {
        let end = usize::try_from(*self.ends.get(index)?).ok()?;
        let start = match index.checked_sub(1) {
            Some(previous) => usize::try_from(self.ends[previous]).ok()?,
            None => 0,
        };
        self.text.get(start..end)
    }

    pub(crate) fn first(&self) -> Option<&str> {
        self.get(0)
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = &str> + '_ {
        (0..self.len()).filter_map(|index| self.get(index))
    }

    pub(crate) fn to_vec(&self) -> Vec<String> {
        self.iter().map(str::to_owned).collect()
    }

    pub(crate) fn join(&self, separator: &str) -> String {
        self.iter().collect::<Vec<_>>().join(separator)
    }
}

/// A line, read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Lexed {
    /// Blank, a comment, or a line `ssh` skips (an unclosed quote in the keyword).
    Nothing,
    /// A keyword (lower case), the rest of the line after it (`str`: used whole by
    /// `ProxyCommand` and the like) and its arguments (`argv_split`).
    Line {
        keyword: String,
        rest: String,
        args: Args,
    },
    /// A line `ssh` refuses.
    Error(LineError),
}

/// Reads one line (without its newline).
pub(crate) fn lex(line: &str) -> Lexed {
    // A NUL ends the line for C string functions.
    let line = line.split('\0').next().unwrap_or_default();
    let mut buffer = line.as_bytes().to_vec();
    if buffer.is_empty() {
        return Lexed::Nothing;
    }
    // Trailing whitespace (and a form feed) is cut, never the first character.
    let mut len = buffer.len() - 1;
    while len > 0 && b" \t\r\n\x0c".contains(&buffer[len]) {
        len -= 1;
    }
    buffer.truncate(len + 1);

    let mut position = Some(0);
    let Some(mut keyword) = strdelim(&mut buffer, &mut position) else {
        return Lexed::Nothing;
    };
    if keyword.is_empty() {
        match strdelim(&mut buffer, &mut position) {
            Some(next) => keyword = next,
            None => return Lexed::Nothing,
        }
    }
    if keyword.is_empty() || keyword[0] == b'\n' || keyword[0] == b'#' {
        return Lexed::Nothing;
    }
    keyword.make_ascii_lowercase();
    let keyword = String::from_utf8_lossy(&keyword).into_owned();

    let rest = match position {
        Some(mut at) => {
            while at < buffer.len() && WHITESPACE.contains(&buffer[at]) {
                at += 1;
            }
            &buffer[at..]
        }
        None => &[][..],
    };
    if rest.is_empty() {
        return Lexed::Error(LineError::quoting("no argument after keyword", &keyword));
    }
    let rest_text = String::from_utf8_lossy(rest).into_owned();
    match argv_split(rest, true) {
        Some(args) => Lexed::Line {
            keyword,
            rest: rest_text,
            args,
        },
        None => Lexed::Error("invalid quotes".into()),
    }
}

/// `strdelim`: the next token up to whitespace, a quote or one `=`; a quoted part is taken
/// whole (its opening quote removed from the buffer, as the C code moves the rest over it).
/// `None` when the position is past the end or a quote is not closed.
fn strdelim(buffer: &mut Vec<u8>, position: &mut Option<usize>) -> Option<Vec<u8>> {
    let start = (*position)?;
    let found = buffer[start..]
        .iter()
        .position(|b| b" \t\r\n\"=".contains(b))
        .map(|offset| start + offset);
    let Some(at) = found else {
        *position = None;
        return Some(buffer[start..].to_vec());
    };
    if buffer[at] == b'"' {
        buffer.remove(at);
        let Some(close) = buffer[at..].iter().position(|&b| b == b'"') else {
            *position = None;
            return None;
        };
        let close = at + close;
        let token = buffer[start..close].to_vec();
        let mut next = close + 1;
        while next < buffer.len() && WHITESPACE.contains(&buffer[next]) {
            next += 1;
        }
        *position = Some(next);
        return Some(token);
    }
    let equals = buffer[at] == b'=';
    let token = buffer[start..at].to_vec();
    let mut next = at + 1;
    while next < buffer.len() && WHITESPACE.contains(&buffer[next]) {
        next += 1;
    }
    if next < buffer.len() && buffer[next] == b'=' && !equals {
        next += 1;
        while next < buffer.len() && WHITESPACE.contains(&buffer[next]) {
            next += 1;
        }
    }
    *position = Some(next);
    Some(token)
}

/// `argv_split`: arguments split at spaces and tabs, `"` and `'` quoting, `\\`, `\"`, `\'`
/// and (outside quotes) `\ ` escapes; a `#` starting an argument ends the line. `None` for
/// an unclosed quote.
pub(crate) fn argv_split(s: &[u8], terminate_on_comment: bool) -> Option<Args> {
    let mut args = Args::default();
    let mut i = 0;
    while i < s.len() {
        if s[i] == b' ' || s[i] == b'\t' {
            i += 1;
            continue;
        }
        if terminate_on_comment && s[i] == b'#' {
            break;
        }
        let mut quote = 0u8;
        let mut arg = Vec::new();
        while i < s.len() {
            let c = s[i];
            if c == b'\\' {
                let next = s.get(i + 1).copied();
                if matches!(next, Some(b'\'' | b'"' | b'\\')) || (quote == 0 && next == Some(b' '))
                {
                    i += 1;
                    arg.push(s[i]);
                } else {
                    arg.push(c);
                }
            } else if quote == 0 && (c == b' ' || c == b'\t') {
                break;
            } else if quote == 0 && (c == b'"' || c == b'\'') {
                quote = c;
            } else if quote != 0 && c == quote {
                quote = 0;
            } else {
                arg.push(c);
            }
            i += 1;
        }
        args.push(&String::from_utf8_lossy(&arg));
        if i >= s.len() {
            if quote != 0 {
                return None;
            }
            break;
        }
        i += 1;
    }
    Some(args)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn line(keyword: &str, rest: &str, args: &[&str]) -> Lexed {
        Lexed::Line {
            keyword: keyword.to_owned(),
            rest: rest.to_owned(),
            args: Args::from_strs(args),
        }
    }

    #[test]
    fn lines_as_readconf_reads_them() {
        assert_eq!(lex(""), Lexed::Nothing);
        assert_eq!(lex("   "), Lexed::Nothing);
        assert_eq!(lex("# Host a"), Lexed::Nothing);
        assert_eq!(lex("  #Host a"), Lexed::Nothing);
        assert_eq!(lex("Host a"), line("host", "a", &["a"]));
        assert_eq!(lex("  HOST\ta b  "), line("host", "a b", &["a", "b"]));
        assert_eq!(lex("Host=a"), line("host", "a", &["a"]));
        assert_eq!(lex("Host = a"), line("host", "a", &["a"]));
        assert_eq!(lex("Host==a"), line("host", "=a", &["=a"]));
        assert_eq!(lex("Host = = a"), line("host", "= a", &["=", "a"]));
        assert_eq!(lex("=Host a"), line("host", "a", &["a"]));
        assert_eq!(lex("\"Host\" a"), line("host", "a", &["a"]));
        assert_eq!(lex("Ho\"st\" a"), line("host", "a", &["a"]));
        assert_eq!(lex("\"Host a"), Lexed::Nothing);
        assert_eq!(lex("Host a # comment"), line("host", "a # comment", &["a"]));
        assert_eq!(lex("Host a#b"), line("host", "a#b", &["a#b"]));
        assert_eq!(
            lex("Host \"a b\" 'c d' e\\ f"),
            line("host", "\"a b\" 'c d' e\\ f", &["a b", "c d", "e f"])
        );
        assert_eq!(lex("Host \"\""), line("host", "\"\"", &[""]));
        assert_eq!(
            lex("Host"),
            Lexed::Error(LineError::quoting("no argument after keyword", "host"))
        );
        assert_eq!(
            lex("Host  "),
            Lexed::Error(LineError::quoting("no argument after keyword", "host"))
        );
        assert_eq!(lex("Host \"a"), Lexed::Error("invalid quotes".into()));
        assert_eq!(lex("Host a\0b"), line("host", "a", &["a"]));
        assert_eq!(lex("Host a\r"), line("host", "a", &["a"]));
        assert_eq!(lex("Host a\x0c"), line("host", "a", &["a"]));
    }

    #[test]
    fn escapes_as_argv_split() {
        let split = |s: &str| argv_split(s.as_bytes(), true).unwrap().to_vec();
        assert_eq!(split("a\\\"b"), ["a\"b"]);
        assert_eq!(split("\"a\\\"b\""), ["a\"b"]);
        assert_eq!(split("a\\x"), ["a\\x"]);
        assert_eq!(split("\"a\\ b\""), ["a\\ b"]);
        assert_eq!(split("a\"b c\"d"), ["ab cd"]);
        assert_eq!(split("a #b"), ["a"]);
        assert_eq!(split("\"#b\""), ["#b"]);
        assert_eq!(split("a\\"), ["a\\"]);
        assert!(argv_split(b"'a", true).is_none());
    }
}
