//! `~`, `%` token and `${VAR}` expansion as OpenSSH 10.6p1 does it (`tilde_expand` and
//! `vdollar_percent_expand` in `misc.c`; the tokens of `ssh_config(5)` "TOKENS").

use crate::ConfigError;

/// The values the tokens stand for, for one connection (`struct ssh_conn_info` in `ssh.c`).
#[derive(Debug, Clone, Default)]
pub(crate) struct Tokens {
    /// `%L`: the local host name up to its first dot.
    pub(crate) short_host: String,
    /// `%l`: the local host name.
    pub(crate) this_host: String,
    /// `%i`: the local user id.
    pub(crate) uid: String,
    /// `%k`: the host key alias, else the host as given.
    pub(crate) key_alias: String,
    /// `%n`: the host as given.
    pub(crate) host_arg: String,
    /// `%p`: the port.
    pub(crate) port: String,
    /// `%d`: the local home directory.
    pub(crate) home: String,
    /// `%h`: the remote host name (after `HostName`).
    pub(crate) remote_host: String,
    /// `%u`: the local user name.
    pub(crate) local_user: String,
    /// `%j`: the last ProxyJump hop's host, or empty.
    pub(crate) jump_host: String,
    /// `%C`: the connection hash; empty until the user is known.
    pub(crate) hash: String,
    /// `%r`: the remote user; empty until known.
    pub(crate) remote_user: String,
}

/// Which tokens a keyword accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TokenSet {
    /// `HostName`: `%%` and `%h` (the host as given).
    HostName,
    /// `User`: the common set without `%r` and `%C`, plus `${VAR}`.
    User,
    /// `IdentityFile`, `CertificateFile`, `UserKnownHostsFile`, `Include` and the like:
    /// `%%`, `%C`, `%d`, `%h`, `%i`, `%j`, `%k`, `%L`, `%l`, `%n`, `%p`, `%r`, `%u`, plus
    /// `${VAR}`.
    Files,
    /// `Match exec`: the same tokens without `${VAR}` (`percent_expand`).
    Command,
}

/// Looks up an environment variable for `${VAR}`.
pub(crate) type Environment<'a> = &'a dyn Fn(&str) -> Option<String>;

/// Expands `%` tokens (and `${VAR}` where the keyword allows it) in `text`.
pub(crate) fn expand(
    text: &str,
    set: TokenSet,
    tokens: &Tokens,
    environment: Environment<'_>,
) -> Result<String, ConfigError> {
    let dollar = matches!(set, TokenSet::User | TokenSet::Files);
    let mut out = String::with_capacity(text.len());
    let mut chars = text.char_indices().peekable();
    while let Some((index, c)) = chars.next() {
        if dollar && c == '$' && text[index + 1..].starts_with('{') {
            let rest = &text[index + 2..];
            let end = rest.find('}').ok_or_else(|| ConfigError::Expansion {
                text: Some(crate::excerpt(text)),
                reason: "a ${ is not closed".to_owned(),
            })?;
            let name = &rest[..end];
            if name.is_empty() {
                return Err(ConfigError::Expansion {
                    text: Some(crate::excerpt(text)),
                    reason: "an empty ${} variable".to_owned(),
                });
            }
            let value = environment(name).ok_or_else(|| ConfigError::Expansion {
                text: Some(crate::excerpt(text)),
                reason: "a variable is not set".to_owned(),
            })?;
            out.push_str(&value);
            // Skip `{`, the name and `}`.
            let skip_to = index + 2 + end + 1;
            while chars.peek().is_some_and(|&(i, _)| i < skip_to) {
                chars.next();
            }
            continue;
        }
        if c != '%' {
            out.push(c);
            continue;
        }
        let Some((_, key)) = chars.next() else {
            return Err(ConfigError::Expansion {
                text: Some(crate::excerpt(text)),
                reason: "a % at the end".to_owned(),
            });
        };
        let value = match (set, key) {
            (_, '%') => "%",
            (_, 'h') => &tokens.remote_host,
            (TokenSet::HostName, _) => return Err(unknown_token(text)),
            (_, 'L') => &tokens.short_host,
            (_, 'i') => &tokens.uid,
            (_, 'k') => &tokens.key_alias,
            (_, 'l') => &tokens.this_host,
            (_, 'n') => &tokens.host_arg,
            (_, 'p') => &tokens.port,
            (_, 'd') => &tokens.home,
            (_, 'u') => &tokens.local_user,
            (_, 'j') => &tokens.jump_host,
            (TokenSet::Files | TokenSet::Command, 'C') => &tokens.hash,
            (TokenSet::Files | TokenSet::Command, 'r') => &tokens.remote_user,
            _ => return Err(unknown_token(text)),
        };
        out.push_str(value);
    }
    Ok(out)
}

fn unknown_token(text: &str) -> ConfigError {
    ConfigError::Expansion {
        text: Some(crate::excerpt(text)),
        reason: "a token is not allowed here".to_owned(),
    }
}

/// `tilde_expand`: `~` and `~/path` against the home directory. `~user` is refused: looking up
/// other users' homes is not something a connection manager needs, and OpenSSH would fail too
/// for a user that does not exist.
pub(crate) fn tilde(path: &str, home: &str) -> Result<String, ConfigError> {
    let Some(rest) = path.strip_prefix('~') else {
        return Ok(path.to_owned());
    };
    let rest = if rest.is_empty() {
        ""
    } else if let Some(after) = rest.strip_prefix('/') {
        after.trim_start_matches('/')
    } else {
        return Err(ConfigError::Expansion {
            text: Some(crate::excerpt(path)),
            reason: "~user paths are not supported".to_owned(),
        });
    };
    let slash = if home.ends_with('/') { "" } else { "/" };
    Ok(format!("{home}{slash}{rest}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tokens() -> Tokens {
        Tokens {
            short_host: "desk".into(),
            this_host: "desk.example.org".into(),
            uid: "1000".into(),
            key_alias: "alias".into(),
            host_arg: "Web".into(),
            port: "2222".into(),
            home: "/home/alice".into(),
            remote_host: "web.example.org".into(),
            local_user: "alice".into(),
            jump_host: "bastion".into(),
            hash: "c0ffee".into(),
            remote_user: "deploy".into(),
        }
    }

    fn env(name: &str) -> Option<String> {
        (name == "KEYS").then(|| "/keys".to_owned())
    }

    #[test]
    fn every_file_token() {
        let out = expand(
            "%%/%C/%d/%h/%i/%j/%k/%L/%l/%n/%p/%r/%u/${KEYS}",
            TokenSet::Files,
            &tokens(),
            &env,
        )
        .unwrap();
        assert_eq!(
            out,
            "%/c0ffee//home/alice/web.example.org/1000/bastion/alias/desk/desk.example.org/Web/2222/deploy/alice//keys"
        );
    }

    #[test]
    fn token_sets_are_enforced() {
        assert_eq!(
            expand("%h.%%", TokenSet::HostName, &tokens(), &env).unwrap(),
            "web.example.org.%"
        );
        assert!(expand("%p", TokenSet::HostName, &tokens(), &env).is_err());
        // HostName takes no ${}: it stays as written.
        assert_eq!(
            expand("${KEYS}", TokenSet::HostName, &tokens(), &env).unwrap(),
            "${KEYS}"
        );
        assert!(expand("%r", TokenSet::User, &tokens(), &env).is_err());
        assert!(expand("%C", TokenSet::User, &tokens(), &env).is_err());
        assert!(expand("%x", TokenSet::Files, &tokens(), &env).is_err());
        assert!(expand("trailing %", TokenSet::Files, &tokens(), &env).is_err());
        assert!(expand("${NOPE}", TokenSet::Files, &tokens(), &env).is_err());
        assert!(expand("${}", TokenSet::Files, &tokens(), &env).is_err());
        assert!(expand("${KEYS", TokenSet::Files, &tokens(), &env).is_err());
        assert_eq!(
            expand("$HOME and $", TokenSet::Files, &tokens(), &env).unwrap(),
            "$HOME and $"
        );
    }

    #[test]
    fn tildes() {
        assert_eq!(tilde("~", "/home/a").unwrap(), "/home/a/");
        assert_eq!(tilde("~/", "/home/a").unwrap(), "/home/a/");
        assert_eq!(tilde("~//x", "/home/a/").unwrap(), "/home/a/x");
        assert_eq!(tilde("/abs/~", "/home/a").unwrap(), "/abs/~");
        assert!(tilde("~bob/x", "/home/a").is_err());
    }
}
