//! Every keyword of OpenSSH 10.6p1's client configuration (the `keywords[]` table of
//! `readconf.c`), each read and checked as `process_config_line_depth` reads it.
//!
//! What this crate carries ([`crate::ResolvedHost`]) is kept typed; every other keyword is
//! checked the same way and remembered only as "set", for [`crate::NOT_CARRIED`]. Two checks
//! are lighter than `ssh`'s, on purpose, because their answer depends on how the client was
//! built: algorithm names (`Ciphers`, `KexAlgorithms`…) are checked as comma lists, not
//! against the build's algorithm table, and forwarding specifications are checked for their
//! arguments, not parsed. A keyword `ssh` does not know is not an error here (distributions
//! add their own, such as Fedora's `GSSAPIKexAlgorithms`): it is reported in
//! [`crate::ResolvedHost::unsupported`] instead.

use crate::files::FileProvider;
use crate::jump;
use crate::lexer::Args;

/// The most `IdentityFile`s and `CertificateFile`s (`SSH_MAX_IDENTITY_FILES`,
/// `SSH_MAX_CERTIFICATE_FILES`).
pub(crate) const MAX_KEY_FILES: usize = 100;
/// The most known-hosts files (`SSH_MAX_HOSTS_FILES`).
pub(crate) const MAX_HOSTS_FILES: usize = 32;

/// One line, read and checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Directive {
    /// `Host` and its patterns.
    Host(Args),
    /// `Match` and its arguments, evaluated when the line is reached.
    Match(Args),
    /// `Include` and its arguments.
    Include(Args),
    /// A keyword with its value (`keyword` is the table's name, aliases resolved).
    Set { keyword: &'static str, value: Value },
    /// A keyword `ssh` reads and ignores (`Protocol`, deprecated ones).
    Ignored,
    /// A keyword `ssh` knows but does not support (`KerberosAuthentication`…).
    Unsupported(&'static str),
    /// A keyword `ssh` does not know.
    Unknown(String),
    /// A line `ssh` refuses.
    Error(LineError),
}

/// Why a line is refused: a message that quotes nothing from the line, and the value it
/// refers to, kept apart so an error from a file the user did not write can leave it out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LineError {
    pub(crate) message: String,
    pub(crate) value: Option<String>,
}

impl LineError {
    /// A message about `value`.
    pub(crate) fn quoting(message: impl Into<String>, value: &str) -> Self {
        Self {
            message: message.into(),
            value: Some(crate::excerpt(value)),
        }
    }
}

impl From<String> for LineError {
    fn from(message: String) -> Self {
        Self {
            message,
            value: None,
        }
    }
}

impl From<&str> for LineError {
    fn from(message: &str) -> Self {
        message.to_owned().into()
    }
}

/// A value as `ssh` keeps it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Value {
    /// One string (first one wins).
    Text(String),
    /// A list (`UserKnownHostsFile` and the like; first line wins).
    List(Args),
    /// A port.
    Port(u16),
    /// `ProxyJump`: `None` for `none`, else the value with its hops checked.
    Jump(Option<String>),
    /// Checked, not carried.
    Other,
}

#[derive(Debug, Clone, Copy)]
enum Kind {
    Ignore,
    Unsupported,
    Host,
    Match,
    Include,
    Flag,
    Multi(&'static [&'static str]),
    Time,
    Int,
    Text,
    Command,
    Port,
    Algorithms,
    LogLevel,
    LogFacility,
    LogVerbose,
    KeyFile,
    HostsFiles,
    Forward { remote: bool, dynamic: bool },
    PermitRemoteOpen,
    EscapeChar,
    SendEnv,
    SetEnv,
    ControlPersist,
    TunnelDevice,
    IpQos,
    RekeyLimit,
    AddKeysToAgent,
    IdentityAgent,
    ForwardAgent,
    CanonicalDomains,
    PermittedCnames,
    StreamLocalBindMask,
    RevokedHostKeys,
    FingerprintHash,
    ObscureKeystrokeTiming,
    ChannelTimeout,
    VersionAddendum,
    RefuseConnection,
    ProxyJump,
}

const FLAG: &[&str] = &["true", "false", "yes", "no"];
const YES_NO_ASK: &[&str] = &["true", "false", "yes", "no", "ask"];
const STRICT: &[&str] = &["true", "false", "yes", "no", "ask", "off", "accept-new"];
const ADDRESS_FAMILY: &[&str] = &["inet", "inet6", "any"];
const CONTROL_MASTER: &[&str] = &["true", "yes", "false", "no", "auto", "ask", "autoask"];
const TUNNEL: &[&str] = &["ethernet", "point-to-point", "true", "yes", "false", "no"];
const REQUEST_TTY: &[&str] = &["true", "yes", "false", "no", "force", "auto"];
const SESSION_TYPE: &[&str] = &["none", "subsystem", "default"];
const CANONICALIZE: &[&str] = &["true", "false", "yes", "no", "always"];
const PUBKEY_AUTH: &[&str] = &["true", "false", "yes", "no", "unbound", "host-bound"];
const COMPRESSION: &[&str] = &["yes", "no"];
const KEEPALIVES: &[&str] = &["true", "false", "yes", "no", "transport", "all"];
const WEAK_CRYPTO: &[&str] = &["true", "false", "yes", "no", "no-pq-kex"];

/// The table: a keyword (lower case) to its name in the table (aliases resolved) and kind.
fn lookup(keyword: &str) -> Option<(&'static str, Kind)> {
    use Kind::*;
    let found = match keyword {
        "protocol" => ("protocol", Ignore),
        "cipher"
        | "fallbacktorsh"
        | "globalknownhostsfile2"
        | "rhostsauthentication"
        | "userknownhostsfile2"
        | "useroaming"
        | "usersh"
        | "useprivilegedport" => ("deprecated", Ignore),
        "afstokenpassing" => ("afstokenpassing", Unsupported),
        "kerberosauthentication" => ("kerberosauthentication", Unsupported),
        "kerberostgtpassing" => ("kerberostgtpassing", Unsupported),
        "rsaauthentication" => ("rsaauthentication", Unsupported),
        "rhostsrsaauthentication" => ("rhostsrsaauthentication", Unsupported),
        "compressionlevel" => ("compressionlevel", Unsupported),
        "gssapiauthentication" => ("gssapiauthentication", Flag),
        "gssapidelegatecredentials" => ("gssapidelegatecredentials", Flag),
        "pkcs11provider" | "smartcarddevice" => ("pkcs11provider", Text),
        "forwardagent" => ("forwardagent", ForwardAgent),
        "forwardx11" => ("forwardx11", Flag),
        "forwardx11trusted" => ("forwardx11trusted", Flag),
        "forwardx11timeout" => ("forwardx11timeout", Time),
        "exitonforwardfailure" => ("exitonforwardfailure", Flag),
        "xauthlocation" => ("xauthlocation", Text),
        "gatewayports" => ("gatewayports", Flag),
        "passwordauthentication" => ("passwordauthentication", Flag),
        "kbdinteractiveauthentication"
        | "challengeresponseauthentication"
        | "skeyauthentication"
        | "tisauthentication" => ("kbdinteractiveauthentication", Flag),
        "kbdinteractivedevices" => ("kbdinteractivedevices", Text),
        "pubkeyauthentication" | "dsaauthentication" => {
            ("pubkeyauthentication", Multi(PUBKEY_AUTH))
        }
        "hostbasedauthentication" => ("hostbasedauthentication", Flag),
        "identityfile" | "identityfile2" => ("identityfile", KeyFile),
        "identitiesonly" => ("identitiesonly", Flag),
        "certificatefile" => ("certificatefile", KeyFile),
        "addkeystoagent" => ("addkeystoagent", AddKeysToAgent),
        "identityagent" => ("identityagent", IdentityAgent),
        "hostname" => ("hostname", Text),
        "hostkeyalias" => ("hostkeyalias", Text),
        "proxycommand" => ("proxycommand", Command),
        "port" => ("port", Port),
        "ciphers" => ("ciphers", Algorithms),
        "macs" => ("macs", Algorithms),
        "remoteforward" => (
            "remoteforward",
            Forward {
                remote: true,
                dynamic: false,
            },
        ),
        "localforward" => (
            "localforward",
            Forward {
                remote: false,
                dynamic: false,
            },
        ),
        "permitremoteopen" => ("permitremoteopen", PermitRemoteOpen),
        "user" => ("user", Text),
        "host" => ("host", Host),
        "match" => ("match", Match),
        "tag" => ("tag", Text),
        "escapechar" => ("escapechar", EscapeChar),
        "globalknownhostsfile" => ("globalknownhostsfile", HostsFiles),
        "userknownhostsfile" => ("userknownhostsfile", HostsFiles),
        "connectionattempts" => ("connectionattempts", Int),
        "batchmode" => ("batchmode", Flag),
        "checkhostip" => ("checkhostip", Flag),
        "stricthostkeychecking" => ("stricthostkeychecking", Multi(STRICT)),
        "compression" => ("compression", Multi(COMPRESSION)),
        "tcpkeepalive" | "keepalive" => ("tcpkeepalive", Multi(KEEPALIVES)),
        "numberofpasswordprompts" => ("numberofpasswordprompts", Int),
        "syslogfacility" => ("syslogfacility", LogFacility),
        "loglevel" => ("loglevel", LogLevel),
        "logverbose" => ("logverbose", LogVerbose),
        "dynamicforward" => (
            "dynamicforward",
            Forward {
                remote: false,
                dynamic: true,
            },
        ),
        "preferredauthentications" => ("preferredauthentications", Text),
        "hostkeyalgorithms" => ("hostkeyalgorithms", Algorithms),
        "casignaturealgorithms" => ("casignaturealgorithms", Algorithms),
        "bindaddress" => ("bindaddress", Text),
        "bindinterface" => ("bindinterface", Text),
        "clearallforwardings" => ("clearallforwardings", Flag),
        "enablesshkeysign" => ("enablesshkeysign", Flag),
        "verifyhostkeydns" => ("verifyhostkeydns", Multi(YES_NO_ASK)),
        "nohostauthenticationforlocalhost" => ("nohostauthenticationforlocalhost", Flag),
        "rekeylimit" => ("rekeylimit", RekeyLimit),
        "connecttimeout" => ("connecttimeout", Time),
        "addressfamily" => ("addressfamily", Multi(ADDRESS_FAMILY)),
        "serveraliveinterval" => ("serveraliveinterval", Time),
        "serveralivecountmax" => ("serveralivecountmax", Int),
        "sendenv" => ("sendenv", SendEnv),
        "setenv" => ("setenv", SetEnv),
        "controlpath" => ("controlpath", Text),
        "controlmaster" => ("controlmaster", Multi(CONTROL_MASTER)),
        "controlpersist" => ("controlpersist", ControlPersist),
        "hashknownhosts" => ("hashknownhosts", Flag),
        "include" => ("include", Include),
        "tunnel" => ("tunnel", Multi(TUNNEL)),
        "tunneldevice" => ("tunneldevice", TunnelDevice),
        "localcommand" => ("localcommand", Command),
        "permitlocalcommand" => ("permitlocalcommand", Flag),
        "remotecommand" => ("remotecommand", Command),
        "visualhostkey" => ("visualhostkey", Flag),
        "kexalgorithms" => ("kexalgorithms", Algorithms),
        "ipqos" => ("ipqos", IpQos),
        "requesttty" => ("requesttty", Multi(REQUEST_TTY)),
        "sessiontype" => ("sessiontype", Multi(SESSION_TYPE)),
        "stdinnull" => ("stdinnull", Flag),
        "forkafterauthentication" => ("forkafterauthentication", Flag),
        "proxyusefdpass" => ("proxyusefdpass", Flag),
        "canonicaldomains" => ("canonicaldomains", CanonicalDomains),
        "canonicalizefallbacklocal" => ("canonicalizefallbacklocal", Flag),
        "canonicalizehostname" => ("canonicalizehostname", Multi(CANONICALIZE)),
        "canonicalizemaxdots" => ("canonicalizemaxdots", Int),
        "canonicalizepermittedcnames" => ("canonicalizepermittedcnames", PermittedCnames),
        "streamlocalbindmask" => ("streamlocalbindmask", StreamLocalBindMask),
        "streamlocalbindunlink" => ("streamlocalbindunlink", Flag),
        "revokedhostkeys" => ("revokedhostkeys", RevokedHostKeys),
        "fingerprinthash" => ("fingerprinthash", FingerprintHash),
        "updatehostkeys" => ("updatehostkeys", Multi(YES_NO_ASK)),
        "hostbasedacceptedalgorithms" | "hostbasedkeytypes" => {
            ("hostbasedacceptedalgorithms", Algorithms)
        }
        "pubkeyacceptedalgorithms" | "pubkeyacceptedkeytypes" => {
            ("pubkeyacceptedalgorithms", Algorithms)
        }
        "ignoreunknown" => ("ignoreunknown", Text),
        "proxyjump" => ("proxyjump", ProxyJump),
        "securitykeyprovider" => ("securitykeyprovider", Text),
        "knownhostscommand" => ("knownhostscommand", Command),
        "requiredrsasize" => ("requiredrsasize", Int),
        "enableescapecommandline" => ("enableescapecommandline", Flag),
        "obscurekeystroketiming" => ("obscurekeystroketiming", ObscureKeystrokeTiming),
        "channeltimeout" => ("channeltimeout", ChannelTimeout),
        "versionaddendum" => ("versionaddendum", VersionAddendum),
        "refuseconnection" => ("refuseconnection", RefuseConnection),
        "warnweakcrypto" => ("warnweakcrypto", Multi(WEAK_CRYPTO)),
        _ => return None,
    };
    Some(found)
}

/// The table's name for a keyword OpenSSH 10.6 knows (lower case), aliases resolved.
#[cfg(test)]
pub(crate) fn canonical(keyword: &str) -> Option<&'static str> {
    lookup(keyword).map(|(name, _)| name)
}

/// Reads one line's keyword and arguments as `ssh` does. `rest` is the line after the
/// keyword (for `ProxyCommand` and the like, used whole).
pub(crate) fn directive(
    keyword: &str,
    rest: &str,
    args: Args,
    files: &dyn FileProvider,
) -> Directive {
    let Some((name, kind)) = lookup(keyword) else {
        return Directive::Unknown(keyword.to_owned());
    };
    match read(name, kind, rest, &args, files) {
        Ok(directive) => directive,
        Err(reason) => Directive::Error(reason),
    }
}

/// The value of a one-argument keyword, refusing extra arguments.
fn single<'a>(args: &'a Args, keyword: &str) -> Result<&'a str, LineError> {
    let Some(first) = args.first() else {
        return Err(LineError::from("missing argument".to_owned()));
    };
    if args.len() > 1 {
        return Err(LineError::from(format!(
            "keyword {keyword} extra arguments at end of line"
        )));
    }
    Ok(first)
}

fn non_empty_single<'a>(args: &'a Args, keyword: &str) -> Result<&'a str, LineError> {
    let value = single(args, keyword)?;
    if value.is_empty() {
        return Err(LineError::from("missing argument".to_owned()));
    }
    Ok(value)
}

fn set(keyword: &'static str, value: Value) -> Result<Directive, LineError> {
    Ok(Directive::Set { keyword, value })
}

fn other(keyword: &'static str) -> Result<Directive, LineError> {
    set(keyword, Value::Other)
}

/// A list where `none` may only stand alone, and no item is empty.
fn list_with_none(args: &Args, keyword: &str, allow_empty: bool) -> Result<(), LineError> {
    if args.is_empty() {
        return Err(LineError::from(format!("no {keyword} specified")));
    }
    for (index, arg) in args.iter().enumerate() {
        if arg.is_empty() && !allow_empty {
            return Err(LineError::from(format!("keyword {keyword} empty argument")));
        }
        if arg.eq_ignore_ascii_case("none") && (index > 0 || args.len() > 1) {
            return Err(LineError::from(format!(
                "keyword {keyword} \"none\" argument must appear alone."
            )));
        }
    }
    Ok(())
}

#[allow(
    clippy::too_many_lines,
    reason = "one arm per kind of keyword, in the order of readconf.c"
)]
fn read(
    name: &'static str,
    kind: Kind,
    rest: &str,
    args: &Args,
    files: &dyn FileProvider,
) -> Result<Directive, LineError> {
    match kind {
        Kind::Ignore => Ok(Directive::Ignored),
        Kind::Unsupported => Ok(Directive::Unsupported(name)),
        // An empty pattern is an error only when `ssh` reaches it, which depends on the
        // host: checked when the line is evaluated.
        Kind::Host => Ok(Directive::Host(args.clone())),
        Kind::Match => Ok(Directive::Match(args.clone())),
        Kind::Include => Ok(Directive::Include(args.clone())),
        Kind::Flag => multistate(name, args, FLAG),
        Kind::Multi(table) => multistate(name, args, table),
        Kind::Time => {
            let value = non_empty_single(args, name)?;
            if value != "none" && convtime(value).is_none() {
                return Err(LineError::from("invalid time value.".to_owned()));
            }
            other(name)
        }
        Kind::Int => {
            let value = single(args, name)?;
            strtonum(value, 0, i64::from(i32::MAX))
                .ok_or_else(|| LineError::quoting("integer value is invalid", value))?;
            other(name)
        }
        Kind::Text => {
            let value = non_empty_single(args, name)?;
            set(name, Value::Text(value.to_owned()))
        }
        Kind::Command => {
            let value = rest.trim_start_matches([' ', '\t', '\r', '\n', '=']);
            set(name, Value::Text(value.to_owned()))
        }
        Kind::Port => {
            let value = non_empty_single(args, name)?;
            match a2port(value, files) {
                Some(port) if port > 0 => set(name, Value::Port(port)),
                _ => Err(LineError::quoting("Bad port", value)),
            }
        }
        Kind::Algorithms => {
            let value = non_empty_single(args, name)?;
            let names = value.strip_prefix(['+', '-', '^']).unwrap_or(value);
            if names.split(',').any(str::is_empty) {
                return Err(LineError::quoting("Bad algorithm list", value));
            }
            set(name, Value::Text(value.to_owned()))
        }
        Kind::LogLevel => {
            let value = single(args, name)?;
            const LEVELS: &[&str] = &[
                "QUIET", "FATAL", "ERROR", "INFO", "VERBOSE", "DEBUG", "DEBUG1", "DEBUG2", "DEBUG3",
            ];
            if !LEVELS.iter().any(|level| level.eq_ignore_ascii_case(value)) {
                return Err(LineError::quoting("unsupported log level", value));
            }
            other(name)
        }
        Kind::LogFacility => {
            let value = single(args, name)?;
            const FACILITIES: &[&str] = &[
                "DAEMON", "USER", "AUTH", "AUTHPRIV", "LOCAL0", "LOCAL1", "LOCAL2", "LOCAL3",
                "LOCAL4", "LOCAL5", "LOCAL6", "LOCAL7",
            ];
            if !FACILITIES
                .iter()
                .any(|facility| facility.eq_ignore_ascii_case(value))
            {
                return Err(LineError::quoting("unsupported log facility", value));
            }
            other(name)
        }
        Kind::LogVerbose => {
            for (index, arg) in args.iter().enumerate() {
                if arg.is_empty() {
                    return Err(LineError::from(format!("keyword {name} empty argument")));
                }
                if arg.eq_ignore_ascii_case("none") && (index > 0 || args.len() > 1) {
                    return Err(LineError::from(format!(
                        "keyword {name} \"none\" argument must appear alone."
                    )));
                }
            }
            other(name)
        }
        Kind::KeyFile => {
            let value = non_empty_single(args, name)?;
            set(name, Value::Text(value.to_owned()))
        }
        Kind::HostsFiles => {
            list_with_none(args, name, false)?;
            set(name, Value::List(args.clone()))
        }
        Kind::Forward { remote, dynamic } => {
            let first = args.first().filter(|arg| !arg.is_empty());
            if first.is_none() {
                return Err(LineError::from("missing argument".to_owned()));
            }
            let wanted = if dynamic {
                1
            } else if remote {
                args.len().clamp(1, 2)
            } else {
                2
            };
            if !dynamic && !remote && args.get(1).is_none_or(str::is_empty) {
                return Err(LineError::from("Missing target argument.".to_owned()));
            }
            if args.len() > wanted {
                return Err(LineError::from(format!(
                    "keyword {name} extra arguments at end of line"
                )));
            }
            other(name)
        }
        Kind::PermitRemoteOpen => {
            if args.is_empty() {
                return Err(LineError::from(format!("missing {name} specification")));
            }
            for (index, arg) in args.iter().enumerate() {
                let alone = arg.eq_ignore_ascii_case("none") || arg.eq_ignore_ascii_case("any");
                if alone && (index > 0 || args.len() > 1) {
                    return Err(LineError::from(format!(
                        "keyword {name} \"{arg}\" argument must appear alone."
                    )));
                }
                if !alone {
                    let (_, port) = arg
                        .rsplit_once(':')
                        .ok_or_else(|| format!("missing host in {name}"))?;
                    if port != "*" && a2port(port, files).is_none_or(|port| port == 0) {
                        return Err(LineError::from(format!("bad port number in {name}")));
                    }
                }
            }
            other(name)
        }
        Kind::EscapeChar => {
            let value = non_empty_single(args, name)?;
            let bytes = value.as_bytes();
            let valid = value == "none"
                || bytes.len() == 1
                || (bytes.len() == 2 && bytes[0] == b'^' && (64..128).contains(&bytes[1]));
            if !valid {
                return Err(LineError::from("Bad escape character.".to_owned()));
            }
            other(name)
        }
        Kind::SendEnv => {
            if args.is_empty() {
                return Err(LineError::from(format!("no {name} specified")));
            }
            if args.iter().any(|arg| arg.is_empty() || arg.contains('=')) {
                return Err(LineError::from("Invalid environment name.".to_owned()));
            }
            other(name)
        }
        Kind::SetEnv => {
            if args.is_empty() {
                return Err(LineError::from(format!("no {name} specified")));
            }
            if args.iter().any(|arg| !arg.contains('=')) {
                return Err(LineError::from("Invalid SetEnv.".to_owned()));
            }
            other(name)
        }
        Kind::ControlPersist => {
            let value = non_empty_single(args, name)?;
            if !matches!(value, "no" | "false" | "yes" | "true") && convtime(value).is_none() {
                return Err(LineError::from("Bad ControlPersist argument.".to_owned()));
            }
            other(name)
        }
        Kind::TunnelDevice => {
            let value = non_empty_single(args, name)?;
            let device = |part: &str| {
                part.eq_ignore_ascii_case("any") || strtonum(part, 0, 0x7fff_fffd).is_some()
            };
            let valid = match value.split_once(':') {
                Some((local, remote)) => device(local) && device(remote),
                None => device(value),
            };
            if !valid {
                return Err(LineError::from("Bad tun device.".to_owned()));
            }
            other(name)
        }
        Kind::IpQos => {
            const NAMES: &[&str] = &[
                "none",
                "af11",
                "af12",
                "af13",
                "af21",
                "af22",
                "af23",
                "af31",
                "af32",
                "af33",
                "af41",
                "af42",
                "af43",
                "cs0",
                "cs1",
                "cs2",
                "cs3",
                "cs4",
                "cs5",
                "cs6",
                "cs7",
                "ef",
                "le",
                "va",
                "lowdelay",
                "throughput",
                "reliability",
            ];
            let valid = |value: &str| {
                NAMES.iter().any(|name| name.eq_ignore_ascii_case(value))
                    || strtonum(value, 0, 255).is_some()
            };
            if args.is_empty() || args.len() > 2 || !args.iter().all(valid) {
                return Err(LineError::quoting("Bad IPQoS value", &args.join(" ")));
            }
            other(name)
        }
        Kind::RekeyLimit => {
            let Some(limit) = args.first().filter(|arg| !arg.is_empty()) else {
                return Err(LineError::from("Missing argument.".to_owned()));
            };
            if limit != "default" {
                let value =
                    scan_scaled(limit).ok_or_else(|| LineError::quoting("Bad number", limit))?;
                if value != 0 && value < 16 {
                    return Err(LineError::from("RekeyLimit too small".to_owned()));
                }
            }
            match args.get(1) {
                None | Some("none") => {}
                Some(interval) => {
                    if interval.is_empty() {
                        return Err(LineError::from("missing time value.".to_owned()));
                    }
                    if convtime(interval).is_none() {
                        return Err(LineError::from("invalid time value.".to_owned()));
                    }
                }
            }
            if args.len() > 2 {
                return Err(LineError::from(format!(
                    "keyword {name} extra arguments at end of line"
                )));
            }
            other(name)
        }
        Kind::AddKeysToAgent => {
            const STATES: &[&str] = &["true", "false", "yes", "no", "ask", "confirm"];
            let first = args.first().unwrap_or_default();
            let state = STATES
                .iter()
                .position(|state| state.eq_ignore_ascii_case(first));
            let valid = match (state, args.get(1)) {
                (_, _) if first.is_empty() => false,
                (Some(5), Some(time)) => convtime(time).is_some(),
                (None, None) => convtime(first).is_some(),
                (None, Some(_)) | (Some(_), Some(_)) => false,
                (Some(_), None) => true,
            };
            if !valid {
                return Err(LineError::from("unsupported option".to_owned()));
            }
            if args.len() > 2 {
                return Err(LineError::from(format!(
                    "keyword {name} extra arguments at end of line"
                )));
            }
            other(name)
        }
        Kind::IdentityAgent => {
            let value = non_empty_single(args, name)?;
            agent_path(value)?;
            other(name)
        }
        Kind::ForwardAgent => {
            let value = non_empty_single(args, name)?;
            if !FLAG.iter().any(|flag| flag.eq_ignore_ascii_case(value)) {
                agent_path(value)?;
            }
            other(name)
        }
        Kind::CanonicalDomains => {
            list_with_none(args, name, true)?;
            for arg in args.iter() {
                if !arg.eq_ignore_ascii_case("none") && !valid_domain_name(arg) {
                    return Err(LineError::quoting("invalid domain", arg));
                }
            }
            other(name)
        }
        Kind::PermittedCnames => {
            if args.is_empty() {
                return Err(LineError::from(format!("no {name} specified")));
            }
            for (index, arg) in args.iter().enumerate() {
                if arg.eq_ignore_ascii_case("none") {
                    if index > 0 || args.len() > 1 {
                        return Err(LineError::from(format!(
                            "keyword {name} \"none\" argument must appear alone."
                        )));
                    }
                } else if arg != "*"
                    && arg
                        .split_once(':')
                        .is_none_or(|(_, target)| target.is_empty())
                {
                    return Err(LineError::quoting("Invalid permitted CNAME", arg));
                }
            }
            other(name)
        }
        Kind::StreamLocalBindMask => {
            let value = non_empty_single(args, name)?;
            // `strtol(…, 8)`: leading octal digits (after spaces and a sign), the rest ignored.
            let trimmed = value.trim_start_matches(|c: char| c.is_ascii_whitespace());
            let (negative, digits) = match trimmed.strip_prefix(['+', '-']) {
                Some(after) => (trimmed.starts_with('-'), after),
                None => (false, trimmed),
            };
            let octal: String = digits
                .chars()
                .take_while(|c| ('0'..='7').contains(c))
                .collect();
            let number = u64::from_str_radix(&octal, 8).ok();
            if octal.is_empty() || negative || number.is_none_or(|mask| mask > 0o777) {
                return Err(LineError::from("Bad mask.".to_owned()));
            }
            other(name)
        }
        Kind::RevokedHostKeys => {
            list_with_none(args, name, false)?;
            set(name, Value::List(args.clone()))
        }
        Kind::FingerprintHash => {
            let value = non_empty_single(args, name)?;
            const DIGESTS: &[&str] = &["md5", "sha1", "sha256", "sha384", "sha512"];
            if !DIGESTS
                .iter()
                .any(|digest| digest.eq_ignore_ascii_case(value))
            {
                return Err(LineError::quoting("Invalid hash algorithm", value));
            }
            other(name)
        }
        Kind::ObscureKeystrokeTiming => {
            let value = match (args.first(), args.len()) {
                (None, _) => return Err(LineError::from("missing argument".to_owned())),
                (Some(value), 1) => value,
                _ => return Err(LineError::from("invalid arguments".to_owned())),
            };
            let valid = matches!(value, "yes" | "true" | "no" | "false")
                || value
                    .strip_prefix("interval:")
                    .and_then(|interval| strtonum(interval, 0, i64::from(i32::MAX)))
                    .is_some_and(|interval| (1..=1000).contains(&interval));
            if !valid {
                return Err(LineError::quoting("unsupported argument", value));
            }
            other(name)
        }
        Kind::ChannelTimeout => {
            list_with_none(args, name, true)?;
            for arg in args.iter() {
                if !arg.eq_ignore_ascii_case("none") {
                    let valid = arg
                        .split_once('=')
                        .is_some_and(|(kind, time)| !kind.is_empty() && convtime(time).is_some());
                    if !valid {
                        return Err(LineError::quoting("invalid channel timeout", arg));
                    }
                }
            }
            other(name)
        }
        Kind::VersionAddendum => {
            if rest.contains('\r') {
                return Err(LineError::from(format!("Invalid {name} argument")));
            }
            other(name)
        }
        // `readconf.c` stops with the first word as the message where the line applies,
        // before it would refuse extra words: both are decided when the line is evaluated.
        Kind::RefuseConnection => {
            if args.first().is_none_or(str::is_empty) {
                return Err(LineError::from("Missing argument.".to_owned()));
            }
            set(name, Value::List(args.clone()))
        }
        Kind::ProxyJump => {
            let value = rest.trim_start_matches([' ', '\t', '\r', '\n', '=']);
            match jump::parse_jump(value, files) {
                Ok(None) => set(name, Value::Jump(None)),
                Ok(Some(_)) => set(name, Value::Jump(Some(value.to_owned()))),
                Err(_) => Err(LineError::quoting("Invalid ProxyJump", value)),
            }
        }
    }
}

fn multistate(
    name: &'static str,
    args: &Args,
    table: &'static [&'static str],
) -> Result<Directive, LineError> {
    let value = single(args, name)?;
    if value.is_empty() {
        return Err(LineError::from("missing argument.".to_owned()));
    }
    match table.iter().find(|state| state.eq_ignore_ascii_case(value)) {
        Some(state) => set(name, Value::Text((*state).to_owned())),
        None => Err(LineError::quoting("unsupported option", value)),
    }
}

/// `IdentityAgent` and `ForwardAgent` paths: `${VAR}` well formed, a legacy `$VAR` a valid
/// name.
fn agent_path(value: &str) -> Result<(), LineError> {
    let mut rest = value;
    while let Some(start) = rest.find("${") {
        let after = &rest[start + 2..];
        let end = after
            .find('}')
            .ok_or_else(|| LineError::quoting("Invalid environment expansion", value))?;
        if end == 0 {
            return Err(LineError::quoting("Invalid environment expansion", value));
        }
        rest = &after[end + 1..];
    }
    if let Some(name) = value.strip_prefix('$')
        && !name.starts_with('{')
        && (name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'))
    {
        return Err(LineError::quoting("Invalid environment name", value));
    }
    Ok(())
}

/// `valid_domain` for `CanonicalDomains` (`makelower` set): letters, digits, `-` and single
/// dots, starting with a letter or digit, not ending in a dot.
fn valid_domain_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    let Some(&first) = bytes.first() else {
        return false;
    };
    if !first.is_ascii_alphanumeric() || bytes.ends_with(b".") {
        return false;
    }
    bytes.windows(2).all(|pair| pair != b"..")
        && bytes
            .iter()
            .all(|&c| c == b'.' || c == b'-' || c.is_ascii_alphanumeric())
}

/// `strtonum(s, min, max)`: `strtoll` base 10 (leading spaces and a sign allowed), the whole
/// string, within the range.
pub(crate) fn strtonum(text: &str, min: i64, max: i64) -> Option<i64> {
    let trimmed = text.trim_start_matches([' ', '\t', '\n', '\x0b', '\x0c', '\r']);
    let (negative, digits) = match trimmed.as_bytes().first() {
        Some(b'-') => (true, &trimmed[1..]),
        Some(b'+') => (false, &trimmed[1..]),
        _ => (false, trimmed),
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let magnitude: i64 = digits.parse().ok()?;
    let value = if negative { -magnitude } else { magnitude };
    (min..=max).contains(&value).then_some(value)
}

/// `a2port`: a number from 0 to 65535, else a service name (`getservbyname`).
pub(crate) fn a2port(text: &str, files: &dyn FileProvider) -> Option<u16> {
    match strtonum(text, 0, 65_535) {
        Some(port) => u16::try_from(port).ok(),
        None => files.service_port(text),
    }
}

/// `convtime`: a run of decimal numbers each with an optional unit (`s`, `m`, `h`, `d`, `w`,
/// either case; a fraction only for seconds), at most one in seconds; the total in seconds
/// up to `INT_MAX`.
pub(crate) fn convtime(text: &str) -> Option<u64> {
    if text.is_empty() {
        return None;
    }
    let bytes = text.as_bytes();
    let mut total = 0.0f64;
    let mut seen_seconds = false;
    let mut i = 0;
    while i < bytes.len() {
        if !bytes[i].is_ascii_digit() && bytes[i] != b'.' {
            return None;
        }
        let start = i;
        while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'.') {
            i += 1;
        }
        let number = &text[start..i];
        if number.matches('.').count() > 1 || number == "." {
            return None;
        }
        let value: f64 = number.parse().ok()?;
        let multiplier = match bytes.get(i) {
            None | Some(b's' | b'S') => {
                if seen_seconds {
                    return None;
                }
                seen_seconds = true;
                1.0
            }
            Some(b'm' | b'M') => 60.0,
            Some(b'h' | b'H') => 3600.0,
            Some(b'd' | b'D') => 86_400.0,
            Some(b'w' | b'W') => 604_800.0,
            Some(_) => return None,
        };
        if number.contains('.') && (multiplier > 1.0 || number.ends_with('.')) {
            return None;
        }
        total += value * multiplier;
        if i < bytes.len() {
            i += 1;
        }
    }
    #[allow(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "checked to be within 0..=INT_MAX first"
    )]
    (total <= f64::from(i32::MAX)).then_some(total as u64)
}

/// `scan_scaled`: a number with an optional `K`, `M`, `G`, `T`, `P` or `E` suffix (and an
/// optional fraction), as `RekeyLimit` takes it.
fn scan_scaled(text: &str) -> Option<u64> {
    let (number, scale) = match text.char_indices().last() {
        Some((index, unit)) if unit.is_ascii_alphabetic() => {
            let power = match unit.to_ascii_uppercase() {
                'B' => 0,
                'K' => 1,
                'M' => 2,
                'G' => 3,
                'T' => 4,
                'P' => 5,
                'E' => 6,
                _ => return None,
            };
            (&text[..index], 1024u64.checked_pow(power)?)
        }
        _ => (text, 1),
    };
    let (whole, fraction) = number.split_once('.').unwrap_or((number, ""));
    if whole.is_empty() || !whole.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if !fraction.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let whole: u64 = whole.parse().ok()?;
    whole.checked_mul(scale)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::files::MemoryFiles;

    fn read_line(line: &str) -> Directive {
        match crate::lexer::lex(line) {
            crate::lexer::Lexed::Line {
                keyword,
                rest,
                args,
            } => directive(&keyword, &rest, args, &MemoryFiles::new()),
            other => panic!("{other:?}"),
        }
    }

    fn is_error(line: &str) -> bool {
        matches!(read_line(line), Directive::Error(_))
    }

    #[test]
    fn values_are_checked_as_readconf_checks_them() {
        for line in [
            "Port 0",
            "Port 65536",
            "Port 22 23",
            "Port x",
            "User a b",
            "ForwardX11 maybe",
            "StrictHostKeyChecking sometimes",
            "ConnectTimeout 5x",
            "ConnectTimeout 1.5m",
            "ServerAliveCountMax -1",
            "UserKnownHostsFile a none",
            "UserKnownHostsFile none a",
            "UserKnownHostsFile \"\"",
            "LocalForward 8080",
            "DynamicForward 1080 x",
            "SendEnv A=b",
            "SetEnv A",
            "EscapeChar ab",
            "EscapeChar ^!",
            "IPQoS bogus",
            "RekeyLimit 15",
            "LogLevel LOUD",
            "SyslogFacility LOCAL9",
            "ProxyJump host:0",
            "StreamLocalBindMask 1000",
            "StreamLocalBindMask x",
            "ObscureKeystrokeTiming interval:0",
            "ChannelTimeout session",
            "CanonicalizePermittedCNAMEs a:",
            "AddKeysToAgent maybe",
            "TunnelDevice x",
            "Ciphers aes128-ctr,,aes256-ctr",
        ] {
            assert!(is_error(line), "{line}");
        }
        for line in [
            "Port 22",
            "Port +22",
            "ForwardX11 YES",
            "StrictHostKeyChecking accept-new",
            "ConnectTimeout 1h30m",
            "ConnectTimeout 1.5",
            "ConnectTimeout none",
            "UserKnownHostsFile none",
            "LocalForward 8080 localhost:80",
            "RemoteForward 8080",
            "SendEnv LANG LC_*",
            "SetEnv A=b C=d",
            "EscapeChar ^A",
            "EscapeChar none",
            "IPQoS af21 cs1",
            "RekeyLimit 1G 1h",
            "RekeyLimit default none",
            "LogLevel debug3",
            "ProxyJump none",
            "ProxyJump a@b:22,c",
            "StreamLocalBindMask 0177",
            // `strtol` stops at the 8: 077.
            "StreamLocalBindMask 0778",
            "ObscureKeystrokeTiming interval:80",
            "ChannelTimeout session=5m",
            "AddKeysToAgent confirm 5m",
            "AddKeysToAgent 1h",
            "TunnelDevice any:3",
            "ForwardAgent $SSH_AUTH_SOCK",
            "IdentityAgent ${XDG_RUNTIME_DIR}/agent",
            "Ciphers -aes128*",
        ] {
            assert!(!is_error(line), "{line}: {:?}", read_line(line));
        }
        assert_eq!(
            read_line("ProxyCommand = ssh -W %h:%p gw # not a comment"),
            Directive::Set {
                keyword: "proxycommand",
                value: Value::Text("ssh -W %h:%p gw # not a comment".to_owned())
            }
        );
        assert_eq!(
            read_line("IdentityFile2 x"),
            Directive::Set {
                keyword: "identityfile",
                value: Value::Text("x".to_owned())
            }
        );
        assert_eq!(
            read_line("KerberosAuthentication yes"),
            Directive::Unsupported("kerberosauthentication")
        );
        assert_eq!(read_line("Protocol 2"), Directive::Ignored);
        assert_eq!(
            read_line("GSSAPIKexAlgorithms x"),
            Directive::Unknown("gssapikexalgorithms".to_owned())
        );
    }

    #[test]
    fn not_carried_names_are_the_tables() {
        for keyword in crate::NOT_CARRIED {
            assert_eq!(canonical(keyword), Some(*keyword), "{keyword}");
        }
        let mut sorted = crate::NOT_CARRIED.to_vec();
        sorted.sort_unstable();
        assert_eq!(sorted, crate::NOT_CARRIED);
    }

    #[test]
    fn numbers_and_times() {
        assert_eq!(strtonum(" +5", 0, 10), Some(5));
        assert_eq!(strtonum("5x", 0, 10), None);
        assert_eq!(strtonum("11", 0, 10), None);
        assert_eq!(convtime("90"), Some(90));
        assert_eq!(convtime("1h30m"), Some(5400));
        assert_eq!(convtime("1W"), Some(604_800));
        assert_eq!(convtime("1s2s"), None);
        assert_eq!(convtime("1.5"), Some(1));
        assert_eq!(convtime("1."), None);
        assert_eq!(convtime("."), None);
        assert_eq!(convtime("99999999999"), None);
        assert_eq!(scan_scaled("1K"), Some(1024));
        assert_eq!(scan_scaled("x"), None);
    }
}
