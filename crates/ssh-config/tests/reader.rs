//! The reader's rules on configurations held in memory: `Include` (anchoring, blocks ending
//! with the file, files never matching inside a block that does not apply, the owner and mode
//! rule), each file read once, `Match` criteria, the final pass, and the keywords that are
//! reported rather than carried. OpenSSH 10.6p1 `readconf.c` is the reference for each rule;
//! `ssh_g.rs` compares the same rules with `ssh -G` itself.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test helpers stop at the line that failed, as tests do"
)]

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use my_cm_ssh_config::{
    ConfigError, FileData, FileProvider, LocalContext, MemoryFiles, Proxy, Query, ResolvedHost,
    SshConfig, Unevaluated,
};

const USER: &str = "/h/.ssh/config";
const SYSTEM: &str = "/etc/ssh/ssh_config";

fn local() -> LocalContext {
    LocalContext::new("alice", 1000, "/h", "desk.example.org").with_variable("SET", "set")
}

/// Files owned by the user with mode 0600.
fn files(entries: &[(&str, &str)]) -> MemoryFiles {
    entries
        .iter()
        .fold(MemoryFiles::new(), |files, (path, text)| {
            files.with_file(*path, *text, 1000, 0o600)
        })
}

fn load(files: MemoryFiles) -> Result<SshConfig, ConfigError> {
    my_cm_ssh_config::fuzzing::load_with_system_from(
        Arc::new(files),
        Path::new(USER),
        Some(Path::new(SYSTEM)),
        local(),
    )
}

fn resolve(config: &SshConfig, host: &str) -> ResolvedHost {
    config.resolve(&Query::new(host)).unwrap()
}

#[test]
fn an_included_files_blocks_end_with_it() {
    let config = load(files(&[
        (
            USER,
            "Host a\n  Include inc.conf\n  Port 2201\nHost b\n  Include inc.conf\n",
        ),
        // Its own `Host` changes nothing after it, in either including block.
        ("/h/.ssh/inc.conf", "User from-inc\nHost zzz\n  Port 9\n"),
    ]))
    .unwrap();
    let a = resolve(&config, "a");
    assert_eq!((a.user.as_str(), a.port), ("from-inc", 2201));
    let b = resolve(&config, "b");
    assert_eq!((b.user.as_str(), b.port), ("from-inc", 22));
    // In a block that does not apply, the included file's own blocks never apply either.
    let c = resolve(&config, "zzz");
    assert_eq!((c.user.as_str(), c.port), ("alice", 22));
}

#[test]
fn includes_are_anchored_as_readconf_anchors_them() {
    let config = load(files(&[
        (USER, "Include rel.conf\n"),
        ("/h/.ssh/rel.conf", "Host a\n  User user-relative\n"),
        (SYSTEM, "Include ssh_config.d/*.conf\n"),
        ("/etc/ssh/ssh_config.d/50.conf", "Host *\n  Port 2250\n"),
    ]))
    .unwrap();
    let a = resolve(&config, "a");
    assert_eq!((a.user.as_str(), a.port), ("user-relative", 2250));
    // The system file may not use `~`.
    let error = load(files(&[(SYSTEM, "Include ~/x.conf\n")])).unwrap_err();
    assert!(
        matches!(&error, ConfigError::Syntax { line: 1, reason, .. } if reason.contains("bad include path")),
        "{error:?}"
    );
}

#[test]
fn the_owner_and_mode_rule_applies_to_the_users_file_and_every_include() {
    let refused = |files: MemoryFiles| matches!(load(files), Err(ConfigError::BadOwnerOrMode(_)));
    assert!(refused(MemoryFiles::new().with_file(USER, "", 1000, 0o620)));
    assert!(refused(MemoryFiles::new().with_file(USER, "", 1001, 0o600)));
    assert!(!refused(MemoryFiles::new().with_file(USER, "", 0, 0o644)));
    // The system file itself is not checked; what it includes is.
    assert!(!refused(
        MemoryFiles::new().with_file(SYSTEM, "", 1001, 0o666)
    ));
    assert!(refused(
        MemoryFiles::new()
            .with_file(SYSTEM, "Include /etc/ssh/x.conf\n", 0, 0o644)
            .with_file("/etc/ssh/x.conf", "", 0, 0o664)
    ));
}

/// Counts every read.
struct Counting {
    inner: MemoryFiles,
    reads: Mutex<BTreeMap<PathBuf, usize>>,
}

impl FileProvider for Counting {
    fn read(&self, path: &Path) -> Result<Option<FileData>, ConfigError> {
        *self
            .reads
            .lock()
            .unwrap()
            .entry(path.to_path_buf())
            .or_default() += 1;
        self.inner.read(path)
    }

    fn list(&self, path: &Path, limit: usize) -> Result<Option<Vec<OsString>>, ConfigError> {
        self.inner.list(path, limit)
    }

    fn exists(&self, path: &Path) -> bool {
        self.inner.exists(path)
    }
}

#[test]
fn each_file_is_read_once() {
    let counting = Arc::new(Counting {
        inner: files(&[
            (
                USER,
                "Include inc*\nHost a\n  Include %h.conf\n  ProxyJump j\nMatch final all\n  Include inc1\n",
            ),
            ("/h/.ssh/inc1", "Host *\n  Include inc2\n"),
            ("/h/.ssh/inc2", "Port 2222\n"),
            ("/h/.ssh/a.conf", "User per-host\n"),
            (SYSTEM, "Include /etc/ssh/ssh_config.d/*.conf\n"),
            ("/etc/ssh/ssh_config.d/x.conf", "Host j\n  User jumper\n"),
        ]),
        reads: Mutex::new(BTreeMap::new()),
    });
    let config = my_cm_ssh_config::fuzzing::load_with_system_from(
        counting.clone(),
        Path::new(USER),
        Some(Path::new(SYSTEM)),
        local(),
    )
    .unwrap();
    for _ in 0..3 {
        let a = resolve(&config, "a");
        assert_eq!((a.user.as_str(), a.port), ("per-host", 2222));
        assert_eq!(a.jump()[0].user, "jumper");
        resolve(&config, "b");
    }
    let reads = counting.reads.lock().unwrap();
    assert_eq!(reads.len(), 6, "{reads:?}");
    assert!(reads.values().all(|&count| count == 1), "{reads:?}");
}

#[test]
fn match_criteria_are_evaluated_as_match_cfg_line_does() {
    let config = load(files(&[(
        USER,
        "\
Match tagged \"\" sessiontype shell command \"\"
  Tag t1
Match tagged t1 localuser alice user=deploy
  Port 2201
Match originalhost A !host other*
  HostName real.example.org
Match host real.example.org
  User deploy
Match user deploy exec \"test -e %d/x\"
  Port 9
Match localnetwork 192.0.2.0/24
  Port 8
Match !final
  StrictHostKeyChecking yes
Match canonical
  HostKeyAlias never
",
    )]))
    .unwrap();
    let a = resolve(&config, "A");
    // `user` sees the user as configured so far: `deploy` is set after the line asking.
    assert_eq!(a.port, 22);
    assert_eq!(
        (a.host_name.as_str(), a.user.as_str()),
        ("real.example.org", "deploy")
    );
    assert_eq!(a.host_key_alias, None);
    assert_eq!(
        a.unevaluated,
        vec![
            Unevaluated {
                criterion: "exec".to_owned(),
                argument: "test -e %d/x".to_owned(),
            },
            Unevaluated {
                criterion: "localnetwork".to_owned(),
                argument: "192.0.2.0/24".to_owned(),
            },
        ]
    );
    let given = config
        .resolve(&Query {
            host: "b".to_owned(),
            user: Some("deploy".to_owned()),
            port: None,
        })
        .unwrap();
    assert_eq!(given.port, 2201);
    // The exec is not reached when an earlier criterion already failed.
    let other = config
        .resolve(&Query {
            host: "b".to_owned(),
            user: Some("other".to_owned()),
            port: None,
        })
        .unwrap();
    assert!(
        other
            .unevaluated
            .iter()
            .all(|item| item.criterion != "exec")
    );

    for bad in [
        "Match\n",
        "Match all host a\n",
        "Match host a all x\n",
        "Match host\n",
        "Match host \"\"\n",
        "Match nonsense a\n",
        "Match localnetwork 192.0.2.1/24\n",
        "Host a \"\"\n",
    ] {
        // Refused when loading (a line without arguments) or when the line is evaluated.
        let result =
            load(files(&[(USER, bad)])).and_then(|config| config.resolve(&Query::new("a")));
        assert!(
            matches!(result, Err(ConfigError::Syntax { .. })),
            "{bad:?}: {result:?}"
        );
    }
    // A token `ssh` cannot expand in a command (`percent_expand` stops `ssh`).
    let result = load(files(&[(USER, "Match exec %Z\n")]))
        .and_then(|config| config.resolve(&Query::new("a")));
    assert!(
        matches!(result, Err(ConfigError::Expansion { .. })),
        "{result:?}"
    );
    // `all` after one criterion is accepted, as `readconf.c` counts it.
    let config = load(files(&[(USER, "Match host a all\n  Port 2\n")])).unwrap();
    assert_eq!(resolve(&config, "a").port, 2);
}

#[test]
fn the_final_pass_sees_the_settled_host_name() {
    let config = load(files(&[(
        USER,
        "\
Host short
  HostName Long.Example.org
Host long.example.org
  User from-final-pass
Match final host long.example.org
  Port 2202
",
    )]))
    .unwrap();
    let host = resolve(&config, "short");
    assert_eq!(
        (host.host_name.as_str(), host.user.as_str(), host.port),
        ("long.example.org", "from-final-pass", 2202)
    );
    // No final pass without `Match final`: the second block is not reached.
    let config = load(files(&[(
        USER,
        "Host short\n  HostName long.example.org\nHost long.example.org\n  User x\n",
    )]))
    .unwrap();
    assert_eq!(resolve(&config, "short").user, "alice");
}

#[test]
fn keywords_not_carried_are_reported_and_errors_are_typed() {
    let config = load(files(&[
        (
            USER,
            "\
IgnoreUnknown Ignored*
Host a
  GSSAPIKexAlgorithms x
  IgnoredOption y
  KerberosAuthentication yes
  ForwardAgent yes
  Ciphers aes256-ctr
  LocalForward 8080 localhost:80
Host b
  RefuseConnection \"no access to b\"
Host c
  ProxyCommand nc %h %p
  ProxyJump j
Host d
  Include ${UNSET}/x.conf ${SET}.conf
",
        ),
        ("/h/.ssh/set.conf", "User from-set\n"),
    ]))
    .unwrap();
    assert_eq!(
        resolve(&config, "a").unsupported,
        [
            "ciphers",
            "forwardagent",
            "gssapikexalgorithms",
            "kerberosauthentication",
            "localforward"
        ]
    );
    assert!(matches!(
        config.resolve(&Query::new("b")),
        Err(ConfigError::RefuseConnection(Some(message))) if message == "no access to b"
    ));
    // Unquoted, the words after the first are extra arguments: refused where the line does
    // not apply, and the first word is the message where it does, as in `readconf.c`.
    let refusing = load(files(&[(USER, "Host b\n  RefuseConnection no access\n")])).unwrap();
    assert!(matches!(
        refusing.resolve(&Query::new("b")),
        Err(ConfigError::RefuseConnection(Some(message))) if message == "no"
    ));
    assert!(matches!(
        refusing.resolve(&Query::new("a")),
        Err(ConfigError::Syntax { line: 2, .. })
    ));
    assert_eq!(
        resolve(&config, "c").proxy,
        Proxy::Command("nc %h %p".to_owned())
    );
    let d = resolve(&config, "d");
    assert_eq!(d.user, "from-set");
    assert_eq!(
        d.unevaluated,
        [Unevaluated {
            criterion: "include".to_owned(),
            argument: "${UNSET}/x.conf".to_owned(),
        }]
    );
    for (host, user) in [("-oProxyCommand=x", None), ("a b", None), ("a", Some("-x"))] {
        let error = config
            .resolve(&Query {
                host: host.to_owned(),
                user: user.map(str::to_owned),
                port: None,
            })
            .unwrap_err();
        assert!(
            matches!(error, ConfigError::BadHost(_) | ConfigError::BadUser(_)),
            "{host}: {error:?}"
        );
    }
    // A user that becomes invalid by expansion is refused too.
    let config = load(files(&[(USER, "User ${SET};x\n")])).unwrap();
    assert!(matches!(
        config.resolve(&Query::new("a")),
        Err(ConfigError::BadUser(_))
    ));
}

#[test]
fn lines_are_refused_with_their_place() {
    for (text, line) in [
        ("Host a\nPort x\n", 2),
        ("\n\nUser\n", 3),
        ("Host \"a\n", 1),
        ("Port 22 23\n", 1),
    ] {
        match load(files(&[(USER, text)])) {
            Err(ConfigError::Syntax { path, line: at, .. }) => {
                assert_eq!((path.as_path(), at), (Path::new(USER), line), "{text:?}");
            }
            other => panic!("{text:?}: {other:?}"),
        }
    }
    // A bad line in an inactive block is still refused, as `ssh` refuses it.
    assert!(matches!(
        load(files(&[(USER, "Host never\n  Port 0\n")])),
        Err(ConfigError::Syntax { .. })
    ));
    // Bounds on includes.
    assert!(matches!(
        load(files(&[(USER, "Include config\n")])),
        Err(ConfigError::IncludeTooDeep)
    ));
    let many: String = (0..300).map(|i| format!("Include /h/x{i}\n")).collect();
    let mut tree = files(&[(USER, &many)]);
    for i in 0..300 {
        tree = tree.with_file(format!("/h/x{i}"), "", 1000, 0o600);
    }
    assert!(matches!(load(tree), Err(ConfigError::TooManyFiles)));
}
