//! Configurations written to hurt: each test is one of the security review's probes (P01 to
//! P17), kept as a regression test. A configuration from an import or a shared source is
//! written by someone else, so it must neither read this computer's files or environment, nor
//! make resolution slow, large or crash, nor get its text quoted into errors.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test helpers stop at the line that failed, as tests do"
)]

use std::path::{Path, PathBuf};
use std::sync::Arc;

use my_cm_ssh_config::{
    AlgorithmList, ConfigError, LocalContext, MAX_HOST_LEN, MAX_HOST_NAMES, MemoryFiles, Power,
    Query, SshConfig, Unevaluated,
};

const USER: &str = "/h/.ssh/config";

fn local() -> LocalContext {
    LocalContext::new("alice", 1000, "/h", "desk.example.org")
}

/// The user's own configuration, held in memory.
fn users_own(files: MemoryFiles) -> Result<SshConfig, ConfigError> {
    my_cm_ssh_config::fuzzing::load_from(Arc::new(files), Path::new(USER), local())
}

fn import(text: &str) -> SshConfig {
    SshConfig::from_text(text, local()).unwrap()
}

#[test]
fn p01_networks_with_a_zero_mask_are_checked_without_overflow() {
    let host = import("Match localnetwork ::/0\n  User x\n")
        .resolve(&Query::new("h"))
        .unwrap();
    assert_eq!(host.user, "alice");
    assert_eq!(host.unevaluated[0].criterion, "localnetwork");
    import("Match localnetwork 0/0\n  User x\n")
        .resolve(&Query::new("h"))
        .unwrap();
    // Host bits under a `/0` are bits set: refused, as `addr_match_cidr_list` refuses them.
    for bad in ["2001:db8::/0", "192.0.2.0/0", "::/129"] {
        let error = import(&format!("Match localnetwork {bad}\n  User x\n"))
            .resolve(&Query::new("h"))
            .unwrap_err();
        assert!(
            matches!(error, ConfigError::Syntax { .. }),
            "{bad}: {error:?}"
        );
    }
}

#[test]
fn p02_owner_and_mode_are_checked_before_the_content_is_read() {
    let error = users_own(
        MemoryFiles::new()
            .with_file(USER, "Include /h/other\n", 1000, 0o600)
            .with_file("/h/other", "ghp_SECRETtoken123\n", 4242, 0o666),
    )
    .unwrap_err();
    assert!(
        matches!(&error, ConfigError::BadOwnerOrMode(path) if path == Path::new("/h/other")),
        "{error:?}"
    );
    assert!(!format!("{error} {error:?}").contains("ghp_"));
    // The user's own file too, at load.
    let error = my_cm_ssh_config::fuzzing::load_with_system_from(
        Arc::new(MemoryFiles::new().with_file(USER, "ghp_SECRETtoken123\n", 1000, 0o666)),
        Path::new(USER),
        None,
        local(),
    )
    .unwrap_err();
    assert!(matches!(error, ConfigError::BadOwnerOrMode(_)), "{error:?}");
}

#[test]
fn p03_an_import_reads_nothing_on_this_computer() {
    let dir = tempfile::tempdir().unwrap();
    let secret = dir.path().join("token");
    std::fs::write(&secret, "ghp_SECRETtoken123\n").unwrap();
    let hosts = dir.path().join("hosts");
    std::fs::write(
        &hosts,
        "Host prod-db.internal.example.org\n  HostName 192.0.2.3\n",
    )
    .unwrap();
    let ctx = LocalContext::new(
        "alice",
        rustix::process::getuid().as_raw(),
        dir.path(),
        "desk.example.org",
    );
    // A file that is not configuration would be an error quoting it if it were read.
    let config =
        SshConfig::from_text(&format!("Include {}\n", secret.display()), ctx.clone()).unwrap();
    let host = config.resolve(&Query::new("h")).unwrap();
    assert_eq!(
        host.unevaluated,
        [Unevaluated {
            criterion: "include".to_owned(),
            argument: secret.display().to_string(),
        }]
    );
    let config = SshConfig::from_text(
        &format!("Include {} ~/*\nHost *\n", hosts.display()),
        ctx.clone(),
    )
    .unwrap();
    assert!(config.host_names().is_empty());
    let host = config
        .resolve(&Query::new("prod-db.internal.example.org"))
        .unwrap();
    assert_eq!(host.host_name, "prod-db.internal.example.org");
    assert_eq!(host.unevaluated.len(), 2);
    assert!(!config.is_users_own());
    // What came with the import is read, at the path it would have here, owner and mode
    // not checked (they are not this computer's).
    let config = SshConfig::from_bundle(
        "Include ~/.ssh/conf.d/*\n",
        MemoryFiles::new().with_file(
            dir.path().join(".ssh/conf.d/a"),
            "Host a\n  User from-bundle\n",
            4242,
            0o666,
        ),
        ctx,
    )
    .unwrap();
    assert_eq!(config.host_names(), ["a"]);
    assert_eq!(
        config.resolve(&Query::new("a")).unwrap().user,
        "from-bundle"
    );
}

#[test]
fn p04_long_hosts_and_patterns_cost_little() {
    let long = "a".repeat(40_000);
    let config = import(&format!("Host {long}b\n  User x\nHost {long}\n  User y\n"));
    // A host longer than any resolver answers is refused at once.
    let error = { config.resolve(&Query::new(long.clone())).unwrap_err() };
    assert!(matches!(error, ConfigError::BadHost(None)), "{error:?}");
    assert!(
        config
            .resolve(&Query::new("a".repeat(MAX_HOST_LEN + 1)))
            .is_err()
    );
    // A pattern with more bytes to match than the host has costs nothing.
    let host = "a".repeat(MAX_HOST_LEN);
    let resolved = { config.resolve(&Query::new(host.clone())).unwrap() };
    assert_eq!(resolved.user, "alice");
    // Patterns that make `match.c` backtrack exhaust the step budget instead of the time.
    let star = format!("Host {}b\n", "*a".repeat(500));
    let config = import(&star.repeat(80));
    let error = { config.resolve(&Query::new(host.clone())).unwrap_err() };
    assert!(matches!(error, ConfigError::TooComplex), "{error:?}");
    // It stays that way: every later resolution fails at once.
    assert!(matches!(
        config.resolve(&Query::new("h")),
        Err(ConfigError::TooComplex)
    ));
    // A few of them are fine.
    let config = import(&star.repeat(3));
    config.resolve(&Query::new(host.clone())).unwrap();
}

#[test]
fn p05_host_names_are_collected_in_linear_time_and_capped() {
    let names = |count: usize| {
        let mut text = String::from("Host");
        for index in 0..count {
            text.push_str(&format!(" h{index} h{index}"));
        }
        text.push('\n');
        text
    };
    let config = import(&names(9_000));
    assert_eq!(config.host_names().len(), 9_000);
    let error = { SshConfig::from_text(&names(40_000), local()).unwrap_err() };
    assert!(matches!(error, ConfigError::TooManyHosts), "{error:?}");
    assert_eq!(MAX_HOST_NAMES, 10_000);
}

#[test]
fn p06_long_include_paths_are_refused() {
    for components in [2_100, 40_000] {
        let text = format!("Include /{}\n", "a/".repeat(components));
        let error = { SshConfig::from_text(&text, local()).unwrap_err() };
        assert!(matches!(error, ConfigError::BadInclude(None)), "{error:?}");
    }
    // The user's own file says which path.
    let error = users_own(MemoryFiles::new().with_file(
        USER,
        format!("Include /{}\n", "a/".repeat(2_100)),
        1000,
        0o600,
    ))
    .unwrap_err();
    assert!(
        matches!(error, ConfigError::BadInclude(Some(_))),
        "{error:?}"
    );
}

#[test]
fn p07_long_pattern_components_are_refused_and_matching_is_bounded() {
    let mut files = MemoryFiles::new();
    for index in 0..2_000 {
        files = files.with_file(format!("/d/f{index}"), "", 1000, 0o600);
    }
    let error = {
        SshConfig::from_bundle(
            &format!("Include /d/{}*\n", "x".repeat(100_000)),
            files.clone(),
            local(),
        )
        .unwrap_err()
    };
    assert!(matches!(error, ConfigError::BadInclude(None)), "{error:?}");
    // The longest component allowed, over 2,000 names: quick.
    let config = {
        SshConfig::from_bundle(
            &format!("Include /d/{}*\n", "*x".repeat(127)),
            files.clone(),
            local(),
        )
        .unwrap()
    };
    assert!(config.host_names().is_empty());
}

#[test]
fn p08_the_total_size_is_bounded_before_parsing() {
    let body = format!("Host{}\n", " a".repeat(500_000));
    let mut files = MemoryFiles::new().with_file(USER, "Include /b/*\n", 1000, 0o600);
    for index in 0..15 {
        files = files.with_file(format!("/b/{index:03}"), body.clone(), 1000, 0o600);
    }
    let error = users_own(files).unwrap_err();
    assert!(matches!(error, ConfigError::TooMuchInput), "{error:?}");
}

#[test]
fn p09_many_match_exec_lines_are_recorded_in_linear_time() {
    let text: String = (0..20_000)
        .map(|index| format!("Match exec c{index}\nMatch exec c{index}\n"))
        .collect();
    let config = import(&text);
    let host = { config.resolve(&Query::new("h")).unwrap() };
    assert_eq!(host.unevaluated.len(), 20_000);
}

#[test]
fn p10_jump_hosts_fanning_out_resolve_in_linear_time() {
    // Every level names the next one fifteen times; resolving each hop through its own
    // chain took hops^depth resolutions.
    let mut text = String::from("Host n\n  ProxyJump none\n");
    for level in 0..8 {
        let next = format!("l{}", level + 1);
        let hops: Vec<String> = std::iter::once("n".to_owned())
            .chain(std::iter::repeat_n(next, 15))
            .collect();
        text.push_str(&format!("Host l{level}\n  ProxyJump {}\n", hops.join(",")));
    }
    let config = import(&text);
    let result = config.resolve(&Query::new("l0"));
    // `ssh -J n,l1 l1` refuses it: the hop before is the host itself.
    assert!(
        matches!(result, Err(ConfigError::JumpLoop(None))),
        "{result:?}"
    );
    // Distinct later hops: the chain grows past its bound, still quickly.
    let mut text = String::new();
    for level in 0..8 {
        let hops: Vec<String> = std::iter::once(format!("l{}", level + 1))
            .chain((0..15).map(|hop| format!("x{level}-{hop}")))
            .collect();
        text.push_str(&format!("Host l{level}\n  ProxyJump {}\n", hops.join(",")));
    }
    let config = import(&text);
    let result = config.resolve(&Query::new("l0"));
    assert!(
        matches!(result, Err(ConfigError::JumpChainTooLong)),
        "{result:?}"
    );
    // First hops nesting through their own chains stop at the depth bound.
    let text: String = (0..20)
        .map(|level| format!("Host d{level}\n  ProxyJump d{}\n", level + 1))
        .collect();
    let result = import(&text).resolve(&Query::new("d0"));
    assert!(
        matches!(result, Err(ConfigError::JumpChainTooLong)),
        "{result:?}"
    );
}

#[test]
fn p12_an_import_never_reads_the_process_environment() {
    let ctx = LocalContext::from_system().unwrap();
    let config = SshConfig::from_text(
        "Host *\n  IdentityFile /x/${HOME}\n  User ${USER}\n",
        ctx.clone(),
    )
    .unwrap();
    let error = config.resolve(&Query::new("h")).unwrap_err();
    assert!(
        matches!(&error, ConfigError::Expansion { text: None, .. }),
        "{error:?}"
    );
    // Not even a variable set by hand on the context.
    let config = SshConfig::from_text(
        "Host *\n  IdentityFile /x/${MY_CM_TOKEN}\n",
        local().with_variable("MY_CM_TOKEN", "secret-value"),
    )
    .unwrap();
    assert!(matches!(
        config.resolve(&Query::new("h")),
        Err(ConfigError::Expansion { .. })
    ));
    // Debug output names variables, never their values.
    let shown = format!(
        "{:?} {config:?}",
        local().with_variable("MY_CM_TOKEN", "secret-value")
    );
    assert!(shown.contains("MY_CM_TOKEN"));
    assert!(!shown.contains("secret-value"));
}

#[test]
fn p13_self_inclusion_and_repeated_inclusion_are_bounded() {
    let error =
        users_own(MemoryFiles::new().with_file(USER, "Include config\n", 1000, 0o600)).unwrap_err();
    assert!(matches!(error, ConfigError::IncludeTooDeep), "{error:?}");
    let error = users_own(
        MemoryFiles::new()
            .with_file(USER, format!("Include {}\n", "x ".repeat(300)), 1000, 0o600)
            .with_file("/h/.ssh/x", "Port 2\n", 1000, 0o600),
    )
    .unwrap_err();
    assert!(matches!(error, ConfigError::TooManyFiles), "{error:?}");
}

#[test]
fn p14_a_jump_host_differing_in_case_is_not_a_loop() {
    // `ssh.c` compares the hop as written with the lower-cased host name.
    let host = import("Host a\n  HostName B.example.org\n  ProxyJump B.example.org\n")
        .resolve(&Query::new("a"))
        .unwrap();
    assert_eq!(host.jump().len(), 1);
}

#[test]
fn p15_huge_numbers_are_syntax_errors() {
    for line in [
        "Port 99999999999999999999999\n",
        "ConnectTimeout 99999999999999999999999999999999999999w\n",
        "ServerAliveCountMax 99999999999999999999\n",
    ] {
        let error = SshConfig::from_text(line, local()).unwrap_err();
        assert!(
            matches!(&error, ConfigError::Syntax { value: None, .. }),
            "{line}: {error:?}"
        );
    }
}

#[test]
fn p16_variable_names_no_environment_can_hold_are_not_set() {
    let ctx = LocalContext::from_system().unwrap();
    for text in [
        "IdentityFile /x/${A=B}\n",
        "User ${=}\n",
        "User ${A\u{0}B}\n",
    ] {
        let config = my_cm_ssh_config::fuzzing::load_from(
            Arc::new(MemoryFiles::new().with_file(USER, text, 1000, 0o600)),
            Path::new(USER),
            ctx.clone(),
        );
        // Refused at load (a NUL ends the line) or when expanded; never a panic.
        let result = config.and_then(|config| config.resolve(&Query::new("h")));
        assert!(
            result.is_err() || text.contains('\u{0}'),
            "{text:?}: {result:?}"
        );
    }
}

#[test]
fn p17_later_hops_ignore_their_own_jump_hosts() {
    // `ssh` runs the second hop as `ssh -J b i`: its own `ProxyJump i` does not apply.
    let host = import("Host t\n  ProxyJump b,i\nHost i\n  ProxyJump i\n  ProxyCommand x\n")
        .resolve(&Query::new("t"))
        .unwrap();
    let names: Vec<&str> = host
        .jump()
        .iter()
        .map(|hop| hop.host_name.as_str())
        .collect();
    assert_eq!(names, ["b", "i"]);
    assert!(host.powers().is_empty());
    // The first hop's own chain comes before it, as `ssh b` would use it.
    let host = import("Host t\n  ProxyJump b,i\nHost b\n  ProxyJump a\n")
        .resolve(&Query::new("t"))
        .unwrap();
    let names: Vec<&str> = host
        .jump()
        .iter()
        .map(|hop| hop.host_name.as_str())
        .collect();
    assert_eq!(names, ["a", "b", "i"]);
    // A later hop's `%j` is the hop before it.
    let host = import("Host t\n  ProxyJump b,i\nHost i\n  IdentityFile /k/%j\n")
        .resolve(&Query::new("t"))
        .unwrap();
    assert_eq!(host.jump()[1].identity_files, [PathBuf::from("/k/b")]);
}

#[test]
fn errors_quote_an_imports_text_never_and_escape_control_characters() {
    let error = SshConfig::from_text("Port \"ghp_SECRET\"\n", local()).unwrap_err();
    assert!(!format!("{error} {error:?}").contains("ghp_"), "{error:?}");
    let error = SshConfig::from_text("Host a\n  RefuseConnection ghp_SECRET\n", local())
        .unwrap()
        .resolve(&Query::new("a"))
        .unwrap_err();
    assert!(
        matches!(error, ConfigError::RefuseConnection(None)),
        "{error:?}"
    );
    // The user's own file is quoted, with control characters escaped.
    let error =
        users_own(MemoryFiles::new().with_file(USER, "Port \"\u{1b}[31mx\"\n", 1000, 0o600))
            .unwrap_err();
    let shown = error.to_string();
    assert!(shown.contains("x\""), "{shown}");
    assert!(!shown.contains('\u{1b}'), "{shown}");
    let path = PathBuf::from("/h/.ssh/a\u{7}b");
    assert!(
        !ConfigError::BadOwnerOrMode(path)
            .to_string()
            .contains('\u{7}')
    );
}

#[test]
fn canonicalisation_is_reported_as_not_evaluated() {
    let host = import("Host a\n  HostName a.example.org\n  CanonicalizeHostname yes\n")
        .resolve(&Query::new("a"))
        .unwrap();
    assert_eq!(
        host.unevaluated,
        [Unevaluated {
            criterion: "canonicalizehostname".to_owned(),
            argument: "yes".to_owned(),
        }]
    );
}

#[test]
fn algorithm_lists_that_can_widen_the_defaults_are_powers() {
    let config = import(
        "Host wide\n  HostKeyAlgorithms +ssh-rsa\n  CASignatureAlgorithms ssh-rsa\nHost narrow\n  HostKeyAlgorithms -ssh-rsa*\n",
    );
    let wide = config.resolve(&Query::new("wide")).unwrap();
    assert_eq!(
        wide.powers(),
        [
            &Power::HostKeyAlgorithms(AlgorithmList::Append("ssh-rsa".to_owned())),
            &Power::CaSignatureAlgorithms(AlgorithmList::Replace("ssh-rsa".to_owned())),
        ]
    );
    assert!(
        config
            .resolve(&Query::new("narrow"))
            .unwrap()
            .powers()
            .is_empty()
    );
}

#[test]
fn p18_p20_resolving_every_host_of_a_hostile_import_fails_once() {
    // P20: thousands of backtracking patterns before thousands of long host names. One
    // resolution passes its own step allowance; the configuration then fails at once for
    // every host, instead of each host costing the full allowance again.
    let mut names = [String::new(), String::new()];
    for index in 0..9_999 {
        names[index % 2].push_str(&format!("Host {}{index}\n", "a".repeat(100)));
    }
    let [first, second] = names;
    let bundle = MemoryFiles::new()
        .with_file("/h/.ssh/n1", first, 0, 0o644)
        .with_file("/h/.ssh/n2", second, 0, 0o644);
    let star = format!("Host {}b\n", "*a".repeat(50));
    let config = SshConfig::from_bundle(
        &format!("{}Include n1 n2\n", star.repeat(3_000)),
        bundle,
        local(),
    )
    .unwrap();
    let hosts = config.host_names();
    assert_eq!(hosts.len(), 9_999);
    for host in hosts.iter().take(50) {
        let result = config.resolve(&Query::new(host.clone()));
        assert!(matches!(result, Err(ConfigError::TooComplex)), "{result:?}");
    }
    // P18 (a megabyte included fifteen times in a block that never applies) runs out of
    // walking the same way; the unit tests count both with small allowances.
}

#[test]
fn quoted_values_are_cut() {
    let error = users_own(MemoryFiles::new().with_file(
        USER,
        format!("Include ~{}\n", "x".repeat(800_000)),
        1000,
        0o600,
    ))
    .unwrap_err();
    let shown = error.to_string();
    assert!(shown.len() < 400, "{} bytes", shown.len());
    assert!(shown.contains("bytes in all"), "{shown}");
}
