//! An imported `ssh_config` is written by whoever sent it (ARCHITECTURE section 2.1): reading
//! and resolving it must never panic, hang or grow without bound. The input is a small tree of
//! files held in memory (split at the byte 0x1E): the first is the user's configuration, the
//! last the system's, the others sit where `Include` patterns can reach them (`~/.ssh/c*`,
//! `/etc/ssh/ssh_config.d/*.conf`), some with a mode OpenSSH refuses. An input of odd length
//! is read as an import that came with those files, one of even length as the user's own
//! configuration (one reading per input keeps the fuzzer fast; a mutation that adds or drops a
//! byte crosses over); each host's algorithm lists are applied too. Nothing on this computer
//! is read.
#![no_main]

use std::path::Path;
use std::sync::Arc;

use libfuzzer_sys::fuzz_target;
use my_cm_ssh_config::{LocalContext, MemoryFiles, Query, SshConfig};

const ALGORITHMS: [&str; 3] = ["ssh-ed25519", "ecdsa-sha2-nistp256", "rsa-sha2-512"];

fuzz_target!(|data: &[u8]| {
    let chunks: Vec<&[u8]> = data.split(|&b| b == 0x1e).take(12).collect();
    let mut files = MemoryFiles::new();
    let last = chunks.len() - 1;
    for (index, chunk) in chunks.iter().enumerate() {
        let path = if index == 0 {
            "/h/.ssh/config".to_owned()
        } else if index == last {
            "/etc/ssh/ssh_config".to_owned()
        } else if index % 2 == 0 {
            format!("/h/.ssh/c{index}")
        } else {
            format!("/etc/ssh/ssh_config.d/{index}.conf")
        };
        let mode = if index % 5 == 4 { 0o622 } else { 0o600 };
        files = files.with_file(path, chunk.to_vec(), 1000, mode);
    }
    let local = LocalContext::new("alice", 1000, "/h", "desk.example.org").with_variable("A", "c2");
    let system = (last > 0).then_some(Path::new("/etc/ssh/ssh_config"));
    let config = if data.len() % 2 == 1 {
        SshConfig::from_bundle(&String::from_utf8_lossy(chunks[0]), files, local)
    } else {
        my_cm_ssh_config::fuzzing::load_with_system_from(
            Arc::new(files),
            Path::new("/h/.ssh/config"),
            system,
            local,
        )
    };
    if let Ok(config) = config {
        resolve_all(&config);
    }
});

fn resolve_all(config: &SshConfig) {
    let algorithms: Vec<String> = ALGORITHMS.iter().map(|&name| name.to_owned()).collect();
    let mut hosts = config.host_names();
    hosts.truncate(8);
    hosts.extend([
        "db".to_owned(),
        "192.0.2.1".to_owned(),
        "2001:DB8::1".to_owned(),
    ]);
    for host in hosts {
        if let Ok(resolved) = config.resolve(&Query::new(host.clone())) {
            for list in [
                &resolved.host_key_algorithms,
                &resolved.ca_signature_algorithms,
            ]
            .into_iter()
            .flatten()
            {
                let _ = list.apply(&algorithms, &algorithms);
            }
        }
        let _ = config.resolve(&Query {
            host,
            user: Some("bob".to_owned()),
            port: Some(2222),
        });
    }
}
