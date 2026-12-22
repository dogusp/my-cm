# M0 protocol measurements: russh and IronRDP

What the SSH library (`russh`) and the RDP library (IronRDP) can do today, measured against
throwaway servers in local rootless containers and read from the source of the released crates.
The findings are in [`RESULTS.md`](RESULTS.md); this file says how to reproduce them.

This is research code. It is not part of the product workspace, it is not product code, and
nothing here is a dependency of anything else. Each probe is a standalone Cargo project with an
empty `[workspace]` table and its own `Cargo.lock`, so the measured versions stay pinned.

## What is here

| Path | What it is |
| --- | --- |
| `tools/servers.sh` | builds the images, starts and stops the test servers, generates the throwaway material |
| `tools/images/` | container files and entry points of the test servers |
| `ssh-probe/` | russh 0.66.2 client probe: algorithms, authentication, channels, forwarding, agent, rekey, failures, hostile server, `known_hosts`, `ssh_config` |
| `rdp-probe/` | IronRDP (`ironrdp-client` 0.3.0) probe: connection, TLS pinning, CredSSP, EGFX and H.264, input, resize, failures |
| `results/raw/` | the raw output of the last runs: logs, JSON, first-frame PNG files |

## Test servers

All of them listen on `127.0.0.1` only, on a private podman network `mycm-m0`:

| Container | Server | Port |
| --- | --- | --- |
| `m0-ssh-current` | OpenSSH of Alpine latest (10.x), default algorithms | 22201 |
| `m0-ssh-88` | OpenSSH 8.8 (Alpine 3.15) | 22202 |
| `m0-ssh-83` | OpenSSH 8.3 (Alpine 3.12) | 22203 |
| `m0-ssh-79` | OpenSSH 7.9 (Alpine 3.9) | 22204 |
| `m0-dropbear` | Dropbear (Alpine latest) | 22205 |
| `m0-ssh-rekey` | OpenSSH latest with `RekeyLimit 1M`, used for rekey and failure tests | 22206 |
| `m0-ssh-legacy` | OpenSSH latest with legacy algorithms switched back on (SHA-1 DH, CBC, 3DES, `ssh-rsa`) | 22207 |
| `m0-xrdp` | xrdp 0.10 + xorgxrdp on Fedora, TLS security, EGFX with OpenH264 | 33891 |
| `m0-freerdp-nla` | FreeRDP 3 shadow server on Xvfb, NLA only (CredSSP + NTLM) | 33892 |

`tools/servers.sh start` generates fresh material every time, into
`$XDG_RUNTIME_DIR/my-cm-m0-protocols` (a tmpfs only this user can read): the test user's random
password, a random key passphrase, host keys, a host CA and a host certificate, a user CA, user
keys (plain, encrypted, certificate-only, wrong principal), and a self-signed TLS certificate for
the RDP servers. The folder is mounted read-only into the containers. No secret is put into an
image, an environment variable or a command line, and `stop` deletes the folder. The probes read
`servers.json` from that folder (it holds no secrets, only ports and paths).

## Reproduce

Requirements: rootless `podman`, a Rust toolchain (1.85 or newer, edition 2024), and the
OpenSSH client tools (`ssh`, `ssh-keygen`, `ssh-agent`, `ssh-add`) on the host. The probes use
them as the reference implementation they are compared with.

```bash
cd research/m0/protocols
tools/servers.sh build        # once; pulls alpine and fedora base images
tools/servers.sh start

# SSH: about two minutes; writes the JSON and prints one line per check
cargo run --release --manifest-path ssh-probe/Cargo.toml -- \
    "$(tools/servers.sh state)" results/raw/ssh-probe.json | tee results/raw/ssh-probe.log

# RDP: about five minutes; writes results/raw/rdp-probe.json, PNG frames and a trace log
cargo run --release --manifest-path rdp-probe/Cargo.toml -- \
    "$(tools/servers.sh state)" results/raw | tee results/raw/rdp-probe.log

tools/servers.sh stop
```

Notes:

- Build in release mode. In a debug build the finite-field Diffie-Hellman groups (group16,
  group18, group exchange) take longer than the probe's 15 s per-connection timeout.
- The probes pause, restart and kill test containers on purpose (frozen and vanished server
  tests); they only touch the containers listed above. `PODMAN` overrides the podman binary.
- `M0_ONLY=<prefix>` runs only the RDP scenarios whose name starts with the prefix.
- The RDP probe's trace log filters `ironrdp_connector::credssp` to `info`: at `debug` that
  module logs the whole NTLM exchange, which is enough to attack the password offline (see
  RESULTS.md).
- The SSH probe starts its own `ssh-agent` on a temporary socket and kills it at the end.

## Measured on

2026-12-22, Fedora 45, kernel 7.3.9, podman 6.2.1, rustc 1.100.1, on the host's loopback.
Speeds and times are from this machine and loopback networking; they show orders of magnitude,
not product performance.
