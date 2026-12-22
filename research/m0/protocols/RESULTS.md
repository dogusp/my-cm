# M0 protocol measurements: results

Measured 2026-12-22 on Fedora 45 (kernel 7.3.9, podman 6.2.1, rustc 1.100.1). How to reproduce:
[`README.md`](README.md). Raw output: [`results/raw/`](results/raw/).

Every finding says how it is known:

- **Live**: ran in a probe against a test server in a container; the raw log line is the proof.
- **Source**: read in the source of the released crate (path given); not run.
- **Partial**: works, but with a gap that is named.
- **Missing**: not there; the gap is sized.

Sizes of gaps are **estimates** and are marked as such; every other number is a measurement.

Versions measured (pinned exactly in each probe's `Cargo.toml`): `russh` 0.66.2, `russh-sftp`
4.0.0, `ssh-key` 0.7.1, `russh-config` 0.65.3, `ssh2-config` 0.10.0; `ironrdp` 0.19.0,
`ironrdp-client` 0.3.0, `ironrdp-connector` 0.14.0, `ironrdp-egfx` 0.6.0, `ironrdp-tls` 0.3.2,
`ironrdp-mstsgu` 0.1.2, `sspi` 0.24.0.

Servers: OpenSSH 10.6p2, 8.8p1, 8.3p1, 7.9p1 (Alpine), Dropbear 2026.95, xrdp 0.10.7 with
xorgxrdp (Fedora, OpenH264 2.6.0 encoder), FreeRDP 3.34.2 shadow server (Fedora, NLA only).

## Summary

- **russh is ready for M3** with four things we must add ourselves: our own `known_hosts`
  matcher (russh's is exact-match only and **trusts a key that OpenSSH has `@revoked`**),
  host-certificate validation, a connect timeout, and a client `Handler` that refuses every
  channel the server opens without being asked (russh's default **accepts all six kinds**).
  Everything else in the brief worked live against OpenSSH 7.9 to 10.6 and Dropbear: post-quantum
  key exchange, strict KEX, every common algorithm, all authentication methods including user
  certificates and ssh-agent, PTY, SFTP, all four forwarding kinds, X11, agent forwarding,
  ProxyJump, rekeying, keepalive.
- **For `ssh_config`, use `ssh2-config`** (MIT): it matched `ssh -G` on every host of a test file
  with `Include`, `Match originalhost`, `Match host` and negated patterns. `russh-config` cannot:
  it refuses a file that starts with `Include`, and it ignores `Match`, so the options of a
  `Match` block silently attach to the `Host` block before it.
- **IronRDP is ready for M5** as an engine (`ironrdp-client`). Live: TLS with a pinned
  certificate, CredSSP/NTLM, EGFX with RemoteFX and H.264, legacy bitmaps, keyboard and mouse,
  dynamic resize, typed errors for a vanished server, a changed certificate, a wrong NLA password
  and a connect timeout. To add or fix: **no liveness check** (a frozen server leaves the session
  open forever; measured 99 s and counting), **the password is a plain `String`** (not zeroised),
  **at `debug` level the CredSSP module logs the whole NTLM exchange** (enough to crack the
  password offline), no smart-card redirection on Linux, and the H.264 decoder needs a licensing
  decision (the Cisco-hash loader refuses Fedora's OpenH264).
- xrdp offers EGFX and picks **H.264** when the client offers AVC (OpenH264 encoder), RemoteFX
  otherwise. xrdp has **no CredSSP**; the NLA tests run against FreeRDP's shadow server instead.
  Kerberos, RD Gateway, auto-reconnect, AVC444 and real Windows behaviour need the Windows Server
  evaluation VM (owner task below).

## 1. SSH: russh 0.66.2

### 1.1 Capability table

| Feature | Status | Proof |
| --- | --- | --- |
| **Key exchange** `mlkem768x25519-sha256` (OpenSSH 10 default) | Live | 10.6 negotiated it by default, strict KEX on; Dropbear too (`ssh-probe.log`, `connect`) |
| `sntrup761x25519-sha512` (both names) | Live | needs crate feature `kex-sntrup`; 10.6, Dropbear |
| `curve25519-sha256` (+`@libssh.org`) | Live | default with 7.9, 8.3, 8.8 |
| `ecdh-sha2-nistp256/384/521` | Live | all OpenSSH, Dropbear; implemented but **not in russh's default order** (`src/negotiation.rs`, `Preferred::DEFAULT`) |
| DH group14/16/18-sha256/512, group-exchange-sha256 | Live | 7.9 to 8.8 and the legacy server |
| `mlkem768nistp256-sha256` | Live | legacy server only (OpenSSH 10.6 has it, off by default) |
| `mlkem1024nistp384-sha384` | Source | implemented; Alpine's OpenSSH lacks it, so not run |
| SHA-1 kex (group1, group14-sha1, gex-sha1) | Live | legacy server and 7.9; not in russh defaults (correct) |
| Strict KEX (Terrapin, `kex-strict-c-v00@openssh.com`) | Live | `strict-kex=true` with 10.6 and Dropbear, kept across rekey |
| **Host keys** ed25519, ecdsa-p256, rsa-sha2-512/256 | Live | all servers (Dropbear: rsa-sha2-256 only) |
| `ssh-rsa` (SHA-1) host key | Live | 7.9, 8.3, legacy server |
| `ssh-mldsa44-ed25519` host key and user key | Live | 10.6 (host key announced and proved; user key authenticated) |
| ecdsa p384/p521 host keys | Source | implemented; test servers only had p256 host keys |
| hostkeys-00 (`UpdateHostKeys`) announce + prove | Live | all OpenSSH; 10.6 announces 4 keys incl. ML-DSA |
| **Host certificates** | Partial, live | russh checks the certificate is a host certificate; **the CA, principals, validity and critical options are ours to check** (`Handler::check_server_key`); our check passed on all OpenSSH |
| **Ciphers** chacha20-poly1305, aes128/256-gcm, aes128/192/256-ctr | Live | all OpenSSH; Dropbear: chacha20, aes128/256-ctr |
| aes-cbc, 3des-cbc | Live | legacy server; 3des needs feature `cipher-3des` |
| **MACs** hmac-sha2-256/512 (+etm), hmac-sha1 (+etm) | Live | all OpenSSH; Dropbear: hmac-sha2-256 |
| `umac-64/128` (+etm) | Missing | not implemented; OpenSSH offers them first, but every OpenSSH tested also offers hmac-sha2-etm, so nothing failed |
| Compression `zlib@openssh.com` | Live | all OpenSSH; plain `zlib` is not offered by OpenSSH and was refused (correct) |
| **Auth** none (list methods), password, keyboard-interactive | Live | all OpenSSH; Dropbear has no keyboard-interactive |
| publickey ed25519, ecdsa (encrypted key), rsa (encrypted key, rsa-sha2-512 picked from `server-sig-algs`) | Live | all servers; Dropbear: rsa-sha2-256 |
| Encrypted OpenSSH keys (bcrypt-pbkdf) | Live | `id_ecdsa_enc`, `id_rsa_enc` decrypted with the passphrase |
| User certificates; wrong principal refused | Live | all OpenSSH |
| ssh-agent: key signed by agent, certificate signed by agent | Live | all servers (`AgentClient::connect_uds`) |
| FIDO `sk-ssh-ed25519` / `sk-ecdsa` | Source | russh carries the extra `flags`+`counter` of an sk signature (`write_signature`), so an agent holding an sk key should work; no hardware key here (owner task). Direct use of a FIDO device without an agent: **missing** |
| GSSAPI (`gssapi-with-mic`) | Source | `authenticate_gssapi_with_mic` exists; not run |
| **Channels** exec (stdout, stderr, exit status) | Live | all servers |
| PTY + shell + window-change | Live | resize to 132x43 seen by `stty` on all servers |
| SFTP (russh-sftp 4.0.0) | Live | 16 MiB up and down, SHA-256 equal, stat, rename, readdir, remove, `posix-rename@openssh.com`, `fsync@openssh.com`, all servers; 17 to 99 MiB/s on loopback in the final run (it varies a lot: the same server gave 35 and 134 MiB/s up in two earlier runs) |
| direct-tcpip (local forward) | Live | all servers |
| direct-streamlocal (local Unix socket) | Live | all OpenSSH (Dropbear lacks it) |
| tcpip-forward (remote forward) | Live | all servers |
| streamlocal-forward (remote Unix socket) | Live | all OpenSSH |
| X11 forwarding | Live | all OpenSSH: `x11-req` with a fake cookie, server opened the x11 channel. **Substituting the real cookie is ours** |
| Agent forwarding | Live | all servers, `ssh-add -l` through the forwarded agent |
| ProxyJump (`connect_stream` over direct-tcpip) | Live | to OpenSSH 7.9 and Dropbear through 10.6 |
| **Rekey** server-initiated (RekeyLimit) and client-initiated | Live | 6 key exchanges after 12 MiB with `RekeyLimit 1M`, 7 after `rekey_soon()`; strict KEX kept |
| Keepalive ends a frozen session | Live | `keepalive_interval` 2 s, `keepalive_max` 2: ended in 5.8 s with `Keepalive timeout` |
| Connect timeout | Missing | connecting to a frozen server still waited after 20 s; `Config` has no connect or handshake timeout (`src/client/mod.rs`), ours must wrap TCP + KEX + auth |
| Server killed mid-session | Live | `early eof` at once |
| Server-opened channels never requested | **Unsafe default, live** | the default `client::Handler` accepted x11, auth-agent, forwarded-tcpip, forwarded-streamlocal, session and direct-tcpip from a hostile server; our overrides refused all six (`hostile` rows) |
| **`known_hosts`** (russh `check_known_hosts_path`) | Partial, live | plain, hashed (`ssh-keygen -H`), comma lists and negation worked like OpenSSH. **Wrong**: wildcards (`[127.0.0.*]`), tab-separated fields and leading spaces give "not found"; `@cert-authority` is ignored; **a `@revoked` key followed by a plain line for it is trusted** (OpenSSH refuses); line numbers skip comment lines. API trap: it compares whole `PublicKey` values, comment included, so a key loaded from a `.pub` file never matches |
| `known_hosts` parsing (`ssh-key` `KnownHosts`) | Live | parses markers, patterns and hashed names correctly; it does no matching |
| `ssh_config` with `russh-config` 0.65.3 | Missing | `HostNotFound` for a file that starts with `Include`; without it, `Match` ignored (its options leaked into the previous `Host`), `ServerAliveInterval`, `ForwardAgent`, `CertificateFile` not supported; ~10 keywords only |
| `ssh_config` with `ssh2-config` 0.10.0 | Live | same result as `ssh -G` for all 4 hosts: `Include`, `Match originalhost`, `Match host` after `HostName`, `Host !x *`, `ProxyJump none` (normalised: `ssh -G` prints nothing) |

### 1.2 Maintenance, licence, security (2026-12-22)

| | russh | russh-sftp | ssh2-config | ssh-key |
| --- | --- | --- | --- | --- |
| Licence | Apache-2.0 | Apache-2.0 | MIT | Apache-2.0 OR MIT |
| GitHub | 1990 stars, 109 open issues, 158 commits in the last 6 months (94 by the main maintainer) | 122 stars, 4 open issues | 27 stars, 0 open issues, one maintainer | RustCrypto |
| Releases | 0.65.0 (2026-10-25) to 0.66.2 (2026-12-15) | 4.0.0 | 0.10.0 | 0.7.1 |
| Advisories | 40 GitHub advisories (9 high, 19 medium, 12 low; 36 in 2026); RustSec: RUSTSEC-2024-0450, 2026-0154, 0492 to 0496; russh-cryptovec RUSTSEC-2026-0153; newest GHSA-x27v-4rm5-89m6 (high, host/user certificate type confusion), fixed in 0.66.0 | none found | none found | |
| `unsafe` | 0 in russh (it denies `unwrap`, `expect`, indexing and `panic`); 35 in russh-cryptovec (memory locking); 3 in russh-sftp | 3 | 1 | 0 |
| Fuzzing upstream | none (no fuzz targets in the repository) | none | none | |
| Size | 31,244 lines | 5,681 | 12,637 | 14,046 |

`russh-config` 0.65.3 also had GHSA-xm3f-jwj9-3x8m (ProxyCommand injection). Advisory counts are
from the GitHub advisory database and a clone of the RustSec database; `cargo audit` and
`cargo geiger` are not installed (the `unsafe` counts are a `grep` for `unsafe {`, `unsafe fn` and
`unsafe impl`).

The 2026 advisories show russh being audited heavily this year (most were found by audits, not
exploited). It means: pin exact versions, run `cargo deny` in CI, follow releases closely, and
fuzz the parsers ourselves.

### 1.3 SSH gaps and their size (estimates)

| Gap | Ours or upstream | Size (estimate) | Spec |
| --- | --- | --- | --- |
| `known_hosts` matcher with OpenSSH semantics: wildcards `*` `?`, negation, `[host]:port`, hashed names, `@cert-authority`, `@revoked`, several files, `UpdateHostKeys` learning | ours, offered upstream to replace `keys::known_hosts` (241 lines) | 500 to 700 lines + property tests against `ssh-keygen -F` | `sshd(8)` "SSH_KNOWN_HOSTS FILE FORMAT", OpenSSH `hostfile.c`, `match.c` |
| Host certificate validation: CA from `@cert-authority`, type, principals, validity window, critical options, revocation | ours | 150 to 250 lines | OpenSSH `PROTOCOL.certkeys` |
| Client `Handler` refusing all unrequested server-opened channels | ours (overrides, measured working); upstream: propose default-deny | 60 lines | RFC 4254 5.1, 6.3.2, 7.2 |
| Connect and authentication timeout | ours (tokio timeout around connect and auth) | 30 lines + tests | |
| X11 cookie substitution (fake cookie to the server, real one locally) | ours | 150 to 250 lines | RFC 4254 6.3 |
| FIDO keys without an agent (`sk-*` through libfido2 or a Rust CTAP2 crate) | ours, offered upstream | 800 to 1,500 lines | OpenSSH `PROTOCOL.u2f` |
| `umac-64/128` | not needed now | 400 lines if ever | RFC 4418 |
| Fuzz targets for russh's packet and key parsing | ours, offered upstream | 200 lines of harness | |

## 2. RDP: IronRDP 0.19 / ironrdp-client 0.3

### 2.1 Live results

`rdp-probe` against xrdp (TLS security) and FreeRDP's shadow server (NLA only), all with
`CertificateValidation::Strict` and a validation callback that pins the SHA-256 of the test
certificate (the callback runs only when normal validation fails; it was called with
`CaUsedAsEndEntity` / `UnknownIssuer` for the self-signed certificate).

| Scenario | Result (from `results/raw/rdp-probe.log`) |
| --- | --- |
| EGFX, H.264 decoder (OpenH264 built from source) | connected 436 ms, first frame 809 ms, xrdp's session desktop at 1,217 ms; **7 H.264 frames decoded**; xrdp log: `Matched H264 mode`, EGFX capability version 10.7 |
| ... mouse move | 4,455 pixels changed (xeyes followed the pointer) |
| ... keyboard | scancodes typed `m0` into xterm (295 pixels changed, `rdp-egfx-h264-after-input.png`); the two Unicode key events (`ü€`) did not appear: xrdp needs an input method for Unicode events, so this does not show an IronRDP fault (inconclusive) |
| ... resize to 1280x720 (Display Control) | new frame size 1280x720, `DesktopSize` event (`rdp-egfx-h264-after-resize.png`) |
| EGFX without H.264 | xrdp picked RemoteFX (progressive, `WireToSurface2`); first frame 612 ms, desktop 958 ms |
| Legacy (no EGFX) | xrdp RemoteFX surface bits; first frame 790 ms, desktop 829 ms |
| Changed certificate (callback refuses) | refused: `ConnectionFailure: [TLS upgrade] custom error` |
| Strict, no callback, self-signed | refused, same error |
| Wrong password, TLS security (xrdp) | **a session opens**: xrdp shows its own login log screen (`rdp-wrong-password-frame.png`). With TLS-only security the password is checked inside the session, so no client can fail early; only NLA fails early |
| NLA (CredSSP + NTLM), FreeRDP shadow | connected 189 ms, first frame 419 ms, 2 H.264 frames |
| NLA, wrong password | refused before the session: `ConnectionFailure: [CredSSP] CredSSP` (typed, but the reason is not given) |
| NLA-only server, client without CredSSP | refused: `negotiation failure: server requires Enhanced RDP Security with CredSSP` |
| Server killed mid-session | `Terminated with error: [read frame]` at once |
| Server frozen mid-session | **session still open 99 s later**: no liveness check |
| Connect to a frozen server, `with_connection_timeout(10 s)` | `connection timeout ... the X.224 negotiation was still running` after 10.26 s (default is 900 s) |
| Connection cut, auto-reconnect enabled | not resumed: xrdp sends no auto-reconnect cookie and ironrdp-client only retries with one (0 attempts). Needs Windows |
| `OpenH264Decoder::from_library_path(/usr/lib64/libopenh264.so.8)` | **refused**: `Invalid hash`. It only loads Cisco's own release binaries; Fedora's `openh264` package has a different hash |

xrdp offers no auto-reconnect cookie and no CredSSP. Its EGFX capability confirmation (version
10.7) allows AVC444, but the probe counted H.264 frames without telling AVC420 from AVC444, so
AVC444 is not shown to work; that and the rest need the Windows VM.

### 2.2 Capability table

| Feature | Status | Proof |
| --- | --- | --- |
| Connection sequence (X.224, MCS, capabilities, finalisation) | Live | all scenarios |
| TLS (rustls) | Live | TLSv1.3 `TLS_AES_256_GCM_SHA384` in xrdp's log |
| Certificate check: `Strict` + callback for pinning | Live | changed pin and strict-only refused. Note: **the default is `DangerouslyAcceptInvalidCertificate`** (`ironrdp-tls` `CertificateValidation`), so we must always set `Strict` |
| CredSSP / NLA with NTLM (sspi-rs) | Live | FreeRDP shadow, right and wrong password |
| CredSSP with Kerberos | Source | `CredsspAuth::Negotiate(Some(KerberosConfig))` / `Kerberos`; needs a KDC (Windows VM or a Samba AD container later) |
| Standard RDP security (RC4) | Source | `enable_standard_rdp_security`; we should leave it off |
| Remote Credential Guard, Restricted Admin | Source | experimental |
| Smart-card logon (PIN via CredSSP) | Source | `Credentials::SmartCard` |
| EGFX (MS-RDPEGFX): RemoteFX progressive, planar, ClearCodec, uncompressed, alpha | Live (RemoteFX progressive) / Source (others) | decoders in `ironrdp-egfx`, `ironrdp-graphics` |
| EGFX AVC420 | Live | xrdp H.264, FreeRDP H.264 |
| EGFX AVC444 / AVC444v2 | Source | decoder present and advertised; xrdp's confirmed capability (10.7) allows it, but the probe did not tell AVC444 frames from AVC420 |
| H.264 decoder: bring-your-own | Source | `H264Decoder` trait (decode, submit/poll, YUV420 output); a VA-API or other decoder can plug in |
| Legacy bitmaps, RemoteFX surface bits | Live | legacy scenario |
| Keyboard scancodes, mouse | Live | input scenario |
| Unicode keyboard events | Inconclusive | sent; xrdp did not render them |
| Touch, pen (MS-RDPEI) | Source | `RdpInputEvent::Touch`, `Pen` |
| Relative mouse | Source | |
| Display Control resize (MS-RDPEDISP) | Live | 1280x720 |
| Multi-monitor layout | Source | `RdpInputEvent::MonitorLayout`, `MonitorLayout` events |
| Clipboard (MS-RDPECLIP) incl. files | Source | `ironrdp-cliprdr-native` has Linux backends (Wayland data-control, X11), 3,631 lines |
| Audio out (MS-RDPEA, rdpsnd) | Source | `ironrdp-rdpsnd-native` via `cpal` (ALSA on Linux) |
| Audio in (MS-RDPEAI) | Source | |
| Drive redirection (MS-RDPEFS) | Source | Linux backend `ironrdp-rdpdr-native` `nix` (2,049 lines; `openat2` per component, no symlinks, no mount crossing); the upstream viewer wires it only on Windows |
| Printer redirection | Source | Linux via CUPS `lp` |
| Smart-card redirection (MS-RDPESC) | **Missing on Linux** | protocol layer present (`ironrdp-rdpdr` `pdu/esc`), but the `nix` backend's `handle_scard_call` returns nothing; the Windows backend is 1,738 lines of WinSCard |
| USB redirection | Source | `ironrdp-rdpeusb-native` (nusb) |
| RD Gateway (MS-TSGU) | Source | `ironrdp-mstsgu` 0.1.2: HTTPS WebSocket transport, legacy HTTP, RPC-over-HTTP; NTLM, Negotiate, Basic. No UDP, no smart-card or PAA gateway auth |
| RDCleanPath | Source | Devolutions' own proxy PDU for browsers and Devolutions Gateway (the gateway makes the TCP+TLS connection). Not MS-TSGU, not needed by us |
| Auto-reconnect (cookie based) | Source | `RdpClient::with_auto_reconnect`; not exercisable with xrdp |
| Server redirection (load balancing) | Source | `ServerRedirected` event |
| Licensing | Live (no licence needed with xrdp) / Source | licensing PDUs handled in the connector |
| Heartbeat (MS-RDPBCGR 2.2.16.1) | **Missing** | received PDUs are only logged; the client never advertises `SUPPORT_HEART_BEAT_PDU`, so Windows will not send them |
| Typed errors | Partial, live | all failures ended in `ConnectionFailure` or `Terminated`; but a refused certificate and a wrong NLA password read only "custom error" / "CredSSP" |
| Password handling | **Partial** | `ConfigBuilder::with_password(impl Into<String>)`, `Credentials::UsernamePassword { password: String }`: redacted in `Debug`, **not zeroised**; kept for the session's life for reconnects |
| Logging | **Unsafe at debug** | `ironrdp_connector::credssp` at `debug` logs every `TsRequest`: the NTLM AUTHENTICATE message (a NetNTLMv2 response, crackable offline) and the encrypted credentials. The probe filters it to `info` |

### 2.3 Maintenance, licence, security (2026-12-22)

IronRDP: MIT OR Apache-2.0; 3,441 stars, 108 open issues, 1,145 commits in the last six months
(Marc-André Moreau 377, Greg Lamberson 195, Benoît Cortier 186, more contributors); Devolutions
uses it in its own products. **No advisories** for IronRDP or sspi-rs in GitHub or RustSec.
About 60 fuzz targets upstream (PDUs, EGFX, RemoteFX, AVC, ZGFX, clipboard, USB...).
`openh264-sys2` had RUSTSEC-2025-0008 (fixed in 0.8; we measured 0.9.10).

`unsafe` (same grep as above): 0 in `ironrdp-pdu`, `-connector`, `-session`, `-graphics`, `-egfx`,
`-tls`, `-mstsgu`; 17 in `ironrdp-client` (Windows/Azure/WSL integrations); 154 in
`ironrdp-cliprdr-native` and 228 in `ironrdp-rdpdr-native`, nearly all in Windows and macOS code
(1 in the Linux drive backend); 32 in sspi. Sizes: `ironrdp-client` 31,843 lines,
`ironrdp-pdu` 37,754, `ironrdp-egfx` 17,298, `ironrdp-mstsgu` 16,387, sspi 49,043. The suite is
81 crates; `ironrdp-client` 0.3 is young and broad (Azure Virtual Desktop, Windows 365, WSLg,
Hyper-V sockets), so its API will move.

### 2.4 RDP gaps and their size (estimates)

| Gap | Ours or upstream | Size (estimate) | Spec |
| --- | --- | --- | --- |
| Liveness: advertise heartbeat support, watch the period, warn at `count1`, reconnect at `count2`; plus a no-data watchdog for servers without heartbeat | upstream (flag + timer), ours (policy) | 150 to 250 lines | MS-RDPBCGR 2.2.1.3.2 (`earlyCapabilityFlags`), 2.2.16.1 |
| Zeroised password in `Credentials` and `ConfigBuilder` (`Zeroizing<String>` or `secrecy`) | upstream (breaking API change) | 100 lines | |
| CredSSP debug logging: log message types, not contents | upstream; meanwhile a fixed `tracing` filter in our worker | 30 lines | |
| Specific error kinds for certificate refusal and CredSSP failure (NTSTATUS such as `STATUS_LOGON_FAILURE`) | upstream | 100 lines | MS-CSSP 2.2.1 `errorCode` |
| Smart-card redirection on Linux through PC/SC (`pcsc` crate, pcsc-lite) | ours, offered upstream | 1,500 to 2,000 lines | MS-RDPESC |
| H.264 decoding we may ship (see 3.2) | ours | 300 to 600 lines (VA-API or loader) | MS-RDPEGFX 2.2.4.4 |
| Drive redirection wired and confined to the chosen folder in our worker | ours | 200 lines + live tests | MS-RDPEFS |
| Certificate pinning store (trust on first use, fingerprint comparison, changed-certificate stop) | ours | 200 lines | |

## 3. Recommendations

### 3.1 SSH

1. Keep **russh** (with `ssh-key`, `russh-sftp`), pinned to exact versions, `cargo deny` in CI.
2. Before any SSH connection code: our own `known_hosts` module with OpenSSH semantics, tested
   by property tests against `ssh-keygen -F` and `ssh -G`; our own host-certificate validation;
   a `Handler` that refuses every unrequested server-opened channel (measured necessary: the
   default accepts all of them).
3. Wrap connect + KEX + authentication in our own timeout; turn on keepalive (default 15 s × 3
   is a reasonable start; the measured detection was interval × (max + 1)).
4. Parse `ssh_config` with **`ssh2-config`** (vendor or fork if its single maintainer stops);
   never run `Match exec` or `ProxyCommand` from a file in a shared source; for the user's own
   `~/.ssh/config` show the command before running it. Keep the `ssh -G` comparison as a
   regression test.
5. Offer upstream: default-deny channel opens, the `known_hosts` matcher, fuzz targets.
6. FIDO: through ssh-agent first (expected to work per source; owner test below); direct FIDO
   later.

### 3.2 RDP

1. Use **`ironrdp-client` as the engine** in the RDP worker, pinned; always
   `CertificateValidation::Strict` plus our pin callback; always set `with_connection_timeout`
   (default 900 s).
2. In our worker: a `tracing` filter that keeps `ironrdp_connector::credssp` at `info` or less;
   send the password upstream fixes (zeroising, logging) early.
3. Liveness: contribute heartbeat support upstream; until then our own watchdog.
4. **H.264 is a decision for the owner, with a recommendation**: OpenH264 built from source
   (`openh264-bundled`) works but carries no patent licence; the loader only accepts Cisco's own
   binaries (Fedora's was refused). Recommended: a decoder through the system's hardware video
   API (VA-API) behind IronRDP's `H264Decoder` trait, falling back to Cisco's binary downloaded
   on first use with the user's consent (as Firefox does), and RemoteFX / progressive (no
   patents involved) as the fallback when neither is there. The `openh264` crate has
   `from_blob_path_unchecked` (unsafe, no hash check) for a distribution-built library; that is
   an option only inside the confined worker.
5. Smart-card redirection on Linux is ours to write (PC/SC); plan it after M5's core.
6. The Windows Server VM is needed before M5 is called done: Kerberos, AVC444, auto-reconnect,
   RD Gateway, licensing and real Windows logon errors cannot be tested with xrdp or FreeRDP.

### 3.3 Alternatives (not recommended now)

- **SSH**: `libssh2` or `libssh` bindings (C, mature, but C parsing server data in our
  process, and no PQ KEX in libssh2); `thrussh` (dead, russh is its fork); OpenSSH as a child
  process (rejected by the owner's decision to embed every protocol).
- **RDP**: FreeRDP through FFI (most complete, but C, and the plan chose memory safety); no
  other Rust RDP client is maintained.

## 4. Owner tasks (need the owner's hands)

### 4.1 Windows Server evaluation VM under KVM (not created by the agent)

Needed for Kerberos, AVC444, auto-reconnect, RD Gateway, licensing and Windows logon errors.

1. Install the virtualisation tools (needs `sudo`):
   `sudo dnf install @virtualization` and `sudo systemctl enable --now virtqemud.socket`
   (on Fedora the modular libvirt daemons are used), then add yourself to the `libvirt` group
   and log in again.
2. Download the **Windows Server 2025 Evaluation** ISO (180 days, free) from the Microsoft
   Evaluation Center, and the `virtio-win` ISO from the Fedora virtio-win project.
3. Create the VM (system libvirt, default NAT network; the host reaches it on its
   192.168.122.x address):
   ```bash
   virt-install --connect qemu:///system --name m0-winsrv --memory 4096 --vcpus 2 \
       --disk size=64,bus=virtio --cdrom <path to the Windows Server ISO> \
       --disk <path to virtio-win.iso>,device=cdrom --os-variant win2k25 \
       --network network=default,model=virtio --graphics spice
   ```
   (`osinfo-query os | grep win2k` shows the right `--os-variant` if `win2k25` is not known.)
   Install "Desktop Experience"; load the virtio storage driver from the second CD.
4. In the VM, PowerShell as Administrator:
   ```powershell
   Set-ItemProperty -Path 'HKLM:\System\CurrentControlSet\Control\Terminal Server' -Name fDenyTSConnections -Value 0
   Enable-NetFirewallRule -DisplayGroup 'Remote Desktop'
   New-LocalUser -Name tester -Password (Read-Host -AsSecureString 'Password')
   Add-LocalGroupMember -Group 'Remote Desktop Users' -Member tester
   ```
   For AVC444: Group Policy, Computer Configuration > Administrative Templates > Windows
   Components > Remote Desktop Services > Remote Desktop Session Host > Remote Session
   Environment: enable "Prioritize H.264/AVC 444 graphics mode for Remote Desktop Connections".
5. Later, for RD Gateway and Kerberos: make the VM a domain controller
   (`Install-WindowsFeature AD-Domain-Services`) and add the gateway role
   (`Install-WindowsFeature RDS-Gateway -IncludeManagementTools`); a second step, not needed for
   the first round.
6. Take a snapshot (`virsh snapshot-create-as m0-winsrv clean`) and tell the lead the VM's
   address. Put the test password into a file under `$XDG_RUNTIME_DIR` with mode 0600 for the
   probes; do not paste it in a chat or a command line.

### 4.2 Others

- **FIDO**: with a FIDO2 security key, create `ssh-keygen -t ed25519-sk` and
  `-t ecdsa-sk` keys, add them to `ssh-agent`, and let the SSH probe authenticate with them
  against `m0-ssh-current` (the key needs a touch, so it cannot run unattended).
- Optional tools for the next round (no `sudo` needed, `cargo install`): `cargo-audit`,
  `cargo-deny`, `cargo-geiger`, `cargo-fuzz`.

## 5. What was not measured

- Kerberos, RD Gateway, auto-reconnect, AVC444, Windows licensing and logon errors: no server
  here offers them (owner VM).
- FIDO keys (no hardware), GSSAPI, `mlkem1024nistp384` (server lacks it), ecdsa p384/p521 host
  keys (no such keys on the servers).
- Clipboard, audio, drive, printer, USB and multi-monitor in RDP: read from source only; they
  need the session worker and interface that come in M5.
- Throughput of the RDP paths and frame rates: the probe measured time to the first frame and
  correctness, not sustained frame rate.
- Speeds are from loopback on one machine and vary a lot between runs (SFTP: 17 to 375 MiB/s over all runs).
