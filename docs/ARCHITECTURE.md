# my-cm architecture

How my-cm is built and why. This is the plan every change follows; a change that needs a
different plan changes this document first. Decisions carry their date; the measurements behind
them are in `research/m0/`, each with a `RESULTS.md` that says how to reproduce it.

## 1. What my-cm is

One window that keeps remote connections (SSH, RDP, VNC) in folders, opens them in tabs, and keeps
their credentials safe; native on Linux, the same on every distribution and desktop. The look and
behaviour are in `docs/DESIGN.md`; the order of work is in `docs/ROADMAP.md`.

Three properties shape everything below, in this order:

1. **No credential leaks**, whatever a server, a shared folder or an imported file does.
2. **A hostile server cannot reach beyond its own session**: not the vault, not the user's files,
   not other sessions.
3. **It feels native and immediate**: keys go to the remote side, screens are smooth, nothing
   blocks the window.

## 2. Processes

```
                         ┌─────────────────────────────── main process: my-cm ────────────────────────────────┐
 Secret Service ◄─D-Bus─►│  interface (draws, reports input)                                                   │
 portals        ◄─D-Bus─►│  core: sources · vault · credential resolution · known hosts · settings · sessions  │
 ssh-agent      ◄─unix──►│  broker: opens sockets, files and folders for workers; signs for SSH auth           │
                         └──────┬──────────────────────┬───────────────────────────┬────────────────────────────┘
                     socketpair │ + fds          socketpair │ + fds               socketpair │ + fds
                         ┌──────▼──────┐        ┌──────▼──────┐              ┌───────▼────────┐
  remote server ◄─TCP───►│ session     │  ...   │ session     │              │ helper:        │◄─HTTPS─► HashiCorp Vault
  (fd from broker)       │ worker      │        │ worker      │              │ vault-client / │          / OpenBao
                         │ (one per    │        │             │              │ import         │
                         │  session)   │        │             │              │                │
                         └─────────────┘        └─────────────┘              └────────────────┘
                       confined: Landlock + seccomp + no_new_privs (+ namespaces where available)
```

### 2.1 The main process

Holds the interface and the core. It owns everything worth stealing (the unlocked vault, the
HashiCorp Vault token, the known-hosts store, the user's files) and therefore **parses nothing a
server wrote**: no protocol, no terminal output, no image codec, no HTTP response from a remote
system. What it does parse:

- the user's own settings and local state;
- **source files**, which may come from a shared folder others can write: parsed with bounds by a
  memory-safe parser (`toml`), size-limited, fuzzed, and shown as plain text (DESIGN principle 7);
- **messages from workers**, which are treated as hostile (a worker may be compromised by its
  server): a bounded, versioned decoder, fuzzed (section 4).

It disables core dumps and ptrace attachment (`PR_SET_DUMPABLE` 0) while the vault is unlocked, and
keeps secrets in zeroising types (`zeroize`, `secrecy`).

### 2.2 Session workers

One process per session (`my-cm-worker`, a separate executable started with `posix_spawn`/`exec`, so
it gets a fresh address space and ASLR layout, never a `fork` of the main process). A worker runs
the protocol (SSH with its terminal, SFTP and tunnels; RDP; VNC), decodes everything the server
sends and produces only: terminal grids and damage, framebuffer damage in shared memory, file
transfer progress, and typed events.

It is confined **before it reads a single byte from the network**:

- `no_new_privs`, all capabilities dropped, `PR_SET_DUMPABLE` 0, core dumps off, every fd closed
  except the ones it was given (`close_range`);
- **Landlock** (ABI ≥ 4 required, newer used when present): no file system access at all, except
  a folder the user explicitly shared with the session (RDP drive redirection, an SFTP download
  target), handed over as a directory fd and allowed by path; no TCP bind or connect; abstract
  Unix sockets and signals scoped (ABI 6);
- **seccomp-bpf** allow-list (built with `seccompiler`): no `socket`, `connect`, `bind`, `open`
  of new paths outside Landlock's rules, `ptrace`, `process_vm_*`, `execve`, `mount`, `bpf`,
  `userfaultfd`, `io_uring`, keyring calls; violations kill the process (`SECCOMP_RET_KILL_PROCESS`)
  and the main process reports "the session was stopped by its sandbox";
- where unprivileged user namespaces are available (not inside Flatpak): new user, mount, PID, IPC
  and network namespaces with no interfaces, as a second wall.

A worker **opens no connections of its own**. The broker in the main process resolves the name,
connects (directly, through an HTTP/SOCKS proxy, or to the RD Gateway) and hands the connected
socket over (`SCM_RIGHTS`). Jump hosts run inside the same worker over the first SSH connection.
Listening sockets for local tunnels are opened by the broker and passed in; connections a remote
tunnel needs to make on this computer are opened by the broker on request, only to the targets
the user configured for that connection.

If the kernel offers neither Landlock nor user namespaces, sessions do not start and Settings →
Security says why; the user can allow reduced isolation (seccomp alone) explicitly, and every
session window then says so in its header.

### 2.3 Helpers

Short-lived confined processes with the same sandbox, for the other untrusted parsing:

- **import**: reads `~/.ssh/config`, `.rdp` files, Remmina, mRemoteNG and Remote Desktop Manager
  exports, CSV (file fds from the file chooser portal), returns validated connection records;
  secrets found in them go straight to the vault through the main process;
- **vault-client**: talks to HashiCorp Vault / OpenBao over HTTPS (socket from the broker, TLS
  in the helper), parses its JSON. It receives the Vault token for one request through a one-shot
  fd and returns the one secret or certificate asked for; it keeps nothing between requests.

### 2.4 Inter-process messages

- A `socketpair(AF_UNIX, SOCK_SEQPACKET)` per worker; one message per packet, at most 64 KiB, so a
  message boundary can never be lost or forged. Bulk data never goes through messages.
- Encoding: `serde` + `postcard`, one `enum` per direction, with a protocol version checked in the
  first message. Every variable-length field has a stated maximum, enforced while decoding.
  Decoders are fuzzed (`cargo fuzz`) in both directions.
- File descriptors (sockets, shared-memory buffers, credentials, folders) travel with
  `SCM_RIGHTS` and are checked on arrival (type, flags, seals, size).
- **Framebuffers**: a `memfd` created by the worker, sized for the remote screen, sealed against
  shrinking and growing (`F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL`) before it is sent, so the
  main process can map it without the risk of `SIGBUS`. Two buffers per session; the worker
  writes into the one the main process released and sends its damage rectangles; the main process
  uploads only those rectangles to the GPU, then releases it. A resize sends new buffers.
- **Terminal grids**: the worker sends changed rows (cells with text, attributes and colours) in
  batches at the display's refresh rate at most; scrollback stays in the worker and is asked for
  by range.
- Back-pressure: a worker that produces faster than the window draws drops intermediate frames,
  never queues them without bound.

### 2.5 Credentials in use

- **Passwords** (SSH, RDP, VNC, keyboard-interactive answers) go to the worker that needs them
  through a one-shot sealed `memfd`, at the moment of use; the worker reads, uses and zeroises.
- **SSH private keys never leave the main process.** The worker asks the main process to sign the
  authentication challenge, as with an ssh-agent; the main process signs only for the session
  that is authenticating, only with the key that connection names, and only during
  authentication. Keys in the user's `ssh-agent` are used the same way, the main process relaying
  the request.
- **Agent forwarding** (off by default, per connection) is relayed by the main process, which can
  ask for confirmation of each use.
- **HashiCorp Vault certificates**: the vault-client helper asks Vault's SSH engine to sign the
  connection's public key; the certificate (public) goes to the worker, the signing still happens
  in the main process.
- **Host keys and certificates**: the worker sends what the server offered; the main process
  decides against its known-hosts store and the pinned certificates, asks the user when needed
  (DESIGN, host key screens) and answers. The worker cannot skip the check: authentication is
  not offered to it before the answer.

## 3. Data

All paths follow the XDG base directories.

| What | Where | Format |
| --- | --- | --- |
| Default source | `$XDG_DATA_HOME/my-cm/connections/` | folders and TOML files (3.1) |
| Other sources | any folder the user adds, local or mounted (NFS, SMB, synced) | same |
| The vault | `$XDG_DATA_HOME/my-cm/vault.mycm` and `vault.mycm.bak` | 3.2 |
| Known hosts | `$XDG_DATA_HOME/my-cm/known_hosts` | OpenSSH format; `~/.ssh/known_hosts` read, never written |
| Pinned certificates | `$XDG_DATA_HOME/my-cm/pins.toml` | per connection id: SHA-256 of the certificate |
| Settings | `$XDG_CONFIG_HOME/my-cm/settings.toml` | TOML, versioned |
| Local state | `$XDG_STATE_HOME/my-cm/state.sqlite` | SQLite: recent connections, window and tree state, per-user overrides |
| Logs | `$XDG_STATE_HOME/my-cm/logs/` | rotating, redacted (section 7) |

### 3.1 Sources

A source is a folder. Every connection is one file `<name>.toml`; every folder is a directory with
an optional `folder.toml` (description, defaults inherited by its connections). Each file carries
`format = 1`, a stable `id` (UUID v7, so a rename or move keeps history and local state), and only
non-secret fields: a credential is named (`credential = "team-deploy"`), never stored.

- **Writes are atomic**: a temporary file in the same directory, `fsync`, `rename`, `fsync` of the
  directory. File names are derived from the connection name, restricted to a safe character set.
- **Changes by others** are noticed with inotify where the file system delivers events and by
  polling (every 10 s, and when the window gains focus) where it does not (NFS, SMB). Each file's
  content hash is remembered; a file that changed while the user edits the same connection opens
  the conflict screen (DESIGN, `conflict.png`); nothing is overwritten silently.
- **Unreachable sources** keep their last read connections, marked offline and read-only, until
  they come back.
- **Limits**: files over 64 KiB, nesting deeper than 32 folders and sources over 100,000 items are
  refused with a message; unknown keys are kept on rewrite (forward compatibility) and shown in
  Advanced.

### 3.2 The vault (decided 2026-12-22, measured in `research/m0/vault-kdf/`)

One encrypted file per user, never in a source. Its specification goes to `docs/VAULT-FORMAT.md`
with test vectors in M2; the decisions:

- **Key hierarchy**: a random 256-bit vault key encrypts the contents. It is stored wrapped by one
  or more key-encryption keys: one derived from the master password with **Argon2id**, one random
  key kept in the Secret Service for "unlock automatically when I log in", later one from a FIDO2
  authenticator (`hmac-secret`). Changing the password rewraps the vault key only.
- **Argon2id** (RFC 9106), version 0x13, 4 lanes, 16-byte random salt, 32-byte output. Default
  cost **256 MiB, 3 passes**; never below RFC 9106's second recommendation (64 MiB, 3 passes),
  which is used only when the machine cannot spare the memory. The parameters are stored in the
  header, so they can be raised later without breaking old vaults.
- **XChaCha20-Poly1305** (192-bit random nonce per write, safe to choose at random) for the
  contents and for each wrapped key, with the whole header as associated data, so any change to
  the header or the contents is detected and the file is refused, never half-read.
- **Contents**: CBOR (RFC 8949, deterministic encoding), versioned, with each credential's kind
  (password, SSH key with passphrase, certificate, API token), its name, notes and timestamps.
- **Writes**: whole file, atomic (temporary file, `fsync`, `rename`), previous version kept as
  `.bak`. Vaults are small (thousands of entries at most); whole-file encryption keeps the format
  simple to specify and to audit.
- **Crates**: RustCrypto `argon2`, `chacha20poly1305`, `zeroize`, `secrecy`; `ciborium` for CBOR.
- **Lock**: by hand, after an idle time (15 minutes by default), and when the screen locks
  (`org.freedesktop.ScreenSaver`/logind `Lock` signal); locking drops the vault key and every
  decrypted secret; open sessions continue.

## 4. Protocols

### 4.1 SSH: `russh` (measured 2026-12-22, `research/m0/protocols/`)

**russh** 0.66 with `ssh-key` and `russh-sftp`, pinned to exact versions. Live against OpenSSH
7.9, 8.3, 8.8 and 10.6 and Dropbear (214 checks): post-quantum key exchange
(`mlkem768x25519-sha256`, OpenSSH 10's default; `sntrup761x25519-sha512`), strict KEX, every
common cipher and MAC, ed25519/ecdsa/rsa-sha2 and ML-DSA keys, encrypted OpenSSH keys, user
certificates, ssh-agent signing, keyboard-interactive, PTY, SFTP, all four forwarding kinds, X11
and agent forwarding, ProxyJump, rekeying and keep-alives work.

What we add, measured as necessary:

- **Our own `known_hosts` matcher** with OpenSSH's semantics (wildcards, negation,
  `[host]:port`, hashed names, `@cert-authority`, `@revoked`, several files), on top of
  `ssh-key`'s parser, tested against `ssh-keygen -F`. russh's own matcher is exact-match only and
  **trusts a key that OpenSSH has `@revoked`**. Estimated 500 to 700 lines.
- **Host-certificate validation** (CA, principals, validity, critical options): russh checks only
  the certificate's type. 150 to 250 lines.
- **A client handler that refuses every channel the server opens unasked**: russh's default
  accepted all six kinds from a hostile server; ours refused them live.
- **A timeout around connect, key exchange and authentication**: russh has none (a frozen server
  was still waited for after 20 s). Keep-alives end a frozen session (measured 5.8 s at 2 s × 2).
- X11 cookie substitution; FIDO keys through ssh-agent first (supported by russh's signature
  format, to be tested with a hardware key), directly later.
- Fuzz targets for russh's packet and key parsing (upstream has none), offered upstream with the
  `known_hosts` matcher and default-deny channels.

`ssh_config` is parsed with **`ssh2-config`** (MIT), which gave the same result as `ssh -G` for
`Include`, `Match originalhost`, `Match host` and negated patterns; `russh-config` refuses a file
starting with `Include` and ignores `Match`. The `ssh -G` comparison stays a regression test.
`ProxyCommand` and `Match exec` from a shared source never run; from the user's own
`~/.ssh/config` they run only after the user approved them in that connection.

russh had 40 GitHub advisories, 36 of them in 2026, found by audits: exact version pins,
`cargo-deny` in CI and prompt updates are part of using it, and the worker's confinement is what
contains the next one.

### 4.2 RDP: IronRDP (measured 2026-12-22, `research/m0/protocols/`)

**IronRDP** 0.19 with `ironrdp-client` as the engine inside the RDP worker, pinned exactly.
Live against xrdp 0.10.7 and FreeRDP's shadow server: TLS, CredSSP with NTLM (a wrong password
is refused before a session opens), EGFX with H.264 (AVC420) and RemoteFX progressive, legacy
bitmaps, keyboard and mouse, resize through Display Control; first frame in 0.4 to 0.8 s on
loopback. Read in the source, not yet run: Kerberos, RD Gateway (`ironrdp-mstsgu`: WebSocket,
HTTP and RPC-over-HTTP transports), multi-monitor, clipboard, audio, drive, printer and USB
redirection, auto-reconnect, server redirection, AVC444. Upstream has about 60 fuzz targets and
no advisories.

Rules for using it, from the measurements:

- Always `CertificateValidation::Strict` with our pinning callback (**the default accepts any
  certificate**), and always a connection timeout (the default is 900 s).
- A `tracing` filter in the worker keeps `ironrdp_connector::credssp` at `info`: at `debug` it
  logs the whole NTLM exchange, enough to crack the password offline. Fixed upstream as well.
- Liveness is ours until upstream has it: IronRDP never advertises heartbeat support, so a frozen
  server left the session open (99 s measured). We advertise it upstream and keep a no-data
  watchdog. 150 to 250 lines.
- The password is a plain `String` in IronRDP; we send a zeroising change upstream and, until
  then, hand it over as late and drop it as early as the API allows.
- Ours to write: smart-card redirection on Linux through PC/SC (1,500 to 2,000 lines), drive
  redirection confined to the chosen folder, the certificate pin store.
- **H.264** (decided 2026-12-22): OpenH264 built from source carries no patent licence, and
  IronRDP's loader accepts only Cisco's own binaries. Order of decoders: the system's hardware
  decoder through VA-API behind IronRDP's `H264Decoder` trait, where the distribution's drivers
  offer H.264 (some, Fedora's Mesa among them, leave it out for patent reasons); otherwise Cisco's OpenH264 binary,
  downloaded on first use only after the user agrees (as Firefox does); otherwise RemoteFX
  progressive, which needs no patent licence and which Windows and xrdp both offer. The decoder
  runs in the confined worker.
- The Windows Server evaluation VM is needed before M5 is done: Kerberos, AVC444, auto-reconnect,
  RD Gateway, licensing and Windows logon errors cannot be tested with xrdp or FreeRDP.

### 4.3 VNC: our own RFB client

RFC 6143 with the encodings Raw, CopyRect, Tight, ZRLE, the pseudo-encodings for cursor and
desktop size, and the security types VeNCrypt (TLS with certificate checks, X.509 and plain over
TLS) and RA2. Plain VNC without TLS is marked in the session header as unencrypted (protocols
skill). Written in M6 by us: the protocol is small, and no maintained Rust client covers it.

### 4.4 Terminal core: `alacritty_terminal` (measured 2026-12-22, `research/m0/terminal/`)

Five cores were measured: `alacritty_terminal`, wezterm's `wezterm-term` (`termwiz` is only its
parser library), `rio-vt`, `vt100` and `avt`, with esctest2 (640 tests each, xterm
expectations), vttest menus 1, 2 and 8, throughput, hostile inputs, property tests and fuzzing.

**`alacritty_terminal`** 0.26, pinned, using only `Term` and its `vte` parser inside the session
worker (not its pty or event-loop modules):

- It answers what an interactive terminal must (device attributes, cursor reports, mode reports,
  kitty keyboard, colour queries through us) and has no screen read-back, no title report and no
  image decoding: less for a hostile server to use.
- Its character widths agree with glibc's `wcwidth`, which programs on the server use, on 19 of
  20 samples (wezterm-term 15, rio-vt 14): fewer broken lines in vim and tmux.
- 33 crates, all permissive, no C or C++, no threads; 101 to 118 CPU instructions per byte
  (3.4 to 5.6 times cheaper than wezterm-term).
- Per-line damage with column bounds, scrollback control, selection, regex search, reflow,
  OSC 8 links, bracketed paste, mouse modes, kitty keyboard, alternate screen, synchronised
  output, true colour.

The price: wezterm-term emulates xterm better (esctest 339 against 278 passes), mostly in
left/right margins (DECSLRM), which alacritty_terminal lacks; it also lacks soft reset (DECSTR),
blink, and cursor save in mode 1049. wezterm-term was not chosen because it is not published on
crates.io, pulls 218 crates including image codecs and starts a thread per terminal. We send the
missing pieces upstream as needed.

Rules, from the measurements:

- The grid is never narrower than 2 columns (a 1-column grid panicked or allocated without bound);
  fixed upstream as well.
- OSC strings and titles are capped by us (an endless OSC string grew to 1 GiB) and combining
  marks per cell are capped (10 million on one cell took 44 s); both sent upstream.
- OSC 52 clipboard writes off by default, never reads; colour and size queries answered from our
  own theme and window; the worker caps its own memory (`RLIMIT_AS`).

## 5. Interface: Qt Quick through cxx-qt (measured 2026-12-22, `research/m0/toolkit/`)

Qt Quick (Qt 6, through `cxx-qt`) against Slint, with the same program and the five tests of
`research/m0/toolkit/SPEC.md`. The owner's rule was that Slint is chosen only if it passes all
five. **Qt Quick stays**, and it would have stayed on an idle machine too:

- **Screen reader (test 3) decides it.** Slint, through AccessKit's Linux adapter, exposes no
  tree item role, no level and no expanded or collapsed state, and its surface is not focusable
  while unfocused; that needs changes in Slint and AccessKit, not in our program. Qt passed 16
  of 17 automatic checks: it reports tree rows as table cells (Qt has no tree item role on
  Linux), with their level added through our own accessibility factory.
- **Remote screen (test 1).** Qt uploads only the damaged rectangles
  (`QRhiResourceUpdateBatch::uploadTexture` with one subresource description per rectangle,
  straight from the `memfd`; 51 GPU read-backs equal to the shared memory), on the render
  thread, at 0.5 to 1.4 ms per frame; the main thread spends 14 to 23 ms per second. Runs taken
  while the machine was 53 to 64 % busy passed every threshold (59.8 fps, p99 22.0 ms, 0.36 %
  dropped); runs at 96 to 98 % busy did not, and there a window showing only a spinner missed
  the target too. Slint redraws the whole window every frame on its Skia OpenGL path.
- **Big tree (test 4).** Qt: 202 to 206 MiB with 10,000 nodes expanded, expand-all 95 ms,
  collapse-all 80 ms, first frame 0.8 s; scrolling p99 above 20 ms under load.
- **Keyboard grab (test 2)** works on KWin with both (the compositor confirms the inhibitor).
  Qt 6.12 has no client support for the inhibit protocol, so the window's `wl_surface` comes from
  a private Qt header.
- **Text input (test 5)**: Qt is set to the standard `text-input-v3` on every desktop
  (`QT_WAYLAND_TEXT_INPUT_PROTOCOL`), not KDE's own v2; verified bound and fed the caret.

The price of Qt, and how it is kept small:

- Two private Qt headers (the Wayland surface for the keyboard grab, the accessibility factory
  for tree levels) live in one small C++ file next to the surface shim, behind a Qt version pin,
  with tests that fail if a Qt update changes them; both are proposed to Qt as public API.
- Qt loads KDE's platform theme and 27 KDE Frameworks libraries unless desktop-settings
  awareness is off; my-cm turns it off and reads light/dark from the Settings portal, keeping
  "no dependency on any desktop" true (318 → 277 shared objects).
- C++ in the main process: the shim and the Qt libraries draw only what we produce.

Decided whatever the toolkit, and kept: all logic and state in Rust (`crates/`); the interface
only draws and reports input. Core events reach the interface thread through a queue; interface
actions become commands sent to the core and never block. Our own controls draw everything
(DESIGN tokens, a `Theme` singleton); fonts are bundled; client-side decorations on every
desktop.

The frame-timing numbers of tests 1 and 4 were taken on a machine 50 to 98 % busy; the decision
does not depend on them.

## 6. Desktop integration

**Application ID `io.github.dogusp.MyCm`** (2026-12-22): reverse-DNS for the public GitHub
repository, as Flatpak and the Desktop Entry Specification ask. The same string is the D-Bus
name, the Wayland `app_id` and X11 `WM_CLASS`, the `.desktop` file name and, later, the Flatpak
ID; the D-Bus object path is `/io/github/dogusp/MyCm`.

Through freedesktop standards and portals only, so it works the same in KDE, GNOME and the rest,
and inside Flatpak:

| Need | How | Crate |
| --- | --- | --- |
| Vault key for automatic unlock, Vault token | Secret Service (D-Bus), or the Secret portal inside Flatpak | `oo7` |
| Notifications while not in front | Notification portal | `ashpd` |
| Choosing files to import, download targets, shared folders | File chooser portal (returns fds) | `ashpd` |
| Light or dark | Settings portal `color-scheme`, with a manual override | `ashpd` |
| Screen lock | logind / ScreenSaver signals | `zbus` |
| `ssh://`, `rdp://`, `vnc://` links | `.desktop` file with `MimeType=x-scheme-handler/…`; open the connect dialog, never connect by themselves | — |
| One instance | a D-Bus name; a second start passes its arguments to the first | `zbus` |
| ssh-agent | `SSH_AUTH_SOCK` | `ssh-agent-lib` or our own client (M3) |

## 7. Errors and logs

- Libraries return typed errors (`thiserror`); the interface turns each into the sentence the
  DESIGN asks for, with the technical chain behind Show log. No panics in library code; a panic
  in a worker ends that session only.
- Logs use `tracing`, with a redaction layer: secret types cannot be formatted (their `Debug` and
  `Display` print `[redacted]`), and fields that carry server text are escaped. Every session has
  its own log, shown by Show log; files rotate and are never shared by the app.

## 8. Code layout

```
crates/
  core/         application state, commands and events, session manager (no toolkit)
  model/        connections, folders, sources: types and validation
  sources/      source folders: file format, atomic writes, watching, conflicts
  vault/        the vault format and crypto
  credentials/  resolution of credential names: own vault, HashiCorp Vault, ask
  ipc/          main ⇄ worker messages, fds, shared buffers
  sandbox/      Landlock, seccomp, namespaces, fd hygiene
  broker/       sockets, files and folders opened for workers
  ssh/          SSH sessions on russh (runs in the worker)
  rdp/          RDP sessions on IronRDP (worker)
  vnc/          our RFB client (worker)
  terminal/     terminal core wrapper, damage, selection, search (worker)
  import/       other managers' formats (helper)
  hashivault/   HashiCorp Vault / OpenBao client (helper)
  platform/     Secret Service, portals, single instance, screen lock
  worker/       the my-cm-worker executable
app/            the my-cm executable: interface and bridge
tools/          test-server containers, scripts
fuzz/           cargo-fuzz targets
```

**One async runtime: tokio** (2026-12-22). russh and IronRDP's async client are built on it, and
`zbus` and `ashpd` run on it through their tokio features, so the core, the workers and the
platform code share one runtime instead of bridging two.

Each crate has its own tests; the dependency direction is one-way (`app` → `core` → the rest;
nothing in `crates/` depends on the interface toolkit).

## 9. Dependencies and supply chain

- Every dependency is chosen for maturity, maintenance, licence and security history, and written
  in this document when it is added. `cargo-deny` checks licences (GPL-3.0-or-later compatible
  only), advisories (RustSec), duplicate versions and sources (crates.io only); `cargo-audit` in
  CI. `Cargo.lock` is committed; features are minimal.
- Rust stable, edition 2024; the minimum supported Rust version is the current stable at each
  release.
- No network access at run time except to the servers the user connects to and the HashiCorp
  Vault the user configured. No telemetry, no update checks.

## 10. Threat model

### 10.1 What is protected

| Asset | Why it matters |
| --- | --- |
| Credentials: passwords, private keys, passphrases, Vault tokens | access to every machine the user manages |
| The vault file and its key | holds the credentials |
| Host-key and certificate trust | a forged one hands the session to an attacker |
| The user's files and other sessions | reachable from a compromised session if it is not confined |
| Session content: what is typed and shown | may contain secrets |
| Shared sources | other people connect with what they say |

### 10.2 Who may attack

| Adversary | Can |
| --- | --- |
| **A malicious or compromised server** | send anything over SSH, RDP or VNC: escape sequences, crafted images and codecs, huge or malformed messages, file names, clipboard data; try to exploit a parser bug |
| **A network attacker** | intercept, change and redirect traffic between my-cm and a server or HashiCorp Vault |
| **A writer of a shared source** (a colleague, or whoever took over their machine) | put any content into connection files: misleading names, hostile host names, `ProxyCommand`-like fields, huge files |
| **A crafted import file** | the same, in other managers' formats |
| **A malicious link** (`ssh://…` on a web page) | ask my-cm to connect somewhere |
| **Another local user** | read files with weak permissions, watch process lists |
| **Thieves of a disk or a backup** | read the vault file offline |

### 10.3 Threats and answers

| Threat | Answer |
| --- | --- |
| A parser bug in a protocol, codec or terminal is exploited by a server | memory-safe Rust parsers, fuzzed; the code runs in a confined worker with no files, no network of its own, no other sessions and no credentials but its own (2.2) |
| A compromised worker attacks the main process | the main process treats worker messages as hostile: bounded decoder, fuzzed; sealed shared memory; no shared address space |
| A compromised worker steals credentials | it never holds private keys (signing in the main process); a password reaches only the worker of that session, at the moment of use |
| A server or network attacker impersonates a host | host keys and certificates checked against our stores, no way to switch the check off; a changed key cannot be accepted in one click (DESIGN principle 6) |
| Terminal output acts outside the screen | dangerous sequences off or filtered (untrusted-remote skill): no clipboard write by default, no reports that echo input, links only on click |
| A shared source or import carries a command | nothing in a source or import runs; commands such as `ProxyCommand` are imported switched off and need the user's approval in that connection |
| A shared source names a credential to exfiltrate it to an attacker's host | credentials are bound to connections by the user: the first time a shared connection uses a credential name with a host it has not been used with before, my-cm asks |
| A link connects silently | links open the connect dialog filled in; they never connect by themselves |
| Offline attack on the vault | Argon2id (256 MiB, 3 passes) and XChaCha20-Poly1305; the vault key is random, the password only wraps it |
| Secrets leak to disk or other processes | zeroising types, no core dumps, `PR_SET_DUMPABLE` 0, no secrets in argv, environment, logs or files; clipboard copies cleared after 30 s and marked sensitive |
| Supply-chain compromise of a dependency | few dependencies, chosen deliberately; `cargo-deny`, `cargo-audit`, committed lock file; workers confined so a compromised protocol crate is still contained |

### 10.4 Out of scope

- Malware running as the same user with the session unlocked: it can read the screen and the
  keyboard (on X11 trivially) and ask the Secret Service; my-cm raises the bar (no dumps, no
  ptrace) but cannot win against it.
- A compromised kernel, root, or a compromised desktop compositor.
- A compromised HashiCorp Vault server: it is trusted for the secrets it holds; my-cm still
  parses its answers only in a confined helper.
- Physical attacks on an unlocked, unattended computer.

### 10.5 Residual risks, said plainly

- The interface toolkit and the GPU driver run in the main process; they render text and images
  we produce, not server data, but they are large C++ code bases.
- RDP's H.264 decoding (when it comes) runs in the worker, in C if it uses the system decoder; the
  sandbox is what protects against it.
- A user can allow reduced isolation on a kernel without Landlock; my-cm then says so on every
  session.

## 11. Decisions

| Date | Decision | Where |
| --- | --- | --- |
| 2026-12-16 | Rust, Linux only, native; the direction (processes, protocols, order) | CLAUDE.md |
| 2026-12-16 | Sources are folders of TOML files; credentials referenced by name | 3.1 |
| 2026-12-16 | HashiCorp Vault / OpenBao over HTTP only | 2.3, 2.5 |
| 2026-12-16 | The look | DESIGN.md |
| 2026-12-22 | Workers open no connections: the broker passes sockets; SSH keys stay in the main process | 2.2, 2.5 |
| 2026-12-22 | IPC: `SOCK_SEQPACKET`, `postcard`, sealed `memfd` framebuffers | 2.4 |
| 2026-12-22 | Vault: Argon2id + XChaCha20-Poly1305, wrapped random key, CBOR contents | 3.2 |
| 2026-12-22 | Desktop integration through portals and Secret Service (`ashpd`, `oo7`, `zbus`) | 6 |
| 2026-12-22 | SSH on russh with our known-hosts matcher, certificate checks, channel refusal, timeouts; `ssh2-config` | 4.1 |
| 2026-12-22 | Terminal core `alacritty_terminal` with our caps on grid width, OSC length and combining marks | 4.4 |
| 2026-12-22 | Interface: Qt Quick through cxx-qt (Slint failed the screen-reader test) | 5 |
| 2026-12-22 | Application ID `io.github.dogusp.MyCm` | 6 |
| 2026-12-22 | One async runtime: tokio | 8 |
| 2026-12-22 | RDP on `ironrdp-client`; H.264 by VA-API, then Cisco's binary with consent, then RemoteFX | 4.2 |
