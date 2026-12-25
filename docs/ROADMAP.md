# my-cm roadmap

The order of work, what each milestone delivers and how we know it is done. A milestone is done
only when every layer of it (core, interface, tests including live tests, docs, CI) is finished to
production quality; it is marked done here in the change that finishes it. The plan behind it is
`docs/ARCHITECTURE.md`; the look is `docs/DESIGN.md`.

Progress is tracked here and nowhere else (no issue tracker for now).

## M0: decisions and measurements (done 2026-12-22)

- [x] The approved screens written into `docs/DESIGN.md` (2026-12-22)
- [x] `docs/ARCHITECTURE.md` with the threat model, every decision with its measurement
- [x] Interface toolkit: Qt Quick (cxx-qt), by the five tests (`research/m0/toolkit/`); Slint failed
  the screen-reader test
- [x] Terminal core chosen by esctest/vttest, robustness and throughput (`research/m0/terminal/`,
  2026-12-22: `alacritty_terminal`)
- [x] What russh and IronRDP support, live-tested; the gaps sized (`research/m0/protocols/`,
  2026-12-22)
- [x] Vault KDF cost measured (`research/m0/vault-kdf/`)
- [x] Skills point to the decisions (ARCHITECTURE sections 4 and 5); each skill gains its details in
  the milestone that first uses them

**Done when** every "pending" in ARCHITECTURE is replaced by a decision with its numbers.

## M1: skeleton (in progress, started 2026-12-22)

The workspace of `docs/ARCHITECTURE.md` section 8, building and tested in CI:

- the window with our title bar, tab strip, connection pane, status bar, light and dark, keyboard
  and accessibility from the first screen (DESIGN tokens and controls);
- the worker executable, its sandbox (Landlock, seccomp, namespaces) with tests that prove each
  rule (a forbidden call kills the worker; a file outside the allowed folder cannot be opened);
- the IPC crate with fuzz targets both ways, sealed shared memory, fd passing;
- the broker opening sockets for a worker;
- CI on GitHub Actions: fmt, clippy, tests, `cargo-deny` (licences, RustSec advisories daily, sources), fuzz smoke runs;
- the single-instance D-Bus name and the `.desktop` file.

**Done when** an empty my-cm window opens on KDE and GNOME (Wayland and X11), a test worker runs
confined, and CI is green.

## Where the work stopped (2026-12-22, pushed unchecked at the owner's request)

The commit that carries this note holds work in progress, pushed as it stood without the
pre-commit checks; CI may be red until it is finished:

- **Vault-client helper** (crates/ipc `vault.rs`, `secret_fd.rs`, `wiped.rs`; broker `listen.rs`
  and `open_addresses`; core `vault/`; platform `secret_service.rs`; worker `vault_client.rs`;
  fuzz `ipc_vault_client`). Built and tested by its agent; the security review found no
  blocker; its fixes were half done when stopped. Still to do, all of them:
  1. (medium) a 403 from revoke-self or renew-self is not proof the token is dead: ask
     lookup-self; revoke then reports NotRevoked, renew keeps the token and reports "renewal not
     permitted" (`core/src/vault/account.rs` `refused()`, `sign_out`, `renew`, `resume`), and
     ARCHITECTURE 4.5 says so;
  2. the Secret Service `dh-ietf1024-sha256-aes128-cbc-pkcs7` session, `plain` only on
     NotSupported (`platform/src/secret_service.rs`), and ARCHITECTURE 6's "can read the
     keyring anyway" corrected;
  3. no keyring prompt from background renewal; 4. a renewal ttl of 0 means Expired, and a
     floor between renewals; 5. `http://localhost` and `::1` in 10.5, a warning on the sign-in
     screen; 6. a new sign-in aborts the old renewal before storing; 7. sign-out state set only
     once the outcome is known, both failures reported; 8. an unconsumed sender `SecretFd`
     zero-filled on drop; 9–10. residual risks in 10.5;
  then check KWallet's ksecretd (and KeePassXC) from a non-dumpable process on a private bus
  only. Known now: `cargo fmt` differs in `core/tests/secret_service_live.rs`; one workspace
  clippy run failed on `broker/tests/connect.rs` (`open_addresses` not found) while the crate
  alone passed, cause not found yet.
- **Imports** (`crates/import`, `docs/import-csv.md`, fuzz `import_*`): finished by its agent
  (tests, clippy, 60 s fuzz per format); its one full security review was stopped and is to be
  run again, then fixes, a fix-look, and the import helper role and screen.
- **Window tests to the on-screen rule** (CLAUDE.md "On the computer's own screen",
  2026-12-25): `app/tests/lifecycle.rs` forces `QT_QPA_PLATFORM=offscreen` and `app/tests/qml.rs`
  defaults to it. With `MY_CM_ON_SCREEN=1` they are to run on this computer's screen, in a
  display of their own shown as a window (a nested `kwin_wayland --wayland-display=…`, never
  `--virtual`) with a private bus, `HOME` and `XDG_*` folders; offscreen only without the switch
  (CI). Written first, then run in the next build round.
- **Next after those**: names once per folder and the SSH host-key fields in crates/model; the
  editor and local state in the app; drawings for the import screen, the approval card's
  states and the connect-time questions, the sign-in and credential-picker screens.

## M2: connections, vault, imports (core crates started 2026-12-22, in parallel with M1)

- Sources: the default folder, adding and moving sources, TOML format with `format = 1`, atomic
  writes, inotify and polling, offline sources, conflicts (DESIGN `conflict.png`).
- The connection tree, filter, editor (SSH, RDP, VNC fields), context menu, delete with undo.
  - [x] The tree in the main window (2026-12-22, DESIGN "The connection pane"): sources as
    sections (reading, offline and read-only marked), folders first in natural order, live
    changes from the sources' watchers (`app/src/library.rs`), a flat Qt list model fed by a
    row diff with the state in Rust (`app/src/view/tree.rs`), levels and expanded state for
    screen readers (`cpp/treerow.h`, `cpp/qtprivate.cpp`), the WAI-ARIA tree keyboard with
    type-ahead, the filter, the context menu, rename (F2), duplicate (Ctrl+D), copy the
    address, delete with Undo in the in-window message, empty states, light and dark.
  - [ ] The editor (`editor.png`, `editor-rdp.png`, `editor-tunnels.png`, and its Terminal,
    Files and Advanced pages drawn and approved 2026-12-22: DESIGN "The M2 screens"), and with
    it New connection, Edit (Alt+Enter) and the empty state's buttons. Per-user overrides
    (appearance and habits) go to local state keyed by (source, id), never into the file;
    keep-alive 30 s × 3 by default; no connect timeout or algorithm lists per connection.
  - [ ] Move to and Copy to another source (`move-to.png`, approved 2026-12-22): no move or
    copy held for an offline source; a connection others use as their jump host listed before
    a move to another source, with Copy here as the default (see `crates/core` below).
  - [ ] Names once per folder (decided 2026-12-22, DESIGN "Names"; the model and
    `crates/sources` allow duplicates today): compare names in NFC under full, locale-free case
    folding, write names in NFC; refuse a taken name in rename, new, duplicate ("(copy 2)"),
    move and copy; imports add " (2)"; a duplicate written by someone else is loaded and marked
    "same name as another", never refused or renamed. Unicode normalisation and case folding
    need a dependency, chosen by ARCHITECTURE 9 (maturity, licence, advisories) and kept in
    step with the Unicode version of the rest. Tests: canonical-equivalent and case variants
    (property test), the Turkish dotted and dotless I under the default folding, a share holding
    a duplicate.
  - [ ] Sessions from the tree (Open, Open beside, Connect as someone else; M3) and the
    session marks fed by the session manager.
  - [ ] Sources other than the default (the settings screen) and the status bar's source text.
    Adding and moving a source as decided 2026-12-22 (DESIGN "Adding and moving a source"): a
    local source id kept in the settings, so local state survives a move; the name filled from
    the folder and edited in place; an existing my-cm folder opened as it is, an empty one made
    a new source, unknown files left alone, a folder that is, holds or lies inside a source
    refused; Move… copies to an empty folder, verifies each copy by content, then switches, and
    never deletes the old folder.
  - [ ] Deleting a folder that holds files my-cm does not show: refused with a message now; the
    confirmation listing them (`delete-folder.png`) was approved 2026-12-22 and is to be built.
  - [ ] Draw, owner approves, then build: the approval card's "Allowed on … · Withdraw" state
    and the approval question at connect time, with the credential questions asked at connect
    time (DESIGN "Not drawn yet").
- Local state (ARCHITECTURE 3.4): what is never shared, keyed by (source local id, connection
  id).
  - [x] The store `crates/state` (2026-12-22): one SQLite file (`rusqlite`, bundled SQLite
    3.55.0) with recent connections, window and tree state, per-user overrides, switches (the
    line-break paste question), approvals of powers with Withdraw, credentials allowed for a
    service, host and port; versioned migrations (a newer schema refused unchanged, a schema
    other than its version's not ours), 0600 in a 0700 folder checked like the vault's,
    write-ahead log (rollback journal on network file systems), `FULL` for writes that take a
    permission away or make a check stricter, SQLite's limits lowered and extension loading off,
    damaged files moved aside so approvals are asked again (only while no other handle holds
    the lock file; files that never held data removed, unreadable ones refused);
    `my_cm_model::SourceId`. Unit, property, migration (a frozen fixture per version), damage,
    lock and concurrency tests; the security review's findings fixed the same day.
  - [ ] Used by the app and the core: the source list in the settings with each source's
    `SourceId`; the window, pane and tree saved (debounced) and restored; recent connections
    recorded by the session manager; the editor's Terminal and Files pages reading and writing
    overrides; the approval card and the connect-time questions on approvals and credential
    uses; forgetting a connection after its Undo ends and a source when it is removed; the
    message after a recovery, and a store in memory when the file is newer, unusable or in
    use by another my-cm while damaged; the store opened only after the single-instance name
    is taken.
- The vault: format spec (`docs/VAULT-FORMAT.md`) with test vectors, first start, unlock, lock on
  idle and screen lock, Secret Service unlock, credentials settings, credential names and their
  set-up (DESIGN `credentials.png`, `setup-name.png`).
  - [ ] Inside Flatpak, the vault key through the Secret portal (ARCHITECTURE 6): the main
    process makes a pipe and sends its write end through the portal helper in the one helper
    message type that may carry a descriptor (typed, documented, the protocol version raised);
    the helper hands it to `RetrieveSecret` and closes its copy unread; the main process reads
    the key from the read end. No secret passes through the helper; a test proves the helper
    never reads the descriptor. The rules of ARCHITECTURE 6: `RetrieveSecret` only through a
    helper started for that call and ended after it; the portal key only ever opens a separate
    automatic-unlock slot, enrolled or replaced only right after a master-password unlock at
    the user's request; a key that does not open the existing slot is refused and the master
    password asked, the slot untouched. The pipe does not protect against an exploited or traced
    helper (it can read the key or choose it at enrolment): written in ARCHITECTURE 10.5.
- HashiCorp Vault / OpenBao: sign-in (OIDC, LDAP, user name, token), KV v2 secrets, the
  vault-client helper; live tests against both in containers.
  - [x] The client library `crates/hashivault` (2026-12-22, ARCHITECTURE 4.5): KV v2 read,
    versions, metadata and listing; SSH certificate signing with the certificate checked;
    sign-in by token, userpass, LDAP and OIDC (loopback callback); renew, revoke, lease; TLS
    with the system store or a chosen CA; namespaces and custom mounts. Unit, property and
    fake-server tests, the `hashivault_answers` fuzz target, and live tests
    (`tools/hashivault-live.py`) against Vault 2.2.3, OpenBao 2.7.4, a TLS Vault, Dex and
    glauth.
  - [x] The `vault-client` role of `my-cm-worker` and its IPC messages (2026-12-22, ARCHITECTURE
    4.5, "The vault-client helper"), the broker's fixed-address connect and loopback listener
    for the OIDC callback, the core's `VaultClient` (requests, the OIDC flow through the portal
    helper, the certificate checked again) and `VaultAccount` (renewal timer, sign-out with
    revoke), and the token in the Secret Service through the platform crate's own client.
    Fake-server, hostile-helper and confinement tests, the `ipc_vault_client` fuzz target, and
    the live tests through the real helper.
  - [ ] The sign-in and credential-picker screens.
  - Not supported yet, each an error that says so: Vault's login MFA, the `cert` auth method,
    KV version 1, OpenBao's `direct` and `device` OIDC callback modes.
- Imports: `~/.ssh/config`, `.rdp`, Remmina, mRemoteNG, Remote Desktop Manager, CSV, in the
  import helper, fuzzed.
  - [x] The readers (`crates/import`, 2026-12-22, ARCHITECTURE 3.3, `docs/import-csv.md`): all
    six formats on bytes only, bounded, XML without document types; credentials found come
    apart as wiping secrets for the vault, referenced by name; names once per folder with
    " (2)"; jump hosts kept or the connection skipped with its reason; a typed report of what
    was taken, skipped and not carried. Unit, property and fixture tests, one fuzz target per
    format (`import_*`).
  - [ ] The import helper (ARCHITECTURE 3.3 "The import helper"): the `import` role of
    `my-cm-worker`, its messages in `crates/ipc` with the files and secrets in sealed `memfd`s
    (fd passing on helper channels), `Import::check` on the answer in the main process, and the
    hostile-helper and confinement tests.
  - [ ] The import screen (to be drawn and approved): pick files, the report, which secrets to
    keep and under which names, where the import goes.
  - [ ] `crates/ssh-config` gaps found by the import: it does not give `ForwardAgent`,
    `ForwardX11` or forwardings in a form the import can carry (they are listed "not yet"), nor
    the `Host` patterns it passed over (the import cannot list them as "a pattern, not a
    host").
  - [ ] Move the name comparison (`crates/import/src/names.rs`) to `crates/model` with the
    rename, move and copy rule above, and bring the model's character tables to the same
    Unicode version (18.0).
- SSH host-key settings as connection fields (decided 2026-12-22, from the `ssh_config` reader
  work): `HostKeyAlias`, `UserKnownHostsFile`, `GlobalKnownHostsFile` and `RevokedHostKeys`
  become fields of an SSH connection and of each jump hop, covered by the Powers digest, instead
  of being dropped on import. Dropping `HostKeyAlias` would look a key up under the wrong name
  and show a "key changed" stop for a good server, which teaches people to replace keys. my-cm
  writes only to its own known-hosts file; the others are read. The import screen decides how
  to show the longer "not used" list (`NOT_CARRIED` now names every ignored keyword).

## M3: SSH terminal

- SSH sessions in the worker on russh: algorithms, host keys (our store, `~/.ssh/known_hosts`
  read-only, hashed entries, `@cert-authority`), keys signed in the main process, ssh-agent,
  certificates, keyboard-interactive, jump hosts, keep-alives, reconnect.
- `ssh_config` support matching OpenSSH.
- HashiCorp Vault SSH certificate signing.
- The terminal: the chosen core, GPU-drawn grid, selection, copy and paste, search, split,
  scrollback, links, bracketed paste, mouse, OSC 52 policy, the hostile-output corpus.
  - [ ] The paste rule of 2026-12-22 (ARCHITECTURE 4.4): `crates/terminal-wire` `paste.rs`
    also always reviews invisible characters (Default_Ignorable_Code_Point except ZWJ, ZWNJ
    and the variation selectors), and separates the line-break question, which the user's own
    setting can switch off, from the cases that cannot be; tests for each case.
  - [ ] SSH keep-alive on by default, 30 s × 3 (ARCHITECTURE 4.1), per connection.
  - [ ] Draw, owner approves, then build: the Settings pages not drawn yet, Settings › Terminal
    first (the defaults the editor's Terminal page follows), with the place of the connect
    timeout (one value, 15 s, 5 to 120 s), which then sets the broker's `Timeouts::connect`
    and `attempt` (ARCHITECTURE 2.2).
- Connecting steps, errors, lost sessions (DESIGN connecting and failing screens).
- Live tests: OpenSSH (several versions), Dropbear, hostile servers.

## M4: SFTP and tunnels

- Files beside the terminal on the same connection: browse, upload, download, transfers, safe
  names (untrusted-remote skill), download targets through the portal.
- Tunnels: local, remote, SOCKS, agent and X11 forwarding, through the broker.

## M5: RDP

- RDP sessions on IronRDP: NLA, certificate pinning, graphics with the codecs the M0 audit lists,
  the gaps written by us and sent upstream (EGFX/H.264, RD Gateway, display control and
  multi-monitor, audio, clipboard, drive redirection), keyboard grab and Right Ctrl, full screen.
- [ ] Draw, owner approves, then build: the RDP editor's Performance and Advanced pages (DESIGN
  "Not drawn yet").
- Live tests against xrdp and a Windows Server evaluation VM.

## M6: VNC

- Our RFB client: Raw, CopyRect, Tight, ZRLE, cursor and desktop size, VeNCrypt, RA2; scale,
  view only, clipboard.
- [ ] Draw, owner approves, then build: the VNC editor's pages (DESIGN "Not drawn yet").
- Live tests against TigerVNC and x11vnc.

## M7: finishing

- Quick connect (Ctrl+Shift+K), `ssh://`, `rdp://`, `vnc://` handlers.
- Packaging (Flatpak, `.rpm`, `.deb`: decided with the owner), the changelog, third-party
  licences; release preparation stops before tagging (CLAUDE.md: the owner says when).
  - [ ] Flatpak: the host's CA trust for HashiCorp Vault / OpenBao. In the sandbox the system
    bundle is the runtime's, so a company CA installed on the host is not trusted
    (ARCHITECTURE 4.5); choose between the `host-etc` permission (read
    `/run/host/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem` and the other distributions'
    paths there first) and reading the host's trust anchors from Flatpak's p11-kit server
    through PKCS#11, and test it with a CA installed on the host only.

## Small review findings, closed together before the first release

Findings that are neither credential, security, data-loss nor crash problems wait here
(CLAUDE.md, "Test what changed, once"); each names the file it concerns.

**`crates/platform`**
- [ ] Check the credentials of the owner's unique name and send to that name, so the check and
  the call cannot reach different processes (`instance.rs`, `claim` / `forward`).
- [ ] After the last wait for a quitting owner, try to own the name once more instead of ending
  in `Unsettled`.
- [ ] `Primary::release`: mark it released only after the name and the interface are gone, so a
  cancelled release loses nothing. Seen once (2026-12-22, machine at load 55, the whole app and
  platform suites in parallel): `after_release_the_next_start_becomes_the_instance` failed after
  10.16 s, the forward timeout, as if the next start reached the released instance's interface;
  66 repeats, 36 of them 12 at a time, did not reproduce it. Find the ordering that allows it
  before M1 is closed.
- [ ] A claim on the same connection right after dropping a `Primary` can report
  `AlreadyClaimed` until the old interface is removed.
- [ ] A closed bus while waiting for a new owner is reported as `Unsettled`; report it as a bus
  error.
- [ ] `InstanceError::Bus` prints its source in `Display` and as `source()`; a chain printer
  shows it twice.
- [ ] Document that the worst case of `claim` is about six forward timeouts, or put one deadline
  around it.
- [ ] Document the mixed Flatpak and host install (the bus reports the proxy's process).
- [ ] Tests: owner gone at the re-check; `StillQuitting`; dropping a `Primary` outside a runtime.
- [ ] Portal helper, at the end of M1 (2026-12-22): check on GNOME (xdg-desktop-portal-gnome,
  GNOME Shell's notification server) that a notification's title and body are shown as plain
  text with the look-alikes for `<`, `>` and `&` (`portal/values.rs`, `Notification`), and that
  the helper runs, follows light or dark and opens the file chooser there; only KDE Plasma 6.8
  could be checked so far (no GNOME portal backend on the development machine). Also check
  whether GNOME Shell turns plain URLs in a body into links (it may linkify them even without
  markup); if it does, notification text that can name something from a shared source must
  not carry a URL-like string, or must break it.
- [ ] Portal helper: on KDE the backend passed `<b>` and `&amp;` to its notification server
  unchanged, and that server advertises `body-markup`; whether the popup rendered them could not
  be seen (popups were not shown during the check). The look-alikes make it moot; confirm on
  screen during the end-of-milestone runs.

**`crates/ipc`**
- [ ] `AsyncWorkerEndpoint::present` is not cancel safe (a dropped future leaves the buffer held
  and loses its damage): undo on drop, or document that a cancelled present ends the session.
- [ ] `AsyncMainEndpoint::release`, `ping`, `send_socket`: say that any error ends the session
  (state changes before the send).
- [ ] `FrameSender::resize` and `released`: allocate first, then change the slots; take the
  target's geometry from the slot's buffer.
- [ ] Map `ECONNREFUSED` and `ENOTCONN` on send to `Closed` (older kernels) and document that the
  caller drains `recv` after a send returned `Closed`; check the kernel history since 5.11.
- [ ] A connection reset between the broker's connect and the worker's check is reported as a
  refused descriptor; the worker's session code reports it as a connection error.
- [ ] Docs: at most two buffers mapped plus the interface's own clones.
- [ ] Tests: send-side `ECONNRESET`; an empty last packet then close; async empty packets; an
  `O_PATH` buffer; count the mapped framebuffers in `/proc/self/maps`.
- [ ] `child_process` harness: accept `--skip=word` as well as `--skip word`.

**`crates/hostkeys`**
- [ ] `krl.rs` `cstring`: accept one final NUL as OpenSSH's `sshbuf_get_cstring` does (a key id
  `"hid\0"` now makes the whole list unusable, which stops every connection).
- [ ] Key lists: skip only spaces and tabs at the start of a line, as `sshkey_in_file` does
  (`\r`, `\v`, `\f` lines make OpenSSH refuse the file; we skip them).
- [x] Remove leftover `.<name>*.tmp` files beside our known-hosts file while holding the
  writers' lock (a crash between create and rename leaves one).
- [x] The in-process mutex is held during the 10 s `flock` retries, so a second thread can wait
  about 20 s before `Busy`: one deadline for both.

**`app` (connection pane, deletes and Undo; review of 2026-12-22)**
- [ ] L2: a message can outlive the item it offers Undo for: when a waiting Undo is done by
  itself (`library.rs:927` `retry_undos`, once the source can be written again), the
  "could not be brought back" message still shows Undo for it; drop the restored ticket from the
  message (and its text) when `Outcome::Restored` comes (`bridge/tree.rs:397`,
  `view/message.rs`).
- [ ] L3: a joined "could not be brought back" message shows only the newest reason for all its
  items (`view/message.rs:175` `undo_failed`); keep one reason per item, or say the reasons
  differ.
- [ ] L6: while an Undo kept for later keeps failing, every retry reads the kept file and lists
  every folder again (`library.rs:797` `recover`, `restore_kept` at `library.rs:837`, called from
  `retry_undos` at `library.rs:927`); remember that nothing changed since the last try.
- [ ] L9: items brought back at start (Undos kept from the last run) come back silently, with a
  log line only (`library.rs:887`); say so in the window ("web-01 was brought back, as asked
  before my-cm closed").

**`crates/state`**
- [ ] Before the first migration that alters a table, stop comparing the schema as SQLite's
  stored text (`crates/state/src/schema.rs:229`, `expected_objects` at `:198`): `ALTER TABLE`
  rewrites that text, possibly differently in another SQLite version, so a database migrated by
  an older my-cm could be taken for another program's and moved aside. Compare a normalised
  structure instead, or keep a binary fixture per version made by the SQLite of its release
  (the rule is in the module documentation of `schema.rs`).

**`crates/core` (to do when the core uses sources)**
- [ ] Jumps name a connection id "in any source", but ids are unique only within a source: decide
  how a jump names its source, and put the resolved (source, id) into the powers digest.
- [ ] M2, with the item above (decided 2026-12-22, DESIGN "Move to and Copy to another
  source"): find the connections that use an item as their jump host, so Move to can list them
  before a move to another source (Copy here the default); mark a connection whose jump host is
  not found ("no jump host" in the tree, DESIGN `tree-marks.png`; the sentence in the editor)
  whatever removed it, and stop its connecting at that step, never skipping the jump or taking
  another connection of that name.
- [ ] The credential-to-host binding (ARCHITECTURE 10.3) also covers the RDP gateway host, which
  receives the connection's credential by default.
- `crates/vault`: after a recovery from the backup, when the damaged vault file had a keyring
  slot the backup lacks, the Secret Service keeps that old key (it opens only the damaged copy);
  ask to delete it. The 10,000-case run of the sequence property test (`any_sequence`) through
  the rewritten store did not finish on the loaded machine: run it in the milestone's long runs.
- `crates/terminal`: a line feed inside a scroll region costs 1 in a step's budget though it
  moves the region (97 ms per step at 2048×1024 under load, like DECALN): weigh it by the
  region's size. Measure every step cost again on an idle machine at the milestone's end.

## Things the owner has to do by hand

Collected here so they can be done together at the end of a milestone.

| When | What | Why |
| --- | --- | --- |
| M0 (optional) | Look at vttest's screens on a real terminal (`research/m0/terminal/third_party/vttest/vttest`) | the measurements compared them as text only |
| M0 | Run the checklists marked "needs the owner" in `research/m0/toolkit/*/RESULTS.md` (keyboard grab, Orca, Chinese input) | they need a person at the desktop |
| M0 | Look at the desktop's accessibility bus with Claude: on 2026-12-22 it refused connections (`/run/user/1000/at-spi/bus_0`, three bus launchers running); the automated tests use a private bus instead | Orca needs the desktop's bus |
| M1 (done 2026-12-22) | Create the public GitHub repository and allow the first push | CI runs there |
| M5 | Download the Windows Server 2025 evaluation ISO and accept its licence, then follow `research/m0/protocols/RESULTS.md` section 4.1 (libvirt is already installed on this machine) | Kerberos, AVC444, auto-reconnect, RD Gateway and real Windows behaviour |
| M3 | With a FIDO2 security key: make `ed25519-sk` and `ecdsa-sk` keys and let the SSH probe sign with them (each needs a touch) | FIDO keys through ssh-agent |
