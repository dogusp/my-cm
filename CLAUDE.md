# my-cm

The owner's own connection manager **for Linux, and only Linux**, written in Rust: one window that
keeps the owner's remote connections (SSH, RDP, VNC and more) in folders, opens them in tabs, and
keeps their credentials safe. The kind of tool Remote Desktop Manager, Royal TS and mRemoteNG are on
Windows, native on Linux and the same on every distribution and desktop. It stands on its own: no
code is shared with the owner's other projects.

Read `docs/ARCHITECTURE.md`, `docs/ROADMAP.md` and `docs/DESIGN.md` before any work: they are the
plan. M0 (decisions and measurements, `research/m0/`) was finished on 2026-12-22; M1 builds the
skeleton.

## Hard rules

- **Never leak a credential.** Every change is judged by this first: passwords, private keys,
  passphrases and tokens live only in the vault or the Secret Service; never in plain files, logs,
  command lines, environment variables of child processes, crash dumps, test fixtures or commits.
  The `credential-safety` skill has the invariants.
- **The remote side is untrusted.** A server, its banner, its terminal output, its clipboard, its
  file names and an imported connection file may all be written by an attacker (the
  `untrusted-remote` skill). Host keys and certificates are verified, never accepted silently.
- **Everything is written in English**: code, comments, docstrings and rustdoc, file names, docs,
  test names, log and error messages, commit messages, design mock-ups, and the app itself: its
  interface is English only, with no translations (as in the owner's other projects, 2026-12-15).
- **Free and open source, forever**: GPL-3.0-or-later. No paid tier, no paid features, no ads, no
  telemetry, no server of ours. Never add anything that phones home.
- **Linux only.** No Windows or macOS code, packages, CI jobs or plans; nothing in the design gives
  way for them.
- **The same product on every desktop.** No dependency on KDE, GNOME or any desktop: no desktop
  styles, no KDE Frameworks. Our own controls draw everything; fonts are bundled. Only freedesktop
  standards and portals (notifications, Secret Service, file chooser, light/dark preference).
  Wayland first, X11 too.
- **The boundary.** All logic and state live in Rust (`crates/`); the interface only draws and
  reports input.
- **The repository is public** on GitHub (the owner, 2026-12-16). Nothing private goes in: no
  real host names, IPs, user names, connection files, keys or credentials, not even in tests or
  screenshots. Check the diff before every commit. The
  commit email is the GitHub noreply address (set in this repo's config).
- **Decisions are recorded**: each one with its date in the list below and its reasoning in the
  docs (see "How to work").
- **No shortcuts.** Nothing is solved the quick way: no stub left behind, no workaround in place of
  the cause, no test skipped, weakened or left for later. Every change comes with its complete tests
  (unit, integration, property and fuzz where they apply), and every change that touches a protocol
  runs the **live tests** against the test servers (the `testing` skill) in the build round before
  it counts as done.
- **Verification is real.** Something works only after it ran; say where it ran (desktop, Wayland
  or X11). Until the build round is green, written code is "not built".

## How to work

- **Do not ask; decide and continue**, once the plan exists. Every decision, technical or visual, is
  taken by industry standards and by what is easiest for the user, written down with its reason
  (`docs/DESIGN.md` for the interface, ARCHITECTURE or this file for the rest) and the work goes on.
  The owner reviews afterwards. Only what truly needs the owner's own hands is listed under "Things
  the owner has to do by hand" in ROADMAP. **Exceptions:** the technology stack and the look are
  decided together with the owner; screens are drawn first and no interface code is written for a
  screen until the owner has approved its drawing.
- **End to end, industry standard.** A milestone is built through every layer (core, interface,
  tests, docs, CI) to production quality, not as a prototype: typed errors, no panics in library
  code, documented public APIs, accessible and keyboard-operable interface, light and dark.
- **Write first, build once** (the owner's permanent way of working, 2026-12-25; it replaces the
  earlier "Test what changed, once" and "At most five agents" rules). Every agent brief says so:
  1. **Agents only write.** Each writes its whole part: code, docs and complete tests. No agent
     compiles or runs anything: no `cargo build`, `check`, `clippy`, `test` or `run` (nor
     `cargo deny`, fuzzing, live tests or the app); `cargo fmt` is fine. As no compiler tells
     them, they read the types and signatures they use at their source, and their own diff from
     start to end.
  2. **Agents review every part by reading**, also without building. The writer mends what the
     review finds. One full review when a part is finished, then one look at the fixes only;
     credential, security, data-loss and crash findings are mended at once, small ones are listed
     in ROADMAP and closed together before the first release.
  3. **Everybody works in the repository itself**: no copies of the code, no patches to join, no
     second target folder. Each agent has its own area; two parts that need the same file come
     one after the other. Agents never commit, stash, reset or check out. The main session (the
     one the owner talks to) looks through everything and settles the shared files
     (`Cargo.toml`, the lock files, `docs/`).
  4. **At most five agents at the same time**, reviewers included. The rest waits in a queue.
  5. **The build starts only when the owner says so.** When all the code is written and reviewed,
     the main session tells the owner it is ready and waits for their word.
  6. **The main session builds, once for everything**, in this order:
     - `cargo check --workspace --all-targets --keep-going --locked`, so that all errors that can
       be found come in one round; mend them in bulk and repeat until there are none. Crates that
       depend on a broken one are only checked in the next round, so new errors there are normal;
     - `cargo clippy --workspace --all-targets --keep-going --locked -- -D warnings`; mend the
       warnings in bulk;
     - all tests once, with `--no-fail-fast` (the live tests too when protocol code changed);
       after a mend, run only what failed and what the mend touched;
     - run the program itself, on this computer's screen ("On the computer's own screen" below;
       the `testing` skill: GNOME and KDE, Wayland and X11 where the change needs it).
     At the end of a milestone this round also holds every live test, the long runs (10,000
     property cases, long fuzzing) and the GNOME, KDE and X11 runs.
  7. **The main session mends everything that falls in the build itself**, never an agent.
  8. **Never two cargo runs in the same target folder at once**: the second only waits for the
     first.
  9. **Nothing is left out for speed**: no test skipped, weakened or made smaller, no warning
     silenced without a reason. A cause is mended, not its symptom.
  10. **"Not built" until the build was green.** Never write "works" before it ran. When the owner
      asks how far it is, look at the log first, and give the round, the number of errors and
      what is left.
  11. **Clean up afterwards**: scratch files and build output that is no longer needed are
      deleted. Look at anything the main session did not create before deleting it, and ask the
      owner if it holds something unexpected.

  CI runs the whole suite on every push and is the safety net; a red CI is mended first. Code is
  committed after the build round is green (the commit rules below are unchanged).
- **On the computer's own screen** (the owner's permanent rule, 2026-12-25). Every test that
  opens the application, and every run made to look at it, happens on this computer's real
  screen, where the owner can watch:
  1. **No hidden display**: no Xvfb, no virtual compositor (`kwin_wayland --virtual`), no
     headless browser, no `QT_QPA_PLATFORM=offscreen`.
  2. **A display of the test's own stays isolated but visible**: it runs as a window on the
     owner's desktop (a nested `kwin_wayland --wayland-display=<the desktop's>` instead of
     `--virtual`, a rootful Xwayland window, a browser in headed mode). The switch is the
     environment variable `MY_CM_ON_SCREEN=1`; the main session always sets it on this computer.
     CI has no screen: without the switch the window tests stay hidden there.
  3. **Simulated keys and clicks go only into the test's own window or display**, never into the
     owner's other windows. If that cannot be guaranteed for a test, tell the owner and ask
     before running it.
  4. **Made-up data and folders of their own**: never the owner's real accounts, files,
     passwords or settings (a private `HOME`, `XDG_*` folders and session bus).
  5. **Before a run that opens many windows**, tell the owner about how many there will be and
     how long it takes. If they disturb each other or the owner, run fewer at the same time;
     never skip a test for it.
  6. **Looking at it is part of the work**: open the changed screens, use them with mouse and
     keyboard, in light and dark, and tell the owner what was seen and where it ran. Close what
     was opened when done.
  7. **Tests without a window** (unit tests, parsers, the database) stay as they are.
- **Work as a team of agents.** Plan the milestone, then hand independent parts to the agents in
  `.claude/agents/`, at most five at once, the rest queued: `rust-core`, `protocol-engineer`,
  `vault`, `platform-integration` for the core, `qml-ui` for the interface after `ux-designer` has
  decided how it works, `test-engineer` to write the tests of every change, `code-reviewer` and
  `security-reviewer` reading every diff, `release-engineer` for CI and packages. The writer mends
  what the reviewers find before the build.
- **Skills** in `.claude/skills/`: `testing`, `release`, `protocols`, `credential-safety`,
  `untrusted-remote`, `cxx-qt-bridge` and `qml-controls`. Read the relevant one before working in its area.
- **`main` only**: no feature branches, no worktrees, no agent isolation;
  `.claude/settings.json` denies them and a hook refuses an agent started in a worktree. Agents
  share one working tree, and:
  - an agent touches only the files of its own area, and never runs `git add`, `git commit`,
    `git push`, `git stash`, `reset --hard`, `checkout` or `clean` in the shared tree;
  - the main session stages by path only, never `git add -A`, `git add .` or `git commit -a`,
    and reads `git diff --cached` before every commit.
- **`.claude/settings.json` and `.claude/hooks/` run code** on the machine of anyone who opens the
  repository in Claude Code: changes to them are reviewed like executable code. Their tests:
  `python3 -I -m unittest discover -s .claude/hooks -p 'test_*.py'`.
- **Agents always report.** The `SubagentStop` hook (`.claude/hooks/subagent-report.py`) blocks,
  once, an agent that tries to finish without a final report and tells it to write one. Never wait
  idle on an agent: they run in the background while independent work goes on.
- **Commit to `main` without asking**: the owner's approval for this repository (2026-12-16),
  given to the main session; agents do not commit.
  Small commits, each passing the checks above; no AI attribution trailers in commit messages.
  **Pushing is allowed too** (the owner, 2026-12-22: "commit ve push serbest"), to `main` on
  GitHub, after the checks above and a look at the diff for anything private. CI must stay green.
- **No InfraWise Desk items for this project** (the owner, 2026-12-16): progress is kept in
  `docs/ROADMAP.md` and in Claude's project memory instead.
- **Never release on your own.** No version tag, no GitHub release, no package published until the
  product is complete, the owner has tested it and says to release. Until then, prepare everything a
  release needs (changelog, packaging, CI) and stop there.

## Working conventions

- Development and testing happen on the owner's Fedora machine.
- Small, tested steps that follow the roadmap's milestones; mark a milestone done in ROADMAP.md in
  the change that finishes it.
- **Self-contained.** This project shares no code with the owner's other projects (`my-mail`,
  `my-drive`, `my-kde`). Their `.claude/` setup was the starting point of this one (2026-12-16);
  what looks similar is written here again, the way this project needs it.

## Design decisions

- **Name: `my-cm`** (2026-12-16), a technical name: "my connection manager".
- **Rust, Linux only, native** (2026-12-16, the owner).
- **The direction, approved by the owner** (2026-12-16); chosen for quality and safety, not for
  speed. Each point is measured in M0 and written into ARCHITECTURE with its numbers:
  - **Qt Quick through `cxx-qt`**; session surfaces (terminal, remote screens) drawn on the GPU by
    a small C++ `QQuickItem` shim (scene graph textures, damage rectangles), never QPainter.
    Measured against Slint in M0 (2026-12-22): Slint failed the screen-reader test (no tree
    items, levels or expanded state through AccessKit on Linux), so Qt Quick stays
    (ARCHITECTURE section 5).
  - **Every protocol embedded in our window**, no external clients.
  - **Process separation**: the main process holds the interface and the vault and parses nothing
    from a server; each session runs in its own worker process, confined with Landlock, seccomp
    and `no_new_privs`, without access to the vault, the home folder or other sessions; it gets
    its one credential through a single-use fd; screens come back through shared memory (`memfd`).
  - **SSH: embedded `russh`**, with OpenSSH compatibility as an acceptance criterion: full
    `ssh_config` (`Include`, `Match`, `ProxyJump`, `CertificateFile`…), OpenSSH-compatible
    `known_hosts` (hashed entries too), ssh-agent, certificates; FIDO keys (`sk-*`) written and
    sent upstream if russh lacks them. Terminal, SFTP and tunnels share one connection.
  - **RDP: IronRDP** (memory safe), its gaps (EGFX/H.264, RD Gateway, multi-monitor, audio,
    drive and smart card redirection) written by us and contributed upstream; not FreeRDP's C.
  - **VNC: our own RFB client in Rust** (RFC 6143): Raw, CopyRect, Tight, ZRLE, VeNCrypt, RA2.
  - **Terminal**: `alacritty_terminal` (its `Term` and `vte` only), chosen in M0 by esctest, vttest,
    throughput and hostile-input tests (2026-12-22, ARCHITECTURE section 4.4).
  - **Vault**: our own format with a written specification and test vectors; FIDO2 unlock later.
    No KeePass support (the owner, 2026-12-16).
  - **Tests**: containerised OpenSSH (several versions), Dropbear, xrdp, TigerVNC, x11vnc; hostile
    fake servers; a Windows Server evaluation VM under KVM for real RDP; fuzzing of every parser.
  - **Order**: M0 decisions and measurements (ARCHITECTURE with the threat model, library
    evaluations kept in `research/m0/` so every number can be reproduced, the approved screens
    written into `docs/DESIGN.md`) → M1 skeleton (workspace, CI, window,
    confined worker and its IPC) → M2 connection tree, vault, imports (`ssh_config`,
    `.rdp`, Remmina, mRemoteNG, RDM) → M3 SSH terminal → M4 SFTP and tunnels → M5 RDP → M6 VNC →
    M7 quick connect, URL handlers, packages. Sources (local folders) and the credential-source
    interface come in M2 with the own vault; HashiCorp Vault / OpenBao KV in M2 too,
    their SSH certificate signing in M3.
- **Where connections live** (2026-12-16, the owner): in **sources**, each a local folder holding
  one file per connection and per folder. The default source is a folder in the user's data
  directory, created on first start; the user can move it and add more sources, any folder the
  system mounts (an NFS or SMB share works the same way, which is how a team shares). Several
  sources are open side by side. Writes are atomic per file (temporary file, then rename in the
  same folder); changes by others are noticed by inotify where the file system supports it and by
  polling where it does not (NFS); two edits of the same item are shown and resolved, never
  silently overwritten. No database and no server for connections; a local SQLite file only for
  what is never shared (recent connections, window state). Git and shared encrypted secrets are
  not in the plan.
- **Credentials are referenced, not copied**: a connection names its credential (an entry of the
  own vault or of HashiCorp Vault / OpenBao), or asks for it at every connection, so a shared
  source holds no secrets; each user resolves the name in their own store. The own vault is one
  encrypted file per user in their data directory, never in a source; opened with a master
  password, or by a key kept in the Secret Service.
- **HashiCorp Vault and OpenBao** (2026-12-16, the owner) as a credential source, over their HTTP
  API only (no code of theirs linked): KV v2 secrets, the SSH secrets engine for short-lived signed
  SSH certificates, sign-in by OIDC in the browser (also LDAP, userpass, token); the Vault token
  lives in the Secret Service only, is renewed while used and revoked on sign-out. Both servers
  run in containers for the live tests.
- **The look, approved by the owner** (2026-12-16) after two rounds of drawings, 36 screens in dark
  and light. M0 writes it into `docs/DESIGN.md` with the screens:
  - my-mail's graphite palette, Ubuntu Sans and Ubuntu Sans Mono (bundled); light raised surfaces
    equal the pane; dialogs dim the window with two layers; nothing smaller than 11 px.
  - One window: the connection tree on the left (sources as sections; offline and read-only
    sources marked), sessions as tabs, a session header with its verified identity, a status bar.
  - Our own title bar: the tab strip is the title bar, our window buttons on the right, client-side
    decorations on every desktop.
  - While a session has the focus every key goes to it; my-cm's own shortcuts use Ctrl+Shift
    (quick connect is Ctrl+Shift+K), and Right Ctrl lets go of the keyboard in RDP and VNC.
  - Status is never shown by colour alone: filled circle connected, ring connecting, triangle lost
    or failed, each with an accessible name; selection is an accent background plus a 3 px bar.
  - Connecting shows its steps; errors say what happened and what to do, details behind Show log.
  - Host keys: a new key is compared by fingerprint; a changed key stops the connection, and
    replacing it means typing the host's name.
  - In-window messages with Undo; desktop notifications through the portal only while my-cm is not
    in front, never quoting server output; text from a server or a shared source is shown plain.
- **The M2 screens, approved by the owner** (2026-12-22): `editor-terminal`, `editor-files`,
  `editor-advanced`, `move-to`, `delete-folder`, with the owner's answers (DESIGN "The M2
  screens"): the line-break paste question can be switched off per user, large, invisible,
  direction and hidden-cell pastes are always reviewed; only settings that change the server's
  behaviour go into a connection, habits stay on this computer; keep-alive 30 s × 3, one global
  connect timeout (15 s), no algorithm lists; moves and copies into an offline source are not
  held; a jump host's dependents are listed before a move, Copy is the default, a missing jump
  host is marked, never broken silently; a name is used once per folder (NFC, case folded);
  adding a source names it from the folder, moving one copies, verifies and never deletes the
  old folder; the approval card's states and the RDP, VNC and Settings pages still to draw are
  drawn and approved at their own step.
- **Two more M2 drawings, approved by the owner** (2026-12-22): `move-to-jump-host` (moving a
  connection others use as their jump host: the dependents listed, Copy here the default) and
  `tree-marks` ("no jump host" and "same name" as short words at the row's end, the full sentence
  in the tooltip and the accessible description).

## Open decisions (with the owner, 2026-12-16)

- Packaging (Flatpak, .rpm, .deb).
