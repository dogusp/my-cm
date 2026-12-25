---
name: testing
description: How my-cm is tested: unit, integration, property and fuzz tests, live tests against containerised test servers (SSH, RDP, VNC), and running the app. Read before claiming anything works and before every commit.
---

# Testing

Nothing is "done" until it ran. Report real results, with output when something fails.

## Layers
| Layer | What | Command |
| --- | --- | --- |
| Unit | each crate's logic, no network, no UI toolkit | `cargo test --workspace` |
| Integration | crates together, protocol code against in-process fakes | `cargo test --workspace` |
| Property | invariants with random input (`proptest`) | part of `cargo test`; more cases with `PROPTEST_CASES=10000` |
| Fuzz | parsers of untrusted input (`cargo fuzz`) | `cargo +nightly fuzz run <target> -- -max_total_time=120` |
| Live | real servers in local containers (OpenSSH, xrdp, a VNC server, HashiCorp Vault, OpenBao…) | `MY_CM_LIVE=1 cargo test --workspace -- --ignored --test-threads=1` |
| App | the window, run and used | `cargo run` on GNOME and KDE Plasma |

Test what changed, not everything (the owner, 2026-12-22). Only the lead session commits (CLAUDE.md,
2026-12-25); an agent runs the tests of what it changed and reports them. Before every commit:
`cargo fmt --all --check`, then clippy (`-D warnings`) and `cargo test` for each changed crate and
each crate that depends on it, with `-p <crate>` (`cargo tree -i <crate> --workspace` lists the
dependents). A change to `Cargo.toml`, `Cargo.lock` or the workspace lints affects every crate:
then the whole workspace runs. The full `cargo test --workspace` and every live test run in CI
and locally when a milestone closes. When `.claude/hooks/` changed:
`python3 -I -m unittest discover -s .claude/hooks -p 'test_*.py'`. Say which tests ran.

## Live tests
Live tests are not optional: a change to a protocol is done only after that protocol's live tests
ran green (SSH changes run the SSH live tests, not RDP's or VNC's).

- Marked `#[ignore]` and gated on `MY_CM_LIVE=1`, so public CI and contributors without the
  containers skip them. That is the only skipping there is.
- The servers run in rootless containers (podman) started by a script in `tools/`, with throwaway
  keys and passwords generated at start; nothing about the owner's real machines is used or written
  down. The script and its images are part of the repository; CI runs them too where it can.
- Each server is also run hostile on purpose: a changed host key, a wrong certificate, a dropped
  connection, a server that floods escape sequences or never answers.
- They clean up the containers they start and tolerate leftovers from a crashed run.

## Running the app
Build and run it on the owner's Fedora machine, on GNOME and KDE Plasma (Wayland first, X11 when
the change touches windows or input). Exercise the changed screens with mouse and keyboard, in
light and dark, and say where it ran. Screenshots go to a scratch folder, not the repository.

Synthetic input (XTest, `xdotool`, `ydotool`, a virtual keyboard, AT-SPI actions) goes only to a
display or session of the test's own: a private rootful Xwayland (`Xwayland :9 -rootful`, my-cm
with `QT_QPA_PLATFORM=xcb DISPLAY=:9`), a nested compositor, or `tools/a11y-session.sh`'s private
bus. Never to the owner's desktop (`:0`, `$WAYLAND_DISPLAY`, the session bus): the focus there
is the owner's, and keys sent to it land in whatever window they are working in (2026-12-22, a
test run sent Delete and Ctrl+Z to one of the owner's windows). Look at screenshots of private
displays only.

## Never
Never weaken an assertion or ignore a test to make it pass; fix the cause. Never test against the
owner's real servers or with real credentials.
