---
name: release
description: How my-cm is versioned, built in CI and released: GitHub Actions, packages, changelog, tags, third-party licences. Linux only. Read before changing CI or cutting a release.
---

# CI and releases

The packaging targets are still an open decision (CLAUDE.md); this file gains their details when
they are chosen. What follows holds whatever they are.

## CI (`.github/workflows/ci.yml`)
- Every push and pull request to `main`, daily (new advisories against an unchanged
  `Cargo.lock`) and by hand; a newer run on the same ref cancels the older one.
  `permissions: contents: read`, checkout without persisted credentials. Runners are numbered
  (`ubuntu-26.04`), never `-latest`.
- `fedora`: the whole workspace in a `fedora:45` container pinned by digest, because the app
  needs Qt 6.12 and among numbered releases only Fedora 45 packages it (checked 2026-12-22:
  Fedora 44 has 6.11.3, Ubuntu 26.04 6.10.2). Fedora 45 is both the oldest and the current
  supported release; when Fedora 46 is out it joins the matrix and 45 stays as the oldest.
  Packages are installed as root, everything else runs as the unprivileged `builder` (the job's
  default shell is `setpriv`). The `stable` leg runs `cargo fmt --all --check`,
  `cargo clippy --locked --workspace --all-targets -- -D warnings`,
  `RUSTDOCFLAGS="-D warnings" cargo doc --locked --workspace --no-deps` and
  `cargo test --locked --workspace`; the `msrv` leg `cargo check --locked --workspace --all-targets`
  with the `rust-version` of `Cargo.toml`. The container runs without Docker's seccomp and AppArmor
  profiles (they refuse `clone3` and `mount` and would test Docker, not the kernel); no capability
  is added. The host keeps Ubuntu's AppArmor restriction, so here the sandbox runs its
  Landlock-and-seccomp path.
- `sandbox`: every crate but the interface (`--exclude my-cm`) on the Ubuntu 26.04 host with
  `kernel.apparmor_restrict_unprivileged_userns=0`, so the sandbox runs its full path with user
  namespaces. Both jobs first run `.github/scripts/sandbox-environment.sh`, which prints the kernel,
  the Landlock ABI and the namespace switches and fails when the job is not the environment it
  claims (Landlock ABI below 4, or namespaces usable or not against the job's name): a sandbox
  test never passes silently somewhere else.
- `deny`: `cargo deny --locked check` on the workspace and on `fuzz/` (`deny.toml`: advisories
  incl. unmaintained, unsound and yanked; licences all GPL-3.0-or-later compatible; duplicates as
  warnings; crates.io only). cargo-audit is not run as well: it reads the same RustSec database,
  and two tools would need two lists of accepted advisories kept in step.
- `fuzz`: every target of `cargo fuzz list` for 60 s on a dated nightly; crashing inputs are kept
  as an artifact for 30 days.
- `checks`: the tests of `.claude/hooks`, `desktop-file-validate data/*.desktop`, `actionlint` and
  `shellcheck` on the workflows and `.github/scripts/`.
- `live` (to come with `tools/`): the containerised test servers where the runner allows it (the
  `testing` skill).
- Every third-party action pinned to a full commit SHA with its version in a comment; Dependabot
  proposes their updates monthly. Tools a step downloads (cargo-deny, cargo-fuzz, actionlint) are
  pinned by version and SHA-256 in `ci.yml`; they, the Fedora image digest and the nightly date are
  moved on by hand, in a commit of their own.
- CI must be green; a red CI is fixed before anything else. Check workflow changes locally with
  `actionlint` and `shellcheck` before pushing.

## Who releases
Only the owner decides when a release goes out, after testing the build. Without their word: no
`vX.Y.Z` tag, no GitHub release, nothing published. Everything else can be prepared in advance.

## Versions
- Semantic Versioning, one version for the workspace. `CHANGELOG.md` in Keep a Changelog form:
  user-facing words, `Unreleased` on top.
- Release: move `Unreleased` under the new version and date, bump `Cargo.toml`, commit
  "Release X.Y.Z: <headline>", tag `vX.Y.Z`, push, create the GitHub release with that changelog
  section as notes, attach the packages and their SHA-256 checksums.

## Third-party licences
`THIRD-PARTY-LICENSES` holds the notices of everything built into our binaries and every bundled
font and icon set; it is committed and checked by CI against `Cargo.lock`, so a dependency change
shows its licence change in the same diff. Every package installs `LICENSE` and
`THIRD-PARTY-LICENSES` together.
