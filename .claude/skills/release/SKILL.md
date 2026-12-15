---
name: release
description: How my-cm is versioned, built in CI and released: GitHub Actions, packages, changelog, tags, third-party licences. Linux only. Read before changing CI or cutting a release.
---

# CI and releases

The packaging targets are still an open decision (CLAUDE.md); this file gains their details when
they are chosen. What follows holds whatever they are.

## CI (`.github/workflows/ci.yml`)
- Every push and pull request; a newer run on the same ref cancels the older one.
  `permissions: contents: read`, checkout without persisted credentials.
- Linux only. Build jobs on the oldest supported distribution (also checking the minimum Rust from
  `rust-version`) and on the current numbered Fedora release (a number, never `latest`; bumped in
  its own commit when a Fedora release comes out). Each runs `cargo fmt --all --check`,
  `cargo clippy --locked --workspace --all-targets -- -D warnings`,
  `RUSTDOCFLAGS="-D warnings" cargo doc --locked --workspace --no-deps` and
  `cargo test --locked --workspace`, as an unprivileged user after packages are installed as root.
- `deny`: `cargo deny --locked check` (advisories incl. unmaintained and yanked, licences all
  GPL-3.0-or-later compatible, bans, crates.io only); the tool pinned by version and SHA-256.
- `hooks`: the tests of `.claude/hooks`.
- `live`: the containerised test servers where the runner allows it (the `testing` skill).
- Every third-party action pinned to a full commit SHA with its version in a comment; Dependabot
  proposes updates monthly. Tools a step downloads are pinned by version and SHA-256.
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
