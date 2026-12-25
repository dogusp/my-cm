---
name: credential-safety
description: The invariants that keep my-cm's credentials (passwords, private keys, passphrases, tokens) safe in the vault, in memory and in transit, and how to prove a change keeps them. Read before any change that stores, reads, shows, imports, exports or passes on a credential.
---

# Credential safety

The vault (decided 2026-12-22, ARCHITECTURE 3.2) is one file per user: Argon2id (256 MiB,
3 passes, 4 lanes by default) and XChaCha20-Poly1305 wrapping a random vault key, deterministic
CBOR contents; its byte layout, limits and save procedure are specified in `docs/VAULT-FORMAT.md`
with test vectors in `crates/vault/tests/vectors/`. A change to the format is a new version there,
with new vectors. The invariants below hold for every part of my-cm, the vault included.

## Invariants (must hold after every change)
1. **One home.** A credential lives in the vault (or, for the vault's own key, the Secret Service)
   and nowhere else: not in settings, connection files, logs, the clipboard history we control,
   crash dumps, test fixtures or the repository.
2. **Encrypted at rest** with authenticated encryption and a memory-hard KDF; tampering is
   detected and refused, never half-read.
3. **Atomic writes.** The vault is written to a temporary file, synced and renamed; a crash at any
   point leaves the old or the new vault, never a broken one. A backup of the previous version is
   kept.
4. **Short life in memory.** Secrets are in zeroising types (`zeroize`, `secrecy`) that redact
   themselves in `Debug` and `Display`; they are dropped right after use; the process disables core
   dumps (`PR_SET_DUMPABLE`) while a vault is open.
5. **Never on a command line or in an environment.** A secret given to another process goes
   through a pipe or an inherited fd; `/proc/<pid>/cmdline` and `environ` are readable by the user's
   other programs.
6. **Shown only when asked.** A password is masked until the user reveals it; copying one to the
   clipboard clears it after a short time and marks it as sensitive for clipboard managers
   (`x-kde-passwordManagerHint`), where the desktop supports that.
7. **Lock means locked.** Locking (by hand, on idle, on screen lock) drops every decrypted secret;
   open sessions stay open, new ones need the vault unlocked again.
8. **Exports are deliberate.** Exporting credentials asks, says what leaves, and writes only an
   encrypted file unless the user explicitly chooses plain text.
9. **External stores keep their secrets.** A credential from HashiCorp Vault / OpenBao
   is fetched at the moment of use and never copied into the own vault or a source folder; the
   Vault token is a secret like any other (Secret Service only, renewed while used, revoked on
   sign-out). A source folder holds credential names, never credentials.
10. **Imports are untrusted.** Imported files (other managers' formats, `~/.ssh/config`) are parsed
   with bounds; their secrets go straight into the vault; nothing in them runs.

## How to prove it
- A test per invariant: grep the logs, files and fixtures a test run produced for the secret it
  used; crash between every two write steps; feed truncated, tampered, oversized and
  wrong-password vaults; check a child process's argv and environment.
- Property tests: random sequences of add, edit, delete, lock, unlock and crash keep the vault
  readable with every committed change. The build round runs it with `PROPTEST_CASES=10000`
  for a vault change.
- A fuzz target for the vault parser and every import format.
