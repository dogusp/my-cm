# The my-cm vault format

Format version **1**. Written 2026-12-22 together with its implementation, `crates/vault`
(package `my-cm-vault`), and its test vectors, `crates/vault/tests/vectors/`. The decisions behind
it are in ARCHITECTURE section 3.2; this document is precise enough to write a compatible reader
and writer from, and the vectors let such an implementation check itself.

The key words MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119. All integers are unsigned
and big-endian. "Bytes `a..b`" means the bytes from offset `a` up to, not including, `b`.

## 1. What the vault is

One file per user, `$XDG_DATA_HOME/my-cm/vault.mycm`, never inside a source folder. It holds the
user's credentials: passwords, SSH private keys with their passphrases, passphrases of keys kept
elsewhere, API tokens, each under a unique name that connections refer to.

```
master password ──Argon2id──► password KEK ─┐
                                            ├─wraps─► vault key (random, 256 bits) ──encrypts─► contents (CBOR)
Secret Service: random keyring KEK ─────────┘
```

- The **vault key** is 32 random bytes. It encrypts the contents. It is replaced whenever the
  password changes (section 8.3) and when the user rotates it (section 8.5).
- Each way to open the vault is a **key slot**: the vault key encrypted ("wrapped") under a
  key-encryption key (KEK). Version 1 has two kinds: the password slot (always present) and the
  keyring slot (present when "unlock automatically when I log in" is on). FIDO2 (`hmac-secret`)
  will be a third kind in a later version.
- Every encryption is XChaCha20-Poly1305 with a fresh random 192-bit nonce and associated data
  that binds it to the file, so any change to any byte of the file is refused, never half-read.
- A BLAKE2b-256 checksum ends the file. It is not a security measure (anyone can recompute it);
  it tells accidental damage (refused as *damaged*, and the backup is opened instead) apart from
  a wrong password.

## 2. Algorithms

| Use | Algorithm | Parameters |
| --- | --- | --- |
| Password KEK | Argon2id, version 0x13 (RFC 9106) | password = the UTF-8 bytes of the password as typed, no normalisation; salt 16 bytes; output 32 bytes; no secret, no associated data; memory, passes and lanes from the slot (section 6) |
| Wrapping and contents | XChaCha20-Poly1305 (draft-irtf-cfrg-xchacha-03: HChaCha20 subkey, then the ChaCha20-Poly1305 of RFC 8439) | 32-byte key, 24-byte nonce, 16-byte tag after the ciphertext |
| Checksum | BLAKE2b (RFC 7693), unkeyed, 32-byte output ("BLAKE2b-256") | over every byte before it |
| Random bytes | the kernel (`getrandom(2)`) | keys, salts, nonces, ids |

The password is not normalised (neither NFC nor NFKC), as in LUKS, age and KeePassXC: Linux input
methods produce precomposed characters, and the bytes the user typed are the bytes that are
derived. An empty password is refused when a vault is created or its password changed.

Random 192-bit nonces may be drawn freely: the chance of a repeat stays negligible for far more
messages than a vault will ever encrypt under one key.

## 3. File layout

```
offset  size  field
     0     8  magic            "MYCMVLT" 0x00  (4d 59 43 4d 56 4c 54 00)
     8     2  format version   1
    10     2  flags            0
    12    16  vault id         random, fixed for the vault's life
    28     8  generation       1 when created, +1 on every save
    36     1  slot count       1 or 2
    37     …  slots            the password slot, then the keyring slot if the count is 2
     …    24  body nonce
     …     4  body length      L = length of the contents ciphertext + 16
     …     L  body             contents ciphertext, then its 16-byte tag
     …    32  checksum         BLAKE2b-256 of every byte before it
```

The first 28 bytes are called the **prefix**.

### 3.1 The envelope every version keeps

Whatever later versions change, every vault file of every version starts with the 8-byte magic
and the 2-byte format version, and ends with the BLAKE2b-256 checksum of everything before it.
A reader therefore checks the checksum before it believes the version, and a bit flipped in the
version field is reported as damage, not mistaken for a newer format.

### 3.2 Slots

Every slot is a **descriptor** (kind, parameter length, parameters) followed by a 24-byte nonce
and the 48-byte wrapped key (the 32-byte vault key encrypted, then its tag).

```
kind 1 (password), 104 bytes:
     0     1  kind             1
     1     2  parameter length 29
     3     1  Argon2 version   0x13
     4     4  memory           in KiB
     8     4  passes
    12     4  lanes
    16    16  salt
    32    24  nonce
    56    48  wrapped vault key

kind 2 (keyring), 75 bytes:
     0     1  kind             2
     1     2  parameter length 0
     3    24  nonce
    27    48  wrapped vault key
```

A version-1 file MUST have exactly one password slot, first, and at most one keyring slot,
second. A reader MUST refuse any other kind, order, count or parameter length (section 7). In a
file with both slots the password slot's wrapped key ends at byte 141, the keyring slot's at 216.

### 3.3 What is authenticated

| Ciphertext | Key | Associated data |
| --- | --- | --- |
| password slot's wrapped key | password KEK | prefix ‖ the slot's descriptor (kind, length, the 29 parameter bytes) |
| keyring slot's wrapped key | keyring KEK | prefix ‖ `02 00 00` |
| body | vault key | every byte of the file before the body: prefix, generation, slot count, all slots, body nonce, body length |

So a slot is bound to its vault id, its format version and its own parameters (raising or
lowering the memory or swapping the salt makes it fail), and the body authenticates the whole
header, every slot included. A slot's associated data deliberately leaves out the generation and
the other slots: saving does not need any KEK (the vault key is enough), and adding or removing
the keyring slot does not need the password. A slot keeps the format version it was wrapped
under in its associated data; how a later version carries such a slot over is in section 7.

## 4. Contents

The body decrypts to one CBOR data item (RFC 8949), encoded **deterministically** (section 4.2.1
there): definite lengths only, integers and lengths in their shortest form, map keys sorted by
the bytes of their encoding (for text keys: shorter keys first, then bytewise). Nothing follows
the item. In CDDL (RFC 8610):

```cddl
contents = {
  "entries": [* entry],            ; sorted by name, bytewise on the UTF-8; names unique
}

entry = {
  "id": bstr .size 16,             ; random (a UUID version 4); kept on rename; unique
  "name": tstr,                    ; see the limits below
  ? "hosts": [+ tstr],             ; approved hosts (ARCHITECTURE 10.3), sorted, unique; absent when none
  ? "notes": tstr,                 ; absent when empty
  "secret": secret,
  "created": uint,                 ; seconds since 1970-01-01 UTC
  "modified": uint,                ; seconds since 1970-01-01 UTC
}

secret = { "password": password } / { "ssh_key": ssh-key } /
         { "key_passphrase": key-passphrase } / { "token": token }

password = {
  ? "user": tstr,                  ; the user name connections use when they name none
  "password": bstr,
}

ssh-key = {
  ? "user": tstr,
  ? "passphrase": bstr,            ; present when the private key is encrypted
  ? "public_key": tstr,            ; OpenSSH one-line form, for display
  ? "certificate": tstr,           ; OpenSSH certificate, one-line form
  "private_key": bstr,             ; the key file's bytes as given (OpenSSH or PEM)
}

key-passphrase = {                 ; the passphrase of a key kept elsewhere
  ? "user": tstr,
  ? "key_file": tstr,              ; where the key is, as the user named it
  "passphrase": bstr,
}

token = {
  ? "user": tstr,
  "token": bstr,
}
```

The keys are listed above in their canonical order. Secret values (`password`, `private_key`,
`passphrase`, `token`) are byte strings; everything else is text. The empty vault is
`a1 67 65 6e 74 72 69 65 73 80` (`{"entries": []}`).

A reader MUST refuse contents that are not exactly this: an unknown key or kind, a missing
required key, a wrong type, a value over its limit, unsorted or repeated names, hosts or ids, an
empty secret value, or bytes after the item. It MUST also refuse **every other encoding of the
same values**: keys out of canonical order or repeated, a key that is not a text string, an
indefinite length, a head longer than its shortest form, a tag, a float or a bignum where an
integer belongs, and an optional field that is present but empty (`hosts` as `[]`, `notes`,
`user`, `public_key`, `certificate` or `key_file` as `""`: a writer leaves them out). The
contents are therefore byte for byte the deterministic encoding of the values they decode to;
my-cm's reader accepts only that form while it reads, and then encodes what it read again and
compares the two. Version 1 is closed: any new field or kind is a new format version.

### 4.1 Limits

| What | Limit |
| --- | --- |
| vault file | 64 MiB (67,108,864 bytes) |
| entries | 10,000 |
| name | 1 to 128 characters (Unicode scalar values); no white space at either end; the text rule below |
| user name | 1 to 256 bytes when present; the text rule |
| secret value | 1 to 16,384 bytes |
| notes | 16,384 bytes; the text rule, with line feed and tab allowed |
| public key, certificate | 1 to 16,384 bytes each when present; the text rule |
| key file | 1 to 4,096 bytes when present; the text rule |
| approved hosts | 256 per entry, each 1 to 512 bytes; the text rule |

A writer refuses a change that would break a limit (the vault stays as it was); a reader refuses
a file that breaks one. Every text and byte string in the contents is at most 16,384 bytes, so a
reader can bound each one before it allocates anything for it.

### 4.2 The text rule

Every text field is shown to the user as plain text, and must not be able to read as something
it is not. The rule has a fixed part, which a reader enforces, and a part that follows Unicode,
which only a writer enforces:

- **Fixed (reader and writer).** No control character (General Category Cc), except line feed
  and tab in the notes; no line or paragraph separator (U+2028, U+2029); no direction control
  (U+061C, U+200E, U+200F, U+202A to U+202E, U+2066 to U+2069: "Trojan Source",
  CVE-2021-42574).
- **Writer only.** No character that draws nothing (General Category Cf and
  Default_Ignorable_Code_Point: zero-width spaces, word joiners, byte order marks, tags, variation
  selectors, fillers…) except where real writing needs one (a joiner in an Indic conjunct, in
  Arabic-script joining or in an emoji sequence; an emoji presentation selector after an emoji; an
  ideographic variation selector after a CJK ideograph). my-cm applies the connection model's
  rule (`my_cm_model::is_plain_line`, ARCHITECTURE section 10.2), so an entry's name is exactly a
  valid credential name, the name connections refer to it by; notes are checked line by line.

The second part depends on the Unicode version a writer was built with. A reader does not apply
it, so a vault written by an older my-cm under an older Unicode always opens; the contents are
authenticated with the vault key, so only a writer holding that key can have put anything there.

## 5. Opening

A reader MUST perform these checks in this order and stop at the first failure. Nothing of the
contents is returned unless every step succeeded.

Before step 1, my-cm opens and checks the vault's folder (section 9.1) and, when the folder does
not exist or neither the vault file nor its backup is in it, answers *not found* without
creating anything (not the folder, not even the lock file). It opens every file of the vault
relative to the folder it checked, without following a symbolic link and without blocking, and
reads only a regular file: anything else in a vault file's place (a folder, a link, a FIFO, a
device) is *not a file*, which names the file and says to move the thing away.

1. The file is read whole, but never more than 64 MiB + 1 byte; a larger file is **damaged
   (too large)**. A missing file is **missing** if a backup exists, otherwise *not found*.
2. Fewer than 8 bytes that are a prefix of the magic, or more bytes and the first 8 equal to it
   but fewer than 42 in all: **damaged (truncated)**. First 8 bytes not the magic: **damaged
   (not a vault)**.
3. The checksum does not match: **damaged (checksum)**.
4. Format version 0: **damaged (malformed)**. Above 1: **unsupported version** — the reader
   MUST NOT touch the file, MUST NOT fall back to the backup (it is older and saving it would
   overwrite the newer vault), and says which version it found.
5. The structure of section 3 (flags 0, slot count, slot kinds and order, parameter lengths,
   Argon2 version 0x13, body length at least 16, no bytes between the body and the checksum):
   **damaged (malformed or truncated)**.
6. The password slot's parameters within the bounds of section 6: otherwise **parameters
   rejected**, before any derivation.
7. Unwrap the vault key from the slot being used. With a password: derive the KEK (section 2) and
   decrypt the password slot; failure is **wrong password**. With a keyring key: no keyring slot
   is **no keyring slot**; failure is **wrong keyring key**. A wrong password or key MUST NOT
   fall back to the backup.
8. Decrypt the body with the vault key; a failed tag is **damaged (authentication failed)**. The
   checksum passed, so the change was deliberate.
9. Decode and check the contents (section 4); failure is **damaged (invalid contents)**.

### 5.1 Falling back to the backup

When the result is **damaged** or **missing**, the reader opens `<vault>.bak` the same way, with
the same password or key. If that succeeds, the vault is opened from the backup and the caller is
told (what was wrong, and the backup's generation, so the user knows which changes were lost);
this is never silent. If it fails, the error says what was wrong with the vault file and what
became of the backup: there is none, it is damaged too (and how), or it did not open (and why).

The next save after a recovery moves the damaged file aside as `<vault>.damaged-<unix seconds>`
before writing a sound vault file, with `renameat2(RENAME_NOREPLACE)` so it never replaces an
earlier one (`-1`, `-2`… are added within the same second); a file that could not be read is
never deleted by my-cm. It still opens with the password or keyring key it had then, to the
contents of then, so the interface lists such copies and offers to delete them once the user has
checked the recovered vault.

### 5.2 Finishing an interrupted save

After a successful open (not after a recovery), my-cm removes the temporary files an interrupted
save left (`.tmp`, `.bak.tmp`; the lock says no save is running), then reads the backup's header
(no key derivation). When the backup is not this vault's previous version as an ordinary save
leaves it, it is retired at once, by saving (section 8.4):

- its password slot differs from the vault file's (a crash came after a password change or a key
  rotation had replaced the vault file, before it replaced the backup);
- it has a keyring slot that the vault file does not have, or a different one (a crash during the
  removal or the replacement of the keyring slot);
- its vault id differs, or it cannot be read or parsed (a folder in its place is reported, since
  it cannot be replaced: *not a file*).

A keyring slot that the vault file has and the backup lacks is no reason: adding the keyring slot
keeps the previous version as the backup. If this save fails, the vault opens anyway, the error
is reported with it, and the next save retires the backup.

## 6. Argon2id parameters

| | Memory | Passes | Lanes |
| --- | --- | --- | --- |
| Default (written by new vaults) | 256 MiB (262,144 KiB) | 3 | 4 |
| Floor (RFC 9106's second recommendation) | 64 MiB (65,536 KiB) | 3 | 4 |
| Accepted by a reader | 65,536 to 1,048,576 KiB | 3 to 10 | exactly 4 |

The floor is written only when the machine cannot spare the default: my-cm uses the default when
it is at most a quarter of the memory available, otherwise the floor. A reader refuses anything
weaker than the floor, and anything above 1 GiB or 10 passes, so a hostile file cannot make
opening it exhaust the machine (the worst accepted cost is about 13 times the default). The
parameters were measured on the reference machine in M0 (`research/m0/vault-kdf/`).

**Memory available.** Before every derivation my-cm compares the memory it needs with what the
system can give now: `MemAvailable` from `/proc/meminfo`, lowered to the headroom
(`memory.max` minus `memory.current`) of the process's cgroup v2 and of each of its ancestors.
When it does not fit, the derivation is not started and the user is told how much is needed and
how much is available (*not enough memory*), rather than the system's out-of-memory killer
ending my-cm halfway. When neither figure can be read, the derivation is tried. Its memory is
then allocated fallibly, so a machine that still cannot give it gets an error (*out of memory*),
not an abort.

**Upgrading.** The parameters live in the password slot, so they can be raised without breaking
anything: when a vault's parameters are weaker than what the machine can now afford, my-cm
changes the password to the same password with the new parameters right after unlocking
(section 8.3: a new salt and a new vault key), and the previous file is not kept as the backup.

**Never lowered silently.** A password change keeps parameters at least as strong as the present
ones, memory and passes each: weaker ones (as a caller that always passes "what this machine can
afford" would give on a smaller machine) are refused (*weaker parameters*), since they make the
password cheaper to guess for anyone holding a copy written from then on. Lowering them is a
separate, explicit operation (`change_password_with_weaker_params`), still never below the floor,
for a vault that must open on a machine with less memory; the interface says what it costs.

## 7. Versions and migration

- A file's version is the version of its whole layout and contents. This document is version 1.
- A reader reads its own version and every older one; a writer writes only the newest. A newer
  version's reader migrates an older file forwards when it next saves it (the vault key and the
  slots carry over; only the encoding changes).
- A reader MUST refuse a newer version without changing anything on disk (section 5, step 4).
- Any change to the layout, the slot kinds, the associated data, the contents schema or the
  limits a reader enforces is a new version. Version 1 has no optional extensions: the reserved
  flags MUST be 0 and unknown kinds and keys are refused.
- **Slots across versions.** A slot's associated data contains the format version it was wrapped
  under (section 3.3), and migrating a file MUST NOT need every KEK: whoever opens a vault holds
  only the KEK of the slot they opened it with (the password or the keyring key). So a later
  version MUST record in each slot the version it was wrapped under, verify a slot carried over
  from an older file with that version's prefix (magic, that version, flags 0, the vault id),
  and SHOULD rewrap a slot under its own version whenever that slot's KEK is at hand (the
  password slot at a password unlock or change, the keyring slot at a keyring unlock or when it
  is replaced). Migration itself rewrites the body under the vault key and carries every slot
  over unchanged. Version 1 records no such field: every version-1 slot was wrapped under
  version 1.

## 8. Changing a vault

All changes are made in memory and written by a save (section 9). The vault key stays the same
except when a way to open the vault is replaced or removed: 8.2 (replacing or removing the
keyring slot), 8.3 and 8.5.

### 8.1 Creating

Draw the vault key, the vault id, the salt and the nonces; derive the password KEK; write
generation 1 with an empty contents. A vault is never created over an existing vault file or
backup.

### 8.2 The keyring slot

**Adding** ("unlock automatically" turned on, with no keyring slot) draws a new random 32-byte
keyring KEK and wraps the present vault key under it. No password is needed and the vault key
stays: no earlier copy of the file has this slot, so nothing old opens with the new key. Adding
is refused when a keyring slot exists.

**Replacing** (the Secret Service lost the key, or it may have leaked) and **removing** ("unlock
automatically" turned off) need the password, because both draw a **new vault key**, as a
password change does (8.3): the password slot is rewrapped under its present KEK (same salt, new
nonce) and, when replacing, a new keyring slot is made under a new random keyring KEK. Without a
new vault key, the old keyring key, wherever a copy of it is left (an old backup of the desktop
keyring, a Secret Service collection synced elsewhere), would keep opening every later version of
the vault through any older copy of the file that still has the old slot: a `.damaged-*` copy, a
backup the user made. With it, such a copy opens only its own, old contents. The backup is
retired (8.4).

**Handing the key over.** The new keyring key stays inside the vault, wiped when dropped, until
the vault file on disk has the slot it opens: after a successful save, or after a save that
failed once the vault file was already replaced (flushing the folder, retiring the backup). Only
then does the vault tell the caller to store it in the Secret Service under the vault id (or,
after a removal, to delete the key kept there), and it keeps saying so, through later saves,
until the caller confirms. So a new key is never lost while the vault file needs it, and the
Secret Service is never given a key that the vault file on disk does not have yet. A key stored
after a failed save may not be durable on disk; if the system then crashes, the vault file can
come back as the version before it, which the password opens.

The vault crate takes and hands over the 32 bytes only; talking to the Secret Service is the
platform crate's job.

### 8.3 Changing the password, raising the parameters

The current password is checked (its slot must open). Then a **new vault key** is drawn and
wrapped under the KEK of the new password (or of the same password with new parameters) with a
new salt and a new nonce; a keyring slot, if any, is rewrapped under a new random keyring KEK,
which is handed over for the Secret Service once the vault file has it, as in 8.2. The backup is
retired (8.4). The new parameters may not be weaker than the present ones unless asked for
explicitly (section 6).

Why the vault key changes: with only the slot rewrapped, every older copy of the file (a backup
the user made, a `.damaged-*` file kept after a recovery, a copy in a snapshot or on an old disk)
would still open with the old password to the **same** vault key, and that key decrypts every
version written afterwards. The reason to change a password is usually that the old one may be
known; after the change, an old copy with the old password opens only its own, old contents.
Every save rewrites the whole file anyway, so the new key costs nothing more.

### 8.4 Retiring the backup

When a way to open the vault is removed or replaced (password changed, parameters raised,
keyring slot removed or replaced, vault key rotated), the backup would still open with the old
way. The save that follows therefore writes the new version to the backup too (after the vault
file), so no copy that opens with the old way stays in the folder. A crash between replacing the
vault file and replacing the backup leaves the old backup; the next open finds it and retires it
(section 5.2). A `.damaged-*` copy kept after a recovery is not retired: it is the only copy of
whatever it held, so the user decides (section 5.1); after any of these changes it opens only to
its own old vault key, never to the current one (8.2, 8.3).

File systems do not guarantee that overwritten blocks are erased (journals, copy-on-write, SSD
remapping, snapshots, backups of the home folder): after a password change an old copy still
opens with the old password or keyring key, but only to the contents of then.

### 8.5 Rotating the vault key

The same as 8.3 with the password unchanged, for when a keyring key may have leaked together
with an old copy of the file: the current password is checked, a new vault key is drawn, the
password slot is rewrapped under its present KEK (same salt) with a new nonce, and a keyring slot
(if any) is rewrapped under a new random keyring KEK, handed over for the Secret Service as in
8.2. The backup is retired.

## 9. Saving

The vault file and its siblings, all in the same folder (symbolic links to the vault file are
resolved once, when it is opened, so the files sit next to the real file):

| File | What |
| --- | --- |
| `vault.mycm` | the vault |
| `vault.mycm.bak` | the previous version |
| `vault.mycm.tmp`, `vault.mycm.bak.tmp` | being written; removed or replaced by the next save |
| `vault.mycm.lock` | an exclusive `flock` held while the vault is open; a second my-cm is refused |
| `vault.mycm.damaged-<seconds>[-<n>]` | a damaged vault file moved aside after a recovery (section 5.1) |

Every file is created with mode 0600.

### 9.1 The folder

Like OpenSSH's `StrictModes` for `~/.ssh`, the vault's folder must belong to the user (or to
root) and must not be writable by its group or by others; otherwise the vault is neither opened
nor created there (*unsafe folder*), since another user could remove, replace or pre-create its
files. Creating a vault creates a missing folder with mode 0700; opening never creates it.

The folder's path is resolved first (`realpath`: links and `..` followed once). Every folder
above it, up to the user's home folder when the vault is inside it and up to `/` otherwise, must
also belong to the user or to root and not be writable by its group or others, unless it has the
sticky bit (`/tmp`), where only an entry's owner can rename it; otherwise another user could
rename a folder on the way and put their own in its place. The folder itself is then opened once
(`O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`), its owner and mode are checked on that descriptor
(`fstat`), and every later operation is made relative to it: `openat`, `renameat2`, `unlinkat`,
listing it and `fsync` of the descriptor. A folder renamed or replaced by a link after the check
is therefore never used.

Every file is opened with `O_NOFOLLOW` and `O_NONBLOCK` and must be a regular file: a symbolic
link, a FIFO or a device put in place of a vault file is refused (*not a file*), never followed
or waited on. A folder in the backup's place cannot be replaced by a rename either; a save that
would replace it stops with *not a file* (before the vault file changes, in an ordinary save).

### 9.2 A save

A save:

1. **Check** that the vault file still holds exactly the bytes this vault was opened from or
   last saved; otherwise stop with *changed on disk* and write nothing. (After a recovery, move
   the damaged vault file aside instead, without replacing any file, and flush the folder.)
2. **Encode** the contents, increment the generation, draw a new body nonce, encrypt, append the
   checksum.
3. **Write the new version**: remove a leftover `.tmp`, create `.tmp` (`O_CREAT | O_EXCL`), write,
   `fsync`.
4. **Keep the previous version** (an ordinary save): write the previous version's bytes to
   `.bak.tmp` the same way, rename it over `.bak`, `fsync` the folder. (After a recovery the
   backup already holds the previous version and is left alone.)
5. **Replace** the vault file: rename `.tmp` over it, `fsync` the folder.
6. **Retire the backup** (section 8.4 only): write the new version to `.bak.tmp`, rename it over
   `.bak`, `fsync` the folder.

At every point between two steps, the vault file is a complete version, the previous one or the
new one, and the backup is a complete version too; a crash leaves at most `.tmp` files, which the
next open removes (section 5.2). When a step fails (a full disk, a failing device), the temporary files are
removed and the vault stays open with its changes, so the save can be tried again; if the failure
came after step 5, the vault file already holds the new version and the retry writes it again.

The vault crate's tests run every save through a hook called before each step: one test copies
the folder before every step and opens each copy (old or new, never broken, never needing
recovery), another fails each step in turn with `ENOSPC` and checks that the vault stays usable
and the retry writes the new version, and a third crashes a password change before every step
(with and without a recovery before it) and checks that once the new password is on disk, after
the restart no file in the folder opens with the old one to the current vault key. The same
crash test runs for a key rotation and for replacing and removing the keyring slot, and checks
the old keyring key the same way.

## 10. Errors

| Error | Meaning | Backup tried |
| --- | --- | --- |
| not found | no vault file and no backup, or no folder | — |
| already exists | creating over a vault or a backup | — |
| in use | another process holds the lock | — |
| wrong password, empty password | the password does not open the password slot | no |
| wrong keyring key, no keyring slot | the keyring key does not open the keyring slot, or there is none | no |
| unsupported version | written by a newer my-cm; left untouched | no |
| parameters rejected | the password slot's Argon2id parameters are outside the bounds | no |
| damaged (missing, truncated, not a vault, too large, checksum, malformed, authentication failed, invalid contents) | the file cannot be used | yes |
| changed on disk | something else wrote the vault file since it was opened; nothing written | — |
| not enough memory | the KDF needs more memory than is available now; not started | — |
| out of memory | the KDF's memory could not be allocated | — |
| unsafe folder | the vault's folder, or one above it, belongs to another user or others can write to it | — |
| not a file | a folder, a link, a FIFO or a device is in the place of a vault file | the vault file: yes |
| keyring slot present | adding a keyring slot to a vault that has one (replacing needs the password) | — |
| weaker parameters | a password change would lower the Argon2id parameters without asking for it | — |
| too large | a change would break a limit; the vault is unchanged | — |
| I/O (with the step) | the file system failed at that step | — |

No error carries a secret, an entry name or bytes of the file: each is fixed text, so it can be
logged and shown as it is.

## 11. Memory

- The vault key, every KEK, every keyring key and every secret value live in heap allocations of
  their exact size that are wiped when dropped (`zeroize`, `secrecy`); their `Debug` prints
  `[redacted]` and they have no `Display`, `Clone` or `serde` implementation.
- Transient plaintext is wiped too: the encoded contents (in a buffer that wipes every allocation
  it leaves behind when it grows), the decrypted body, Argon2's working memory (allocated by the
  crate, wiped before it is freed) and its BLAKE2b state, and the copy of the vault key a slot is
  encrypted in. The contents' encoder and decoder are written for this one structure: the
  decoder copies each secret once, from the decrypted body into its final allocation, and wipes
  whatever it copied before refusing (an entry decoded before a later one fails is dropped, and
  so wiped); no generic decoder buffers any part of the contents.
- Names, notes, user names and hosts are ordinary strings: they are shown in the interface
  without being revealed.
- **No `mlock`.** Locking pages would cover only some of the copies: the 256 MiB of Argon2's
  memory cannot be locked under the default `RLIMIT_MEMLOCK` (8 MiB), the secrets sit in ordinary
  heap pages shared with other data, the interface toolkit holds its own copy of a revealed
  password, and hibernation writes memory to disk whatever is locked. A partial lock would promise
  more than it keeps. What protects secrets in memory is that they are few, short-lived and
  wiped; swap should be encrypted (Fedora's default zram swap never reaches the disk). Disabling
  core dumps and ptrace (`PR_SET_DUMPABLE` 0) while the vault is open is the main process's job
  (ARCHITECTURE 2.1).

## 12. What this format does not protect

- **Anyone who can write the user's data folder** can replace the vault with another one, or with
  an older version of itself (a rollback is not detected, except while my-cm has the vault open:
  *changed on disk*). Such an attacker runs as the user and is out of scope (ARCHITECTURE 10.4).
- **What the file reveals without a key**: that it is a my-cm vault, its id, how often it was
  saved, whether the keyring can open it, the Argon2id parameters, and the size of the contents
  (so roughly how many credentials it holds). Nothing else: names, kinds, notes and hosts are
  encrypted.
- **A removed way to open the vault** still opens any copy taken before it was removed (a backup
  of the home folder, an old disk), to the contents of then. A password change replaces the vault
  key (section 8.3), and so do replacing and removing the keyring slot (section 8.2), so such a
  copy is useless for anything saved afterwards. Adding a keyring slot keeps the vault key: no
  earlier copy has that slot. A keyring key copied out of the Secret Service while it was in use
  opens every version written while its slot is in place; replacing or removing the slot ends
  that for later versions.

## 13. Test vectors

`crates/vault/tests/vectors/*.json`, each with its inputs (password, Argon2id parameters, salt,
vault id, generation, vault key, keyring key, every nonce, the entries) and the expected values:
the password KEK, each slot's associated data, the contents' CBOR and the whole file.

| Vector | What it covers |
| --- | --- |
| `v1-empty` | a new vault: password slot only, no entries |
| `v1-password-only` | password slot only; a password and an SSH key with every optional field absent |
| `v1-password-and-keyring` | both slots; every kind with every optional field, notes with a line break, approved hosts, a non-ASCII password and name, the largest timestamp |
| `v1-negative` | files that must be refused, each with its reason (`wrong_password`, `checksum_mismatch`, `authentication_failed`, `unsupported_version`, `invalid_contents`…): built from `v1-password-only` by a named change (a flipped byte with or without the checksum recomputed, a cut, version 0 and 2, and contents encrypted properly but not canonical: keys out of order, an indefinite length, a long head, a tag, empty notes present, a direction override in a name, a trailing byte), with one control case that opens |

The vectors use tiny Argon2id parameters (256 and 512 KiB) and are marked
`"test_parameters": true`. A real reader refuses them (*parameters rejected*); only the crate's
own test accepts them, through a reading policy that exists only in its test build. Timestamps
above 2^53 are written as decimal strings, which JavaScript would otherwise round.

They were computed by `check.mjs` in the same folder, an implementation of this document that
shares no code with the crate (Argon2id and ChaCha20-Poly1305 from Node's OpenSSL; HChaCha20,
BLAKE2b and the deterministic CBOR encoder written from their specifications, each checked
against its published test vector first). It also has its own reader, which follows section 5
with a generic CBOR decoder, the contents' schema and the deterministic-encoding comparison: it
opens every positive vector and refuses every negative one for the reason the vector names.
`node crates/vault/tests/vectors/check.mjs` checks them again (Node 24.7 or later; CI runs it);
the crate's tests `vectors::matches_the_vectors` (rebuilds every expected value from the inputs
and opens each file with its password and its keyring key) and
`vectors::refuses_the_negative_vectors_for_their_reasons` check the crate against the same
files.
