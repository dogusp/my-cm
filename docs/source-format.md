# Source format, version 1

How my-cm keeps connections in a **source**: a folder of plain TOML files that people may edit
by hand, keep on a share, or generate with a script. This is the specification
`crates/sources` implements; ARCHITECTURE section 3.1 has the decisions behind it.

A source never holds a secret. A connection names the credential it signs in with
(`credential = "team-deploy"`); each user resolves that name in their own vault, HashiCorp Vault
/ OpenBao, or by being asked. Passwords, private keys, passphrases and tokens have no key in this
format.

## Layout

```
connections/                    the source's folder (the default source; any folder for others)
├── personal-vps.toml           a connection
├── home-lab/                   a folder
│   ├── folder.toml             its properties (optional)
│   └── nas.toml
└── production/
    ├── folder.toml
    ├── web/
    │   ├── web-01.toml
    │   └── web-02.toml
    └── win-jump.toml
```

- **A connection** is a file whose name ends in `.toml`, other than `folder.toml`.
- **A folder** is a directory. Its `folder.toml`, if there is one, gives it an id, a name and
  notes. A directory without one is still a folder: its name is the directory's name, and it has
  no id until my-cm saves its properties.
- **Which folder** a connection is in is the directory its file is in; there is no key for it.
- A `folder.toml` directly in the source's own folder is reserved and ignored.
- Everything else is ignored without a message: other files (`README.md`, an editor's backup),
  sockets, FIFOs and devices.

The **default source** is `$XDG_DATA_HOME/my-cm/connections`, that is
`~/.local/share/my-cm/connections` when `XDG_DATA_HOME` is not set (an empty or relative
`XDG_DATA_HOME` is ignored, as the XDG Base Directory specification says). my-cm makes it at first
start, and makes sure, at every start, that it and `~/.local/share/my-cm` are private to the user
(mode 0700): group and other permissions are taken off folders that have them, never added, and
no other folder is touched.

## Names

- **Every name** read from a source must be UTF-8, at most 255 bytes, and hold only characters a
  one-line text field takes (see Text): no control characters, no Unicode line and paragraph
  separators, no characters that change the direction of text, no invisible formatting
  characters. An entry whose name breaks this is not read and is reported, with every character
  that is not allowed shown as U+FFFD.
- **Paths** inside a source are at most 4,096 bytes (Linux `PATH_MAX`). What a folder holds
  beyond that is not read, and the folder is reported once.
- **Hidden names** (starting with `.`) are never read. my-cm uses them for its own work:
  - `.my-cm-tmp.<uuid>.<name>`: a file or folder being written (see Writes);
  - `.my-cm-deleted.<uuid>.<name>`: a deleted item kept for Undo (see Deleting);
  - `.my-cm-restore.<uuid>.<name>`: a deleted item whose Undo was asked for but could not be
    done yet, kept until it can be brought back (see Deleting); never removed by my-cm.
  The `<uuid>` is a UUID version 7, which carries the time it was made.
- **File names my-cm makes** come from the item's name: lower-case ASCII letters, digits and `_`
  kept, everything else (spaces, punctuation, other scripts) turned into `-`, runs of `-` made
  one, at most 64 bytes, then `.toml` for a connection. `Home lab` becomes `home-lab`, `Web 01`
  becomes `web-01.toml`. A name with nothing left becomes `connection` or `folder`. If the name is
  taken, `-2`, `-3`… is added (`web-01-2.toml`). A connection never gets `folder.toml`. Lower
  case, so two names never differ only in case on a case-insensitive share (SMB).
- File names do not have to follow this: a file named by hand keeps its name until the
  connection is renamed in my-cm, which then renames the file to match.

## Connection files

```toml
# Comments are kept when my-cm rewrites the file.
format = 1
id = "0193b2c4-7d1e-7a3b-9c4d-5e6f7a8b9c0d"
name = "web-01"
protocol = "ssh"
host = "web-01.example.org"
port = 22
user = "deploy"
jump = "0193b2c4-7d1e-7a3b-9c4d-5e6f7a8b9c0e"
notes = "Nginx front end"

[ssh]
sign_in = "credential"
credential = "team-deploy"
forward_agent = false
forward_x11 = false

[[ssh.tunnels]]
id = "0193b2c4-7d1e-7a3b-9c4d-000000000001"
kind = "local"
listen_host = "127.0.0.1"
listen_port = 5432
target_host = "db.example.org"
target_port = 5432
description = "The database, from here"
start = "with-session"
enabled = true
```

### Top level

| Key | Type | Required | Meaning |
| --- | --- | --- | --- |
| `format` | integer | yes | `1`. A file with a higher number is not read and never rewritten ("written by a newer my-cm"). |
| `id` | string | yes | The connection's stable id: a UUID, 36 characters, `8-4-4-4-12` hexadecimal digits with hyphens. my-cm makes version 7 ids; any version is read, but never the nil (`000…`) or max (`fff…`) UUID. Local state (recent connections, pinned certificates, approved powers) is kept by (source, id), never by the id alone, so a rename or a move keeps it and a copy of a source does not share it. |
| `name` | string | yes | The name in the tree: 1 to 128 characters, one line, no spaces at the ends. |
| `protocol` | string | yes | `ssh`, `rdp` or `vnc`. |
| `host` | string | yes | A DNS name, an IPv4 address or an IPv6 address (see Hosts). |
| `port` | integer | no | 1 to 65535. Absent: 22, 3389 or 5900 by protocol. |
| `user` | string | no | The user to sign in as: 1 to 256 characters, one line (`@` and `\` allowed). No whitespace, none of `` ' ` " $ ; & < > \| ( ) { } ``, no `-` first and no `\` last: a user name is expanded into commands (`%r` in a `ProxyCommand`), and these are the characters OpenSSH 9.6 refuses there for that reason (CVE-2023-51385), plus `$` and whitespace. |
| `jump` | string | no | The id of the SSH connection to go through. Its own `jump`, if any, comes before it; at most 8 hops, no cycles, every hop SSH (checked when connecting, since hops may be in other sources). For RDP and VNC the session runs in an SSH tunnel through it. |
| `notes` | string | no | 1 to 2,048 characters; new lines and tabs allowed, otherwise as Text says. CRLF line ends are read as LF. Notes that look like they hold a secret (a private key block, `password=…`, a password given to a command) load with a warning. |
| `ssh`, `rdp`, `vnc` | table | no | The protocol's settings; absent means all defaults. Only the table of `protocol` is read; my-cm removes the others when it rewrites the file. |

### `[ssh]`

| Key | Type | Default | Meaning |
| --- | --- | --- | --- |
| `sign_in` | string | `"ask"` | `ask` (every time, nothing saved), `credential`, `vault-certificate` (a certificate signed by HashiCorp Vault / OpenBao), `agent` (the user's ssh-agent), `key-file`. |
| `credential` | string | | The credential's name, 1 to 128 characters, one line. Required with `sign_in = "credential"`. |
| `vault_role` | string | | The SSH role that signs: 1 to 128 of `A–Z a–z 0–9 . _ -`, not only dots. Required with `vault-certificate`. |
| `key_file` | string | | The private key's path, starting with `/` or `~/`, 1 to 1,024 characters. Required with `key-file`. Only the path is kept; the key stays where it is. |
| `forward_agent` | boolean | `false` | Forward the user's ssh-agent. |
| `forward_x11` | boolean | `false` | Forward X11 windows. |
| `proxy_command` | string | | A `ProxyCommand` kept from an import, 1 to 1,024 characters, one line. **It never runs because a file says so**: it is a power (see Powers). A command that looks like it holds a secret (`sshpass -p`, `-pw`, `--password`) loads with a warning. |
| `tunnels` | array of tables | none | At most 32, see below. |

`credential`, `vault_role` and `key_file` are ignored unless `sign_in` names them; my-cm removes
them when it rewrites the file with another `sign_in`.

### `[[ssh.tunnels]]`

| Key | Type | Default | Meaning |
| --- | --- | --- | --- |
| `id` | string | required | The tunnel's id, a UUID as above. A rewrite keeps each tunnel's unknown keys with its id, however the list was reordered. |
| `kind` | string | required | `local` (a port here reaches a target as the server sees it), `remote` (a port on the server reaches a target here), `socks` (a SOCKS proxy here). |
| `listen_host` | string | `"127.0.0.1"` | Where it listens: here for `local` and `socks`, on the server for `remote`. |
| `listen_port` | integer | required | 1 to 65535. Two `local`/`socks` tunnels, or two `remote` ones, cannot listen on the same port of the same address, compared by meaning: `localhost` is `127.0.0.1` and `::1`; `0.0.0.0` takes every IPv4 address (and any name); `::` takes every address; names are compared without case, but with their final dot (`proxy` and `proxy.` may resolve differently under search domains). |
| `target_host`, `target_port` | string, integer | required for `local` and `remote` | Where it forwards to. Not allowed for `socks`. A name's final dot is kept as written: `db` goes through the resolver's search domains, `db.` does not. |
| `description` | string | | 1 to 80 characters, one line. |
| `start` | string | `"with-session"` | `with-session` or `by-hand`. |
| `enabled` | boolean | `true` | Its switch. |

### `[rdp]`

| Key | Type | Default | Meaning |
| --- | --- | --- | --- |
| `domain` | string | | The Windows domain, 1 to 255 characters, one line. |
| `credential` | string | | The credential's name; absent asks at every connection. |
| `gateway_host` | string | | A Remote Desktop Gateway; absent connects directly. |
| `gateway_port` | integer | `443` | Only with `gateway_host`. |
| `gateway_credential` | string | the connection's | Only with `gateway_host`. |
| `screen` | string | `"fit-window"` | `fit-window` (resize with the window), `full-screen`, or `<width>x<height>` with each side 200 to 8,192 (`1920x1080`). |
| `all_monitors` | boolean | `false` | Use all monitors. |
| `share_clipboard` | boolean | `true` | Share the clipboard. |
| `share_sound` | boolean | `true` | Play the remote sound here. |
| `share_folder` | boolean | `false` | Share a folder the user picks when connecting (never the whole disk). |
| `share_printers` | boolean | `false` | Share printers. |
| `share_smart_cards` | boolean | `false` | Share smart cards. |

### `[vnc]`

| Key | Type | Default | Meaning |
| --- | --- | --- | --- |
| `credential` | string | | The credential's name; absent asks at every connection. |
| `scale_to_window` | boolean | `true` | Scale the screen to the window, keeping its aspect ratio. |
| `view_only` | boolean | `false` | Send no input. |
| `clipboard` | boolean | `false` | Share the clipboard. |

### Hosts

- A **DNS name**: ASCII only (an internationalised name in its `xn--` form), at most 253
  characters plus an optional final dot, labels of 1 to 63 letters, digits, `-` or `_` that do not
  start or end with `-`. A name whose last label is all digits is refused: it is an IPv4 address
  that did not parse (`10.0.0.256`, `010.1.1.1`, `127.1`), and resolvers disagree on such forms.
- An **IPv4 address** in dotted decimal, four parts, no leading zeros.
- An **IPv6 address**, with an optional zone after `%` (an interface name of 1 to 15 letters,
  digits, `.`, `_`, `-`): `fe80::1%eth0`. my-cm writes it without brackets and reads it with or
  without.

### Text

Every string value is checked by the model's types (`crates/model`, `text.rs`): beyond its length
and line rules, none may hold

- control characters (Unicode General Category Cc), or the line and paragraph separators U+2028
  and U+2029 (notes allow new lines and tabs);
- the characters that change the direction of text: U+061C, U+200E, U+200F, U+202A to U+202E,
  U+2066 to U+2069 ("Trojan Source");
- characters that draw nothing: all of General Category Cf and all of
  Default_Ignorable_Code_Point, as of Unicode 16 (among them U+00AD soft hyphen, U+034F
  combining grapheme joiner, U+115F, U+1160, U+3164 and U+FFA0 Hangul fillers, U+17B4 and U+17B5
  Khmer inherent vowels, U+180B to U+180F Mongolian variation selectors, U+200B zero-width
  space, U+2060 to U+206F word joiner and invisible operators, U+FE00 to U+FE0F variation
  selectors, U+FEFF byte order mark, U+FFF9 to U+FFFB, U+E0000 to U+E0FFF tags and variation
  selectors).

A few of these are needed by real writing, and are allowed only where they do that:

- U+200C zero-width non-joiner and U+200D zero-width joiner right after a virama (Devanagari and
  the other Indic scripts), as RFC 5892 (appendix A.1 and A.2) allows them in domain names;
- U+200C also between a letter that joins to the next one (Joining_Type L or D) and a letter that
  joins to the previous one (R or D), with only transparent marks (T) between: Persian and the
  other Arabic-script languages (RFC 5892, A.1);
- U+200D also between two Extended_Pictographic characters (an emoji sequence such as a family),
  the first one possibly followed by skin tone modifiers or U+FE0F;
- U+FE0E and U+FE0F (text and emoji presentation) right after an emoji that is not ASCII, or after
  `#`, `*` or a digit when U+20E3 (keycap) follows;
- U+E0100 to U+E01EF (ideographic variation selectors) right after a CJK unified ideograph.

Anywhere else they would only hide a difference: `пр\u200Cод` is refused while `прод` is not. The
properties are the Unicode Character Database's, generated into
`crates/model/src/unicode_tables.rs` by `crates/model/tools/unicode_tables.py`.

### Tables in other forms

Any table may also be written inline (`vnc = { view_only = true }`) or with dotted keys
(`vnc.view_only = true`), and the tunnel list as an array of inline tables. my-cm reads all of
them; when it rewrites the file, an inline table becomes a standard one (keeping its keys).

## Folder files (`folder.toml`)

```toml
format = 1
id = "0193b2c4-7d1e-7a3b-9c4d-5e6f7a8b9c12"
name = "Production"
notes = "Owned by the platform team."
```

| Key | Type | Required | Meaning |
| --- | --- | --- | --- |
| `format` | integer | yes | `1`. |
| `id` | string | yes | The folder's stable id, as for connections. |
| `name` | string | no | Its name in the tree, as for connections. Absent: the directory's name. |
| `notes` | string | no | As for connections. |

Defaults that a folder's connections inherit (ARCHITECTURE section 3.1 mentions them) are not in
format 1: no screen for a folder's properties is drawn yet, and they come with it. A newer my-cm
that adds them keeps format 1 readable by this one, through unknown keys.

## Powers

A few settings act on the user's own computer, not only on the server (ARCHITECTURE section
10.3): `jump`, `ssh.forward_agent`, `ssh.forward_x11`, `ssh.key_file` (with
`sign_in = "key-file"`), `ssh.proxy_command`, every enabled tunnel, and `rdp.share_folder`,
`rdp.share_printers`, `rdp.share_smart_cards`, and `vnc.clipboard`. Whoever can write a shared
source could set them, so **a connection uses its powers only after the user approved them on
their own computer**. The approval is local state, kept by (source, connection id, digest of
exactly those settings and of whom they go to), never written to a source. Powers are given to a
server, so the digest covers the connection's protocol, host, effective port (the protocol's
default when `port` is absent) and user too, whenever there is at least one power: when any power
changes, or the same powers point at another server or user, my-cm asks again. Until a
connection's powers are approved its tunnels start only by hand, and nothing else of the list is
used. The digest is BLAKE2b-256 over a canonical encoding, specified in
`crates/model/src/powers.rs`: it does not change with key order, comments, tunnel order, ids or
descriptions, or the case of a host name, and changes with any change to a power or to whom they
go. A host name's final dot counts (`db` and `db.` are different names under search domains).

When a `proxy_command` is run (M3), an expanded value can never become shell syntax
(CVE-2023-51385): the command is split into words and run without a shell, each `%h`, `%p`,
`%r` token expanded inside its own word; or, where a shell is needed, a value holding a character
a shell gives meaning to is refused, as OpenSSH 9.6 and later do.

A key file named here is read only as a regular file of bounded size, opened non-blocking, so a
FIFO or a device put at its path cannot stall my-cm.

## Unknown keys

A key this version does not know is **kept**: it is listed (at most 64 per file) for the editor's
Advanced page, and when my-cm rewrites the file it leaves the key, its value and its comments
where they were. So a file written by a newer my-cm keeps the newer fields when an older my-cm
saves it.

An unknown key is listed as a key path, such as `ssh.tunnels[2].priority`: each key cut to 128
characters, every character a one-line text field refuses (see Text) replaced by U+FFFD, and in
double quotes, as TOML writes it, unless it is made only of ASCII letters, digits, `_` and `-`
(`ssh."a.b"` is one key named `a.b`; `ssh.a.b` would be two).

A rewrite changes only the keys it knows: an unchanged value stays byte for byte as written
(including its formatting and the comment after it), a changed value keeps the comment after it,
and a key that no longer applies (a `credential` after `sign_in` changed) is removed. Saving a
connection that did not change writes nothing at all.

An unknown key whose name means a secret (`password`, `passwd`, `passphrase`, `secret`, `token`,
`privatekey`, `apikey`, case aside: as the whole key once everything but letters and digits is
taken out, as one of its words split at other characters and at a lower-case letter followed by
an upper-case one, or, for the words longer than six letters, anywhere in it) is reported as a
warning. my-cm never writes such a key and never uses it. It is still **kept when my-cm rewrites
the file**, like every unknown key (my-cm does not delete what someone else wrote); the warning
asks whoever keeps the source to remove it, since everyone who can read the source can read it.
Its value is never shown.

## Limits

| What | Limit | Beyond it |
| --- | --- | --- |
| A file | 64 KiB | not read (checked before reading, and again while reading) |
| Folder nesting | 32 levels below the source's folder | the deeper folder is not read |
| Items (connections and folders) | 100,000 per source | the rest of the source is not read |
| Entries looked at (of any kind) | 1,000,000 per source | the rest of the source is not read |
| String values | as each key says above | the file is not read |
| Tunnels | 32 per connection | the file is not read |
| TOML nesting | the parser's limit (`toml_edit`, bounded by default) | the file is not read |
| A path inside the source | 4,096 bytes | what the folder holds is not read |
| Problems reported | 1,000 per refresh | counted, not listed |

The largest connection these limits allow fits in 64 KiB (a test proves it); only unknown keys
kept from a newer my-cm can make a rewrite too large, and then the save fails with a message
instead of writing.

## Reading

- The source's own folder may be reached through symbolic links (the user chose the path).
  **Inside it, no symbolic link is followed**: every name is opened relative to its folder with
  `O_NOFOLLOW`, one at a time, so a link (or a name swapped for one while my-cm looks) cannot lead
  outside the source. A link is reported and ignored.
- Files are opened non-blocking and checked to be regular files after opening, so a FIFO put in
  place of a file cannot stall my-cm.
- Folders are read depth first, and only the folders on the way down are open at once (one per
  level), however many folders a folder holds.
- **A file that cannot be used** (not UTF-8, not TOML, a missing or wrong key, a value the model
  refuses, two tunnels on one port, a newer `format`) is not loaded and is reported with the key
  it is about; the rest of the source loads. Its error is remembered and the file is not parsed
  again until it changes.
- **Two files with one id** (a copied file): the file at the path that held the id at the
  previous refresh keeps it, and the other is reported and not loaded (a move made by my-cm
  carries the id's path along). Files that appear together with one id,
  none of which held it (two copies, or a copy found at the first read), are all reported and
  none is loaded until one of them gets a new id: a newcomer never takes an id, nor the local
  state kept for it. A new item is not given an id that a file left out this way holds. A folder whose `folder.toml` repeats an id keeps its place in the tree
  without its properties, by the same rule.
- **The source's folder itself** is remembered by its device and inode. If another folder is at
  its path at a refresh (a share was unmounted and its empty mount point is read, or the folder
  was replaced), the refresh says so before what that did to the items, and no write goes to the
  new folder until a refresh has read it.
- A refresh reads a file again only if its device, inode, size, modification time or change time
  changed, or its modification time is within 2 seconds of the last read (file systems with coarse
  clocks can change a file twice in one tick). A refresh of a large source on a share therefore
  costs about one `stat` per entry.

## Writes

- **Atomic**: the new content goes to `.my-cm-tmp.<uuid>.<name>` in the same folder, is synced
  (`fsync`), renamed over the file, and the folder is synced. A crash leaves the old file or the
  new one, never a mix; an interrupted write leaves only a hidden temporary file. A replaced file
  keeps its permission bits; its owner becomes the user who saved it.
- **Never over someone else's change**: an edit carries the *revision* it started from (the
  BLAKE2b-256 hash of the file's bytes). Before writing, my-cm reads the file again; if its hash
  differs, or the file is gone, nothing is written and both versions are handed to the conflict
  screen (DESIGN `conflict.png`), which saves over their version once the user chose. A
  cryptographic hash, so a writer cannot craft a change that keeps the hash. Between that check
  and the rename there is a window of microseconds in which another computer's save could still
  be replaced; file locks would not close it on NFS and SMB, where they are unreliable.
- **New files** never replace one: they are renamed into place with `RENAME_NOREPLACE`, or on
  file systems without it (NFS) linked into place (`link` fails if the name exists) and the
  temporary name removed; if the old name cannot be removed, the link is taken back, so a file is
  never left under two names. On file systems that refuse hard links too (some SMB servers), a new
  file's rename is a check and a rename, which a writer on another computer could race, as for
  folders below.
- **Written, not yet on disk**: once the rename happened the save is reported as done; if the
  folder could not be synced afterwards, the save says so (a crash of the computer in the next
  seconds could undo it), but it is never reported as failed, so the next save does not see its
  own write as someone else's.
- **New folders** are built under a hidden name (with their `folder.toml`) and renamed into place,
  so others never see one half made. Where `RENAME_NOREPLACE` is missing, a folder's rename is a
  check and a rename, which a writer on another computer could race.
- **Renaming** a connection writes the new content first and then renames its file, so a crash in
  between leaves the new content under the old file name, never two files with one id. The file
  name is a convenience: if the rename fails, the save has still happened under the old file name.
  Renaming a folder works the same way (its `folder.toml` first, then the directory).
- **Moving** an item within a source is a rename (keeping its file name if it is free in the
  target folder). Copying to another source is a new item with a new id.

## Deleting

Deleting does not ask; the window offers Undo for 8 seconds (DESIGN principle 8, `deleted.png`).
During those seconds the item is kept **in its own folder under a hidden name**,
`.my-cm-deleted.<uuid v7>.<name>` (a folder with everything in it):

- it is gone for everyone at once (hidden names are never read), and nothing was copied: a rename
  in the same folder is atomic and cannot fail for lack of space or cross a file system;
- **Undo** renames it back (to a free name like it if the old one was taken meanwhile). If a
  folder above it was renamed or moved meanwhile, it is found by its hidden name, which is
  unique (it carries a UUID), in whichever folder of the source holds it, and comes back there.
  Undo of several deletes brings the newest back first, so a folder deleted after an item in it
  is back before the item; an item's Undo alone brings back such a folder first. If Undo cannot
  be done now (the source went offline or read-only), the window says so and keeps Undo offered
  (decided 2026-12-22: an Undo asked for is never turned into a final delete);
- **an Undo asked for is written down on this computer before it is tried**, in the file
  `undo-later` in my-cm's data folder (next to the default source, never in a source): one line
  per Undo, the source's folder, the item's folder and its hidden name, each in hexadecimal; the
  file is only this user's (mode 0600) and is replaced whole, atomically, at every change. The
  line goes once the Undo is done or the item is nowhere in the source. So a crash, a kill or a
  power loss after Undo was pressed loses nothing: my-cm brings the item back the next time it
  reads that source and may write it. While a line for a source is left, or while the file
  cannot be read, my-cm sweeps nothing in that source (an item named there could be one the
  sweep removes); a line it cannot read is kept as it is, and a file it cannot read is never
  rewritten;
- when my-cm closes with an Undo still not done and the source can be written, the item is
  renamed to `.my-cm-restore.<uuid v7>.<name>`, which no sweep removes, and is brought back at
  the next start;
- when Undo is no longer offered, my-cm removes it for good (never following a link inside it);
- if my-cm stopped before that (a crash), the leftover is removed later: my-cm removes its hidden
  leftovers older than a week (below), taking the age from the UUID v7 in the name (a rename
  keeps a file's dates, and dates can be set by anyone). Hidden files that are not my-cm's are
  never touched.

A folder that holds items this window deleted a moment ago and still offers to undo can be
deleted: those hidden items are its own, not entries the user did not see, and go with the
folder (an item whose Undo was asked for and is still waiting is not: it must stay where its Undo
finds it).

A connection is deleted only over the revision the user saw; if it changed meanwhile, the delete
is a conflict like a save. A folder is deleted only if what it holds is what was read: before it
is renamed away it is read again, and if a connection or folder was added, changed or removed in
it, or a file that could not be read changed, nothing is deleted and the conflict says so. If it
holds **entries the tree does not show** (a README, a file whose name is not allowed, a symbolic
link, a folder nested too deep, a hidden entry such as a colleague's Undo, a file that could not
be read, a copy left out for its id), nothing is deleted either: the conflict lists them (the
first 100 by path, the rest counted) and the user is asked. Deleting again with that answer
deletes them too, only if the folder still holds exactly those entries. Removing a folder for good
stops after a million entries in the whole tree, so a tree someone keeps filling cannot keep it
going.

Leftovers are removed when they are more than **a week** old. The age comes from the clock of
the computer that made the leftover, and computers sharing a source do not agree on the time to
the minute; a week is far more than any Undo and any difference between clocks, so a colleague's
item in its 8 seconds of Undo is never removed. A leftover that cannot be removed is counted and
left for the next time, and does not stop the others; folders are read entry by entry, without
holding their listing.

**A shared source has one gap**, written down here because it cannot be closed without a server:
the `undo-later` file protects an Undo only from this user's own sweeps. Another user's my-cm,
sharing the source, does not know of it and sweeps a `.my-cm-deleted` item once it is old enough;
and an Undo asked for while the source is offline cannot be renamed to its `.my-cm-restore` name
until the source is back. So an item whose Undo was asked for on a computer that then stays away
from the shared source for longer than the leftover age can be removed by a colleague's my-cm.
That is why the age is a week, not a day (decided 2026-12-22): it covers a weekend or a holiday
away from the share, and a longer age costs only that a crash's leftovers stay hidden longer
(they take some space, and deleting the folder that holds one asks first).

## Watching for changes by others

- On a **local** file system my-cm watches every folder of the source with inotify and refreshes
  when something changes (after 200 ms of quiet, at most 1 s after the first change; events about
  hidden names alone are ignored). New folders are watched after the refresh that finds them, and
  one more refresh catches what was written into them before.
- On **NFS, SMB/CIFS, FUSE** (sshfs, rclone, gvfs) and other network or cluster file systems
  (9p, Ceph, AFS, Coda, GFS2, OCFS2, Lustre, GPFS, VirtualBox shared folders, OrangeFS, NCP),
  found by the `statfs` magic number, inotify does not see other computers' changes, so the
  source is refreshed **every 10 seconds** and when the window gains focus. Unknown file systems
  are taken as local.
- Each folder is watched through a descriptor opened the way a refresh opens it (one name at a
  time, no symbolic link followed) and handed to inotify as `/proc/self/fd/<n>`, so a folder
  swapped for a link is never watched where the link points.
- If inotify cannot be set up (no instances or watches left, no `/proc`), the source is polled
  instead.
- If the kernel's event queue overflows, the whole source is refreshed.

## Offline and read-only sources

- A source whose folder is missing, is not a folder, cannot be read, or whose file system fails
  (an unmounted or unreachable share: `EIO`, `ESTALE`, `ENOTCONN`, timeouts) is **offline**: it
  keeps the connections of its last read, marked offline and read-only, and can still be opened;
  edits wait until it is back. It is read again at the next refresh.
- A source my-cm may not write (folder permissions, or a read-only mount) is **read-only**: read
  normally, never written.
- A hard-mounted NFS share whose server is down makes every file call wait until the server is
  back. So every call into a source is made on a blocking thread, never on the window's or the
  async runtime's threads, and no second call is started on a source whose last one has not
  returned (a requirement `crates/sources` states for its caller, the core).

## Compatibility

- `format` changes only when an older my-cm could misread a file. New keys do not change it:
  they are unknown keys to an older my-cm, which keeps them.
- A file with a higher `format` is shown as a problem ("written by a newer my-cm") and never
  rewritten.
