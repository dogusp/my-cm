---
name: untrusted-remote
description: How my-cm handles what comes from the other side: terminal output and escape sequences, server banners, clipboard sync, file transfer names, remote displays, imported connection files and opened URLs. Read before touching any of them.
---

# Untrusted remote

Every server the user connects to, and every file they import, may be written by an attacker.

- **Terminal output.** The terminal emulator parses escape sequences in Rust with bounds. Sequences
  that act outside the screen are off or filtered: OSC 52 clipboard writes off by default (per
  connection when on, never reads), no title reporting back to the server, no font or colour
  queries that echo input, hyperlinks (OSC 8) shown with their real target and opened only on a
  click.
- **Banners and messages** (SSH banners, error strings, RDP server messages) are shown as plain
  text, with control characters made visible, never as rich text.
- **Clipboard sync** (RDP, VNC) is per connection and can be turned off; files over the clipboard
  are never opened by themselves.
- **File transfer** (SFTP, RDP drive redirection): remote names cannot escape the target folder
  (`..`, absolute paths, `/` in names, names that are not UTF-8); nothing downloaded is opened or
  run by the app. Drive redirection is off by default and limited to the folder the user chose.
- **Imported connection files** (`.rdp`, other managers' exports, `~/.ssh/config`) are parsed with
  bounds; commands they carry (pre-connect scripts, `ProxyCommand`, `LocalCommand`) are shown to the
  user and never run without approval.
- **URLs** (`ssh://`, `rdp://`, `vnc://`) open the connect dialog filled in; they never connect by
  themselves.
- Every rule here has a test: a corpus of hostile inputs in `tests/corpus/` (escape-sequence
  floods, clipboard writes, tricky file names, malicious import files) that must be handled safely.
