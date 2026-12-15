---
name: protocols
description: The rules for every remote protocol in my-cm (SSH, RDP, VNC and later ones): specifications, host key and certificate checks, credentials at the moment of use, timeouts, reconnects, tests. Read before writing or changing anything that speaks a protocol.
---

# Protocols

Which protocols come first and which libraries implement them is an open decision (CLAUDE.md);
each one gets its own section here, with its library, version and the spec sections it follows,
when it is chosen. These rules hold for all of them.

## Trust
- **SSH host keys** are checked against our known-hosts store (and, read-only, the user's
  `~/.ssh/known_hosts`): an unknown key asks with its SHA-256 fingerprint and key type; a changed
  key stops the connection with a warning that cannot be clicked through in one step. No option
  turns the check off.
- **TLS and RDP certificates** are verified against the system's trust store; a self-signed or
  mismatched one asks once with its fingerprint and is pinned per connection, a changed pin stops.
- **VNC** without TLS is plain text on the wire: say so on the connection, prefer tunnelling it
  through SSH, and never send a stored password over it without the user having chosen to.

## Credentials
- Read from the vault at the moment of connecting, passed to the library, dropped and zeroised
  right after; never cached in a session object longer than the handshake needs.
- SSH keys: from the vault, from the user's `ssh-agent` (`SSH_AUTH_SOCK`) or from a key file the
  user picked; agent forwarding is off by default and per connection when on.
- Never on a command line or in a child's environment (the `credential-safety` skill).

## Sessions
- Every connect has a timeout; every session notices a dead peer (keep-alives) and ends in a typed
  error the interface explains, with reconnect offered, never a hang.
- Jump hosts and tunnels are explicit in the connection's settings and shown to the user.
- Data from the server is untrusted (the `untrusted-remote` skill).

## Tests
Each protocol has: unit tests, fuzz targets for what parses server data, and live tests against
its containerised server, including the hostile cases in the `testing` skill.
