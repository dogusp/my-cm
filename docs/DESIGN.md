# my-cm design

How my-cm looks and behaves, and why. The owner approved the look on 2026-12-16 after two rounds
of drawings; the 36 screens below are that approval. **Interface code follows these screens.** A
screen that is not drawn here is drawn first (in the same style, light and dark) and approved by
the owner before its code is written; a change to an approved screen is drawn and approved the
same way. Decisions that the screens leave open are taken by the rules in this document and
written here with their reason.

## Principles

These are the decisions behind every screen, each with its reason.

1. **Keys belong to the remote side.** While a terminal or a remote screen has the focus, every
   key goes to it, so Ctrl+K, Ctrl+W or Ctrl+R still work in bash, vim and Windows. my-cm's own
   shortcuts use Ctrl+Shift, as terminal programs do. In RDP and VNC the keyboard is grabbed
   (system shortcuts such as Alt+Tab and Meta go to the remote computer) and **Right Ctrl** lets go
   of it, like VirtualBox's host key.
2. **Status is never shown by colour alone.** Filled circle: connected. Ring: connecting.
   Triangle: lost or failed. Each mark has an accessible name ("Connected", "Connecting",
   "Connection lost", "Failed"), and the session header and banners say the state in words.
   Reason: about one man in twelve cannot tell the status colours apart, and screen readers need
   words.
3. **Selection reads without colour**: an accent background plus a 3 px accent bar on the leading
   edge. A context menu's target row gets an accent outline while the menu is open.
4. **Our own title bar.** The tab strip is the title bar, as in browsers: drag it to move,
   double-click to maximise, edges resize, our window buttons on the right. my-cm asks Wayland for
   client-side decorations (and draws them on X11 too), so the window is the same under KDE, GNOME
   and every other desktop. Reason: one product on every desktop, and 44 px of vertical space saved.
5. **Errors say what happened and what to do**, in one or two sentences, in sentence case. No
   "Error:" prefix, no codes without words. The technical details sit behind **Show log**.
   Connecting shows its steps (name found, jump host reached, host key checked, certificate got,
   shell opened) so the failing step is visible.
6. **Host keys are checked, never accepted silently.** A new key is shown with its SHA-256
   fingerprint and where to compare it; "Trust once" is offered beside "Trust and connect". A
   changed key stops the connection before anything is sent; replacing it means typing the
   host's name. my-cm keeps its own known-hosts file; `~/.ssh/known_hosts` is read, never changed.
7. **Text from a server or a shared source stays plain**: names, banners, file names, window
   titles and connection fields are shown as plain text, cut with an ellipsis, never as links or
   markup. Reason: they may be written by an attacker (see the `untrusted-remote` skill).
8. **Messages.** Inside the window: a short message at the bottom with Undo, for 8 seconds (a
   delete is undone, never confirmed with a dialog). On the desktop, through the notification
   portal, only while my-cm is not in front: a session lost, a transfer finished, a Vault sign-in
   about to expire. Desktop notifications never quote server output.
9. **Remote screens keep their aspect ratio** on a dark surround, never stretched. In full screen
   a bar slides down from the top edge, hides after two seconds and can be pinned.
10. **Shared sources hold no secrets**, and the screens say so where it matters (the editor's
    folder field, the credential name set-up, the import summary).
11. **Accessible and keyboard-operable everywhere**: every control is reachable with Tab and the
    arrow keys, has an accessible name and role, and shows a visible focus ring; nothing is
    smaller than 11 px; contrast follows WCAG 2.2 AA (4.5:1 for text, 3:1 for marks and borders
    that carry meaning).

## Tokens

### Colour

my-mail's graphite palette. Names are the token names the interface uses.

**Which theme** (2026-12-22): the desktop's light/dark preference from the Settings portal
(`color-scheme`), followed live; Settings → Appearance can fix it to light or dark. When the
desktop states no preference, or there is no portal, my-cm is **dark**: every screen was drawn
and approved in dark first, and a connection manager is mostly terminals and remote screens on
the dark surround. The portal's high-contrast preference is read but has no tokens yet.

| Token | Dark | Light | Use |
| --- | --- | --- | --- |
| `win` | `#14171c` | `#e1e4ea` | window background, title bar |
| `pane` | `#1a1e24` | `#e9ecf0` | panes, active tab |
| `raised` | `#232830` | `#e9ecf0` | dialogs, menus, cards (light: same as the pane) |
| `term` | `#0d0f12` | `#f8f9fb` | terminal background, remote-screen surround (dark) |
| `tfg` | `#d7dce4` | `#232831` | terminal default foreground |
| `border` | `#2c323b` | `#c5ccd6` | separators, control borders |
| `bstrong` | `#4a5361` | `#a3adba` | window border, dialog border, strong separators |
| `text` | `#e6e9ef` | `#232831` | primary text |
| `soft` | `#c9cfd8` | `#3a414c` | secondary text, inactive tabs |
| `muted` | `#9aa3b2` | `#565d6a` | hints, notes, icons |
| `faint` | `#6b7381` | `#7d8592` | disabled text |
| `accent` | `#62a9ef` | `#005db9` | primary buttons, focus, selection bar, links of our own |
| `on` | `#0d0f12` | `#ffffff` | text on `accent` |
| `sel` | `#203f5f` | `#bfd2e6` | selected row background |
| `seli` | `#262e3a` | `#d6dce4` | protocol badges, inactive selection |
| `pos` | `#36c888` | `#146c43` | connected mark, success |
| `warn` | `#feca6e` | `#84550b` | lost mark, offline source, warnings |
| `neg` | `#f15e5f` | `#a11620` | failed mark, destructive actions |
| `hl` | `#5c4a14` | `#f3dfa6` | search match background in the terminal |
| `tint` | `rgba(20,23,28,.45)` | `rgba(225,228,234,.45)` | dialog scrim, first layer (washes the window) |
| `scrim` | `rgba(0,0,0,.40)` | `rgba(35,40,49,.20)` | dialog scrim, second layer (darkens it) |

Dialogs dim the window with both layers, `tint` under `scrim`, and carry the shadow
`0 18px 48px rgba(0,0,0,.35)`. The terminal's 16 ANSI colours are a separate, user-selectable
scheme; the default schemes are written down with the terminal milestone (M3), with their
contrast measured against `term`.

### Type

Ubuntu Sans for the interface and Ubuntu Sans Mono for terminals, addresses, fingerprints and
badges, both bundled (Ubuntu Font Licence 1.0) and never taken from the system.

| Style | Font | Use |
| --- | --- | --- |
| `title-l` | 600 20/26 | first-start and empty-state titles |
| `title-m` | 600 18/24 | dialog titles |
| `title-s` | 600 16/20 | settings page titles, card titles |
| `body` | 400 14/20 (21 in prose) | dialog text, settings text |
| `body-strong` | 500 14/20 | field values that matter |
| `ui` | 400 13/18 | tree rows, buttons, inputs, menus |
| `ui-strong` | 500 13/18 | open connections in the tree, button labels |
| `small` | 400 12/16 (17 in prose) | hints under fields, status bar |
| `small-strong` | 500 12/16 | section labels, tab labels |
| `key` | 500 11/14 | key caps (`Ctrl Shift K`) |
| `badge` | Mono 500 11/15 | protocol badges (`SSH`, `RDP`, `VNC`) |
| `mono` | Mono 400 13/18 | terminal (default size, user-adjustable), addresses, fingerprints |

Nothing is smaller than 11 px.

### Size and shape

| Element | Value |
| --- | --- |
| Title bar / tab strip | 44 px high |
| Tab | 176 px wide, 36 px high, radius 6 px at the top, active tab on `pane` with a 2 px accent top bar |
| Connection pane | 264 px wide by default, resizable, can be hidden |
| Tree row | 28 px, indent 16 px per level, protocol badge 32 px wide |
| Buttons and inputs | 30 px high, radius 6 px, padding 12 px |
| Icon buttons | 30×30, icons 16 px, stroke 1.8 |
| Dialogs and cards | radius 12 px, padding 28×32 px |
| Window | radius 8 px when not maximised, 1 px `bstrong` border |
| Spacing | 4, 6, 8, 10, 12, 16, 24, 32 px |
| Status bar | 28 px |
| Focus ring | 2 px wide, `accent`, on the control's own edge and radius |
| Window resize | 6 px inside the edge, 10 px squares at the corners resize both ways |
| Pane resize handle | 8 px wide to grab; the drawn separator stays one hairline |
| Empty state | tile 56 px, its glyph 24 px |
| Tooltip | shown after 600 ms on an icon button |

The pane's resize handle tells a screen reader its width as text ("264 pixels wide"), not as a
value: a value interface needs our own C++ accessible, which comes with the tree's (section 5 of
ARCHITECTURE). A double click on the title bar maximises using Qt's double-click interval
(400 ms): my-cm reads no desktop's settings, so it does not follow the desktop's own interval.

## Screens

Each picture is 1280×800 logical pixels. Where only the dark version is drawn, the light one
follows the tokens above the same way the drawn light pairs do.

### The main window

| Screen | What it settles |
| --- | --- |
| ![](design/screens/main.png) `main.png` | The window: tab strip as title bar (tabs with protocol badge, status mark, close), quick connect field with its key, lock and menu buttons, window buttons. Connection pane: filter, sources as sections with their kind (local folder, NFS share) and state (offline · read-only, with a lock), folders, connections with badges and a mark when open. Session header: the verified identity (user@host, address, jump host, host key type, "verified"), session actions (Files, Tunnels, Split, Search, more). Status bar: vault state, Vault sign-in time left, each source's last check, session count, encoding, terminal size. |
| ![](design/screens/main-light.png) `main-light.png` | The same in light. |
| ![](design/screens/sftp.png) `sftp.png` | Files beside the terminal on the same connection: path bar, list (name, size, date), symlinks with their target, transfers at the bottom with progress and Show. |
| ![](design/screens/split.png) `split.png` | Two terminals side by side, the focused one marked; the search bar with match count and previous/next; matches highlighted with `hl`. |
| ![](design/screens/rdp.png) `rdp.png` | An RDP session: header with the certificate state, Fit to window, Send keys, Clipboard on/off, Full screen; the remote screen at its aspect ratio. |
| ![](design/screens/vnc.png) `vnc.png` | A VNC session: Scale to window, View only, Send keys, Clipboard. |
| ![](design/screens/rdp-fullscreen.png) `rdp-fullscreen.png` | Full screen: the slide-down bar with the session, Send keys, Clipboard, Leave full screen (Ctrl+Alt+Enter), pin. |
| ![](design/screens/empty-main.png) `empty-main.png` | No connections yet: one sentence, Import and New connection. |

### Connecting and failing

| Screen | What it settles |
| --- | --- |
| ![](design/screens/connecting.png) `connecting.png` | The steps of a connection, each ticked when done, the current one with a ring; Show log, Cancel. |
| ![](design/screens/auth-failed.png) `auth-failed.png` | Sign-in refused: what the server said in plain words, the steps that worked, the one that failed; Show log, Edit connection, Try again. |
| ![](design/screens/unreachable.png) `unreachable.png` | Nothing answered: which port, how long it waited, the likely causes. |
| ![](design/screens/disconnected.png) `disconnected.png` | A lost session: a banner over the kept output with the reason, Stop trying, Close tab, Reconnect now (it retries by itself: "in 8 seconds · attempt 2 of 5"). |

### Connections

| Screen | What it settles |
| --- | --- |
| ![](design/screens/quick-connect.png) `quick-connect.png` | Ctrl+Shift+K: one field that searches connections and actions and connects to an address without saving (`ssh db` uses `~/.ssh/config`); keys listed at the bottom; `ssh://`, `rdp://`, `vnc://` accepted. |
| ![](design/screens/editor.png) `editor.png` | Editing an SSH connection: protocol, name, folder (with who can see it), host, port, user, jump host with the hop chain, credential by name, the saved host key with Forget; Test connection; the file it is saved as. |
| ![](design/screens/editor-rdp.png) `editor-rdp.png` | RDP: domain, credential, RD Gateway, screen size, shared devices, the pinned server certificate. |
| ![](design/screens/editor-tunnels.png) `editor-tunnels.png` | Tunnels: local, remote and SOCKS, each with when it starts and a switch; a warning for remote tunnels; agent and X11 forwarding. |
| ![](design/screens/context-menu.png) `context-menu.png` | The connection menu: Open, Open beside, Connect as someone else, Edit, Duplicate, Rename, Copy the address, Move to, Copy to another source, Delete, each with its key. |
| ![](design/screens/deleted.png) `deleted.png` | Delete without a dialog, with Undo for 8 seconds. |
| ![](design/screens/conflict.png) `conflict.png` | Two edits of the same connection: field by field, choose a value or keep both; nothing is overwritten. |
| ![](design/screens/import.png) `import.png` | Import from `~/.ssh/config` (also Remmina, mRemoteNG, Remote Desktop Manager, `.rdp` files, CSV): hosts found, which to take, `ProxyCommand` imported switched off, keys referenced by path, duplicates skipped. |

### Trust

| Screen | What it settles |
| --- | --- |
| ![](design/screens/host-key-new.png) `host-key-new.png` | An unknown host key: fingerprint to compare, the command to print it on the server, the trusted jump host; Trust once, Cancel, Trust and connect. |
| ![](design/screens/host-key-changed.png) `host-key-changed.png` | A changed host key: saved and offered keys side by side, why it may have happened; Close is the default; replacing needs the host's name typed. |

### The vault and credentials

| Screen | What it settles |
| --- | --- |
| ![](design/screens/welcome.png) `welcome.png` | First start: create the vault (password with strength, repeat, unlock with the desktop keyring), the warning that a lost password cannot be recovered, where the data lives. |
| ![](design/screens/unlock.png) `unlock.png` | The vault locked after inactivity; open sessions keep running. |
| ![](design/screens/credentials.png) `credentials.png` | Settings · credentials: the list with kind and where each is kept, a missing name used by shared connections, a key's details (public key, hidden private key and passphrase, clipboard cleared after 30 s), usage count, replace, encrypted export, delete. |
| ![](design/screens/setup-name.png) `setup-name.png` | Setting up a credential name a shared connection uses: from my vault, from HashiCorp Vault (path), or ask every time. |
| ![](design/screens/vault-settings.png) `vault-settings.png` | Settings · HashiCorp Vault / OpenBao: signed-in state, token kept only in the keyring, address, namespace, certificate, sign-in method (OIDC, LDAP, user name, token), KV v2 mount, SSH signer mount, role and validity. |
| ![](design/screens/vault-sign-in.png) `vault-sign-in.png` | OIDC sign-in in the browser with a countdown and the address to open by hand. |

### Settings

| Screen | What it settles |
| --- | --- |
| ![](design/screens/settings.png) `settings.png` | Settings · sources: each source with its folder, kind, state and actions; where new connections go; what happens when a source is offline. The settings pages: Sources, Credentials, HashiCorp Vault, Terminal, Appearance, Keyboard, Security, About. |
| ![](design/screens/shortcuts.png) `shortcuts.png` | Every shortcut, grouped: sessions, remote screens, connection list. |

### Light pairs and the decisions board

`main-light.png`, `quick-connect-light.png`, `editor-light.png`, `host-key-changed-light.png`,
`unlock-light.png` and `settings-light.png` show the light theme; `decisions.png` is the summary
board the owner approved with the screens (its points are the principles above).

## Keyboard

The approved shortcuts (`shortcuts.png`):

| Group | Action | Keys |
| --- | --- | --- |
| Sessions | Quick connect or search | Ctrl+Shift+K |
| | Open a connection in a new tab | Ctrl+Shift+T |
| | Close the tab | Ctrl+Shift+W |
| | Next / previous tab | Ctrl+Page Down / Ctrl+Page Up |
| | Split beside | Ctrl+Shift+D |
| | Find in the output | Ctrl+Shift+F |
| | Copy / paste | Ctrl+Shift+C / Ctrl+Shift+V |
| | Reconnect | Ctrl+Shift+R |
| Remote screens | Full screen / leave it | F11 / Ctrl+Alt+Enter |
| | Send Ctrl+Alt+Del | Ctrl+Alt+End |
| | Let go of the keyboard | Right Ctrl |
| | Fit to the window | Ctrl+Shift+0 |
| Connection list | Open / edit | Enter / Alt+Enter |
| | New connection | Ctrl+N |
| | Rename / delete with undo / undo | F2 / Delete / Ctrl+Z |
| | Filter | Ctrl+F |
| | Lock the vault | Ctrl+Shift+L |
| | Settings / this list | Ctrl+, / Ctrl+Shift+? |

The connection-list keys without Shift work only while the list has the focus, never while a
session has it.

## Words

- English only, sentence case, no full stop on labels and buttons.
- Buttons say what they do ("Trust and connect", "Replace key and connect"), never "OK".
- Names of connections, hosts, files and users are shown as they are, in plain text.
- Times are relative when recent ("checked 8 s ago", "6 h left") and absolute otherwise.
