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
| Selection | 3 px accent bar; the context menu's row: 1 px accent outline |
| Status mark | 8 px |
| Protocol badge | 15 px high, radius 4 px |
| Input edge | 1 px |
| Menu | items 32 px high, padding 4 px, radius 8 px, at least 270 px wide |
| Message | at least 48 px high, at most 3 lines of text, radius 8 px, 16 px above the status bar |
| Key cap | 18 px high, radius 4 px, padding 6 px |
| Scroll bar | 6 px wide |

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
| ![](design/screens/editor-terminal.png) `editor-terminal.png` | **Drawn and approved by the owner 2026-12-22.** The editor's Terminal page: font size, colours, cursor and blink, scrollback, bell (off, mark the tab, sound), copy on select, asking before a paste of several lines, all kept on this computer for the user alone and "as in Settings" until changed; the terminal type, saved in the connection; the encoding shown as UTF-8, not a choice. Decisions below ("The M2 screens"). |
| ![](design/screens/editor-files.png) `editor-files.png` | **Drawn and approved by the owner 2026-12-22.** The Files page: the folder SFTP starts in (saved in the connection), hidden files, where downloads go, what happens when a file of that name is already there (ask, keep both, skip; never replace unasked). |
| ![](design/screens/editor-advanced.png) `editor-advanced.png` | **Drawn and approved by the owner 2026-12-22.** SSH's Advanced page, shown for `web-02`: the proxy command shown whole, the host-key alias, known-hosts and revoked-keys files, keep-alive, the settings this version does not know; the card that says the connection's powers are off until allowed on this computer, listing each with its page. |
| ![](design/screens/move-to.png) `move-to.png` | **Drawn and approved by the owner 2026-12-22.** Move to (and, with the same dialog, Copy to another source): sources and their folders, filter, the current folder marked "Here now", a read-only and offline source unavailable with its reason, a name already taken in the chosen folder (both kept, this one renamed), New folder. |
| ![](design/screens/delete-folder.png) `delete-folder.png` | **Drawn and approved by the owner 2026-12-22.** Deleting a folder that holds files my-cm does not show: the files listed by path, plain text, bounded; who else loses them; Undo for 8 seconds; Cancel is the default; Open folder. |
| ![](design/screens/move-to-jump-host.png) `move-to-jump-host.png` | **Drawn 2026-12-22, awaiting the owner's approval.** The Move dialog for a connection others go through (`bastion-01`, to My connections): the connections that go through it, five by name and "and 2 more", what a move does to them; Copy here is the default button, Move anyway the second; the new-id line for another source. |
| ![](design/screens/tree-marks.png) `tree-marks.png` | **Drawn 2026-12-22, awaiting the owner's approval.** The pane's two marks: `web-02` "no jump host" (hovered, with its tooltip naming the missing jump host and what to do) and two `db-replica` rows "same name". Short words at the row's end in `warn`; the full sentence in the tooltip and the accessible description ("The M2 marks" below). |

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

Adding and moving sources needs no new screen (checked 2026-12-22): `settings.png` draws the
Sources page with Add a folder…, Move… and each source's menu, and the folder itself is chosen
in the desktop's file chooser (the portal), which is not ours to draw. What happens after the
chooser is decided in words ("Adding and moving a source", under "The M2 screens").

### Light pairs and the decisions board

`main-light.png`, `quick-connect-light.png`, `editor-light.png`, `host-key-changed-light.png`,
`unlock-light.png` and `settings-light.png` show the light theme; `decisions.png` is the summary
board the owner approved with the screens (its points are the principles above). The five
screens drawn on 2026-12-22 have their light pairs beside them (`editor-terminal-light.png`,
`editor-files-light.png`, `editor-advanced-light.png`, `move-to-light.png`,
`delete-folder-light.png`); so do the two drawn after them (`move-to-jump-host-light.png`,
`tree-marks-light.png`).

## The connection pane (decided 2026-12-22)

What `main.png`, `context-menu.png`, `deleted.png` and `empty-main.png` leave open, decided by
the rules above. The sizes of the last eight rows of "Size and shape" were measured on those
screens.

- **Sources are the tree's first level.** Each source is a section heading that screen readers
  get as a level-1 tree item ("My connections", "Local folder"); it is never collapsed (the
  screens draw no chevron on it), so Left on a folder at the top goes to its source. A source
  that is still being read says "Reading the folder…"; an offline one with nothing kept says
  why ("The folder is not there."); an empty one says "No connections yet".
- **Order**: folders first, then connections, each by name the way people read numbers
  ("web-2" before "web-10"), ignoring case, then by id (`natural_cmp` in my-cm-model). A folder
  with nothing in it has no chevron.
- **Filter**: a connection is shown when its name or its address holds the typed text, ignoring
  case; a folder when its name does, with everything in it. The folders above what is shown
  are shown expanded; Left still collapses one while the filter stays, and clearing the filter
  gives back the tree as it was, except that the folders above the current item (and the one
  being renamed) open, so what the user found through the filter stays in view. Sources with nothing shown are left out; when nothing at all is
  shown, one line says `No connections match "…"`. Down, Enter or Escape (once the field is
  empty) go from the field to the tree; Escape first clears it; Ctrl+F in the tree, and Escape
  there while a filter is set, come back to the field.
- **Keyboard** (the WAI-ARIA tree view pattern): the tree is one Tab stop; Up, Down, Home, End,
  Page Up, Page Down move; Right expands, then goes in; Left collapses, then goes to the row
  above in the tree; Enter opens a folder (a connection opens a session, M3); typed letters
  jump to the next row whose name starts with them (one second resets the search; one letter
  again goes to the next row starting with it; a space continues a name being typed, "home
  web", and never starts one); Shift+F10 and the Menu key open the menu. When the tree gets the
  focus with no current row, the first row becomes current. A held key repeats moves and
  type-ahead, never an action done once per press (Enter, Alt+Enter, F2, Delete, Ctrl+D,
  Ctrl+Z, the menu keys, Escape): holding Delete deletes one row, not row after row
  (2026-12-22).
- **Screen readers** get the rows in the order they are shown, each with its level (AT-SPI
  "level"), expandable, expanded and selected states; rows the list keeps for reuse, hidden,
  are not reported.
- **Chevron**: a click anywhere in a folder row's lead, from the gap before the chevron to the
  folder icon, the row's full height (28 by 28 px), opens or closes it (WCAG 2.5.8 asks for 24).
- **Selection and hover**: the current row is `sel` with the 3 px bar while the tree has the
  focus and `seli` with the bar while it does not (DESIGN's "inactive selection"); a focus ring
  is drawn on it only when the focus came from the keyboard. Hover is `seli`. On the selected
  row, secondary text (a source's kind and state, its lock) is `text`: `muted` and light `warn`
  are under 4.5:1 on `sel`.
- **Context menu**: a right click opens the menu of the row under the pointer and outlines that
  row; the current row stays where it was, and the menu acts on the outlined row
  (`context-menu.png`). Items whose feature is not built yet (sessions, the editor, the folder
  and source pickers of Move to and Copy to another source) are shown unavailable, so the menu
  keeps its drawn shape. A folder's menu, not drawn, has the folder actions that exist: Rename
  and Delete. Sources have no menu; they are managed in Settings, Sources.
- **Menus**: `raised` with a `bstrong` edge; the highlighted item is `sel`; keys are `muted`
  (`soft` on the highlighted item, for 4.5:1); a destructive item (Delete) is `neg`, and `text`
  while highlighted, since `neg` on `sel` is 3.35:1 in dark.
- **Rename** (F2) turns the name into a field with the name selected: Enter saves, Escape leaves
  it unchanged, and leaving the field saves what is in it, as file managers do. A name that
  cannot be used (empty, too long, control characters, already used in the folder: "Names"
  under "The M2 screens") keeps the field open after Enter and the message says why; when the
  focus left the field, the name is left as it was and the message says why. Spaces at the
  ends are taken off. Rename from the menu opens the field once the menu has closed.
- **Duplicate** (Ctrl+D) saves a copy next to the connection, named "web-02 (copy)", with a new
  id, and makes it current; when that name is taken, "web-02 (copy 2)", then 3 and on; a copy
  of "web-02 (copy)" counts on from "web-02". If the copy is not shown (the filter hides it),
  the selection does not jump to it later.
- **Copy the address** copies the host, with the port when it is not the protocol's own
  (`192.0.2.7:2222`, IPv6 in brackets), and the message says so.
- **Delete** never asks; the message offers Undo for 8 seconds (principle 8). When the current
  row is deleted, the row now in its place becomes current, or the one above at the end of the
  list. A folder that holds files my-cm does not show (a README, a link) is not deleted, and the
  message says so: removing them is the user's call, in a file manager. The owner approved
  `delete-folder.png` on 2026-12-22, so such a delete will ask instead, listing the files ("The
  M2 screens" below); until that dialog is built the refusal stands. A folder is deleted only
  if it still holds what the tree showed; if someone else changed it meanwhile, nothing is
  deleted and the message says to look again. Deletes in a row are one message, "3 items were
  deleted.", whose Undo brings them all back, newest first (a folder deleted after an item in it
  comes back before the item); a second Delete of a row on its way out does nothing. A folder
  that holds items deleted a moment ago, whose Undo is still offered, is deleted with them. If
  Undo cannot be done (the source went offline or read-only), the message says so
  and keeps Undo; it is tried again by itself whenever the source can be written, and an Undo
  asked for is never made final, not even when my-cm closes first (`docs/source-format.md`,
  Deleting; decided 2026-12-22).
- **Changes by others** (another computer on a shared source) show at once; the current row stays
  on its item. A delete, rename or duplicate of an item someone else changed meanwhile is not
  done, the message says so, and the tree shows their version.
- **Messages** (principle 8): one at a time, at the bottom of the session area. The 8 seconds
  stop while the pointer is over the message or the focus is in it, and start again from the
  full time when both leave (WCAG 2.2.1); a message that says something failed stays until it
  is closed or replaced. A failure or a delete takes over the Undo of the message it replaces and
  says so ("Undo also brings back web-01."), so a failure never silently makes an earlier delete
  final (decided 2026-12-22, after the review); only a plain notice (an address copied) makes it
  final, as closing the message does. A message wider than half the window wraps, to at most 3
  lines, and the bar grows with it; past that it is cut with "…", and screen readers still get
  it whole. Screen readers get it as an alert.
- **Inputs**: a text field's edge is `faint`, 1 px, which keeps 3:1 against the pane in dark
  (3.49) and light (3.14); `border` and `bstrong` do not (M0, `research/m0/toolkit`). The focus
  ring replaces the edge while the field has the focus.
- **Scroll bar**: the thumb is `faint`, `muted` while dragged, for the same 3:1 against the
  pane (WCAG 1.4.11; `tests/theme_tokens.rs` checks it); it shows while the list moves or the
  pointer is over it.
- **Names in messages** are set apart for bidirectional text (U+2068 … U+2069), so a name
  written right to left, or holding direction marks, cannot reorder the message around it.
- **The empty session area** says "No connections yet" while no source holds a connection, and
  "No session open" once one does.

## The M2 screens (drawn and approved by the owner 2026-12-22)

`editor-terminal.png`, `editor-files.png`, `editor-advanced.png`, `move-to.png` and
`delete-folder.png`, each with its light pair. The owner approved them on 2026-12-22, together
with the answers to the nine questions they left open (written into the sections below), so
interface code follows them now. The decisions they carry, with their reasons:

- **One field edge everywhere** (2026-12-22): every text field is drawn from the one input
  token, the `faint` 1 px edge decided above ("Inputs"), on every screen. The 2026-12-16 editor
  pictures draw a weaker edge; they are not redrawn, and the code draws their fields with
  `faint` too. Reason: one token keeps every field at 3:1 against the pane, and a picture
  redrawn only for its edge would show nothing new to approve.
- **Settings of a connection have two owners** (2026-12-22, for every editor page, as Remote
  Desktop Manager's user-specific settings): only what changes how the server behaves is saved
  in the connection, for everyone who uses it (the terminal type, the folder SFTP starts in,
  keep-alive, the Advanced page's fields). Appearance and habits stay on this computer, in
  local state for this user alone (font size, colours, cursor, scrollback, bell, copy on
  select, the paste question, hidden files, the download folder, what to do with a file of
  the same name). Reason: a team's shared file must not change because one person likes a
  bigger font, and whoever writes a shared source must not decide where files land on someone
  else's disk or switch off their paste question.

### The editor's Terminal page

- **Two owners.** Font size, colours, cursor, scrollback, bell, copy on select and the paste
  question are the user's own: per-user overrides in local state (ARCHITECTURE 3,
  `state.sqlite`), keyed by (source, connection id), never written into the connection file
  (the two-owner rule above; ARCHITECTURE 10.3). Each starts "as in Settings" (Settings › Terminal) and follows it until it
  is changed here; picking the "as in Settings" entry of its list goes back. The page's first
  line says so. Only what the server needs is saved in the connection, for the whole team: the
  terminal type sent as `TERM`, `xterm-256color` by default.
- **Encoding: UTF-8 only**, shown as text, not as a list. The `vte` parser inside
  `alacritty_terminal` reads UTF-8 only (ARCHITECTURE 4.4), and converting other encodings would
  be one more parser of server bytes; Alacritty and kitty are UTF-8 only too.
- **Colours** follow light and dark as in Settings; one connection can have a scheme of its own,
  the usual way to tell a production server apart. The schemes themselves come with M3.
- **Cursor**: block, bar or underline, block by default; blinking off by default (a blinking
  cursor is movement the user did not ask for; the check box is the way to have it).
- **Scrollback**: 10,000 lines by default, at most 100,000 (Alacritty's own default and
  maximum); held in the worker's memory only and never written to disk, because a session's
  output can hold secrets. It goes with the tab.
- **Bell**: off, mark the tab (default) or sound. The mark is a bell on the tab until the tab is
  looked at. The screen never flashes (WCAG 2.3.1), and a bell counts at most once a second
  (ARCHITECTURE 4.4).
- **Copy on select**: off by default; Ctrl+Shift+C copies. Selecting always fills the primary
  selection, which middle-click pastes, as every Linux terminal does.
- **Paste question** (decided 2026-12-22): "Ask before pasting more than one line" is on by
  default and each user can switch it off, here for one connection or in Settings › Terminal
  for all, as Windows Terminal's multi-line paste warning can be. It asks when a line break
  would run what is pasted at once, that is while the program in the terminal has not turned on
  bracketed paste (a shell that has holds the lines until Enter; `crates/terminal-wire` already
  decides it this way). It is
  the user's own (local state), so a shared source cannot switch it off. A paste over 5 KiB, one
  holding control characters (they are removed before sending), direction controls or other
  invisible characters, or one copied from cells the server hid, is **always** shown for
  review, and no setting turns that off: pastejacking works exactly through those, where what
  is pasted is not what the user saw (ARCHITECTURE 4.4, 10.5). "Invisible" is Unicode's
  Default_Ignorable_Code_Point, except the zero-width joiner and non-joiner and the variation
  selectors, which scripts and emoji need.

### The editor's Files page

- **Start in**: a path on the server, in mono; empty means the home folder, as `sftp` does.
  Saved in the connection, since it belongs to the server. A path that is not there opens the
  home folder and the Files pane says so.
- **Show hidden files** (names starting with a dot): off by default, as in file managers.
- **Save downloads in**: the user's Downloads folder by default, or "Ask every time", which opens
  the file chooser through the portal (ARCHITECTURE 6). Yours alone: a shared source must never
  choose where files land on someone's disk.
- **A file of that name already there**: Ask me (default), Keep both (the new one is numbered:
  `report (2).pdf`) or Skip it. "Replace" is not a standing choice: replacing without seeing
  both files loses data, so it is offered only inside the question, per file, with "do the same
  for the rest". The question shows both files' size and date.
- These three are the user's own, as on the Terminal page; the subtitle says so.
- No transfer limits: ARCHITECTURE sets none per connection, so the page has none.

### The editor's Advanced page (SSH)

- **Fields, and only these**, each from the model or the ROADMAP:
  - *Proxy command* (`ssh.proxy_command`, one line, at most 1,024 characters): shown whole,
    wrapped, never cut with an ellipsis, because it is approved exactly as written. It runs
    without a shell (ARCHITECTURE 10.3).
  - *Look up its host key as* (`HostKeyAlias`), *known-hosts files it reads* (yours and the
    system's: `UserKnownHostsFile`, `GlobalKnownHostsFile`) and *revoked keys*
    (`RevokedHostKeys`): the ROADMAP decision "SSH host-key settings as connection fields". Empty
    means as OpenSSH; the files are only read, and keys the user trusts go into my-cm's own file.
    The alias is a power: the host-key screens show it next to the real host.
  - *Keep-alive every* and *give up after* (`ServerAliveInterval`, `ServerAliveCountMax`; M3's
    keep-alives): 30 seconds and 3 by default (decided 2026-12-22), so a server that stops
    answering is shown as lost after about 90 seconds. OpenSSH's own default is off, but then
    NAT routers and firewalls drop an idle session's state and the session dies silently, found
    only at the next key press. The broker's TCP keep-alive already notices a vanished computer
    in two minutes; SSH's own keep-alive also keeps the idle state alive and finds a server whose
    TCP still answers but whose SSH does not.
  - *Settings this version does not know*: the unknown keys of the file (ARCHITECTURE 3.1), at
    most 64 listed, plain mono text, kept unchanged on every save.
- **Not offered** (decided 2026-12-22):
  - *A connect timeout per connection.* How long to wait for an answer is one value for all
    connections, in Settings: 15 seconds by default, 5 to 120 (ARCHITECTURE 2.2). Below 5 a slow
    VPN or satellite link fails for no reason; above 120 Linux has given up on the connection
    itself (six SYN retries, about 127 s). Its place in Settings is drawn with the Settings
    pages not drawn yet (ROADMAP M3). Name resolution keeps its fixed 10 s.
  - *Algorithm lists* (ciphers, key exchange, MACs, host-key algorithms). The defaults are
    secure ones and follow russh and OpenSSH as they change; a list chosen per connection
    freezes old choices into shared files. A `HostKeyAlgorithms` or `CASignatureAlgorithms`
    list from `~/.ssh/config` or an import that can widen the defaults is already a power
    (ARCHITECTURE 4.1) and is used only once approved on this computer, like every power; the
    other lists (`Ciphers`, `KexAlgorithms`, `MACs`) are reported as not used.
- **The approval card** appears while the connection has powers not allowed on this computer
  (ARCHITECTURE 10.3, `my-cm-model` `powers`). It lists every power of the connection, with the
  page of each one that is elsewhere ("Forwards your SSH agent (Tunnels)"), because one
  approval covers the digest of all of them. "Allow on this computer" records the approval for
  (source, connection id, digest); afterwards the card is one line, "Allowed on this computer on
  22 December", with Withdraw. Saving the editor never approves anything: a change that came
  from the share would otherwise be approved by saving an unrelated field. Not drawn yet
  (2026-12-22): that "Allowed on … · Withdraw" state of the card, and the approval question
  asked when connecting; both are drawn and shown to the owner in M2, with the credential
  questions asked at connect time, before they are built (ROADMAP M2).
- The picture shows `web-02` (saved as `web-02.toml`), because `web-01` goes through a jump
  host, and OpenSSH uses a jump host or a proxy command, never both (whichever is set first
  wins). A connection has one of the two: while one is set, the other's field is unavailable
  and says why ("Not used: web-01 goes through a jump host, on General").

### Move to and Copy to another source

- **The picker**: sources as the first level, each one a target itself (its top folder), then
  their folders; connections are not shown. The same order, filter and keyboard as the pane's
  tree. The folder the item is in now is marked "Here now" and cannot be chosen.
- **Unavailable sources** (read-only, offline) are shown, unavailable, with the reason in words
  under the list ("Customer A can't take connections: it is read-only, and offline since
  09:58") and as the row's accessible description. They stay reachable with the arrow keys, so
  a screen reader hears why (WAI-ARIA: unavailable items stay focusable). **A move or copy into
  an offline source is not held until it is back** (decided 2026-12-22): a move between sources
  touches two of them, and half done it would leave the connection in both or in neither. The
  reason under the list ends with "Try again when it is back." Moving an item out of an offline
  source is unavailable the same way (it is read-only while offline). This is the one exception
  to `settings.png`'s "Edits to them wait until it is back": that sentence is about edits inside
  one source; moves and copies between sources are never held.
- **Inside one source** the file is moved (`Source::move_item`) and keeps its id, so its history,
  approvals and pinned identities stay; the line above the buttons says so. **To another
  source** it is a copy with a new id, then a delete here with Undo; for such a target the line
  says that its approvals are asked again there and its history stays behind, because local
  state is keyed by (source, id).
- **A name already taken** in the chosen folder: both are kept. A field appears with the next
  free name (`db-replica (2)`) and the focus, and Move here waits until the name is free. There
  is no Replace: it would delete the other connection, its id and its local state from a
  dialog about moving. A folder of the same name is handled the same way.
- **Copy to another source** is the same dialog, titled "Copy db-replica to another source",
  with Copy here; the item's own source is shown collapsed and unavailable ("Use Duplicate for
  a copy here, Ctrl+D").
- **New folder** makes a folder inside the chosen row and puts its name in a field, as Rename
  does. Afterwards the in-window message says where the item went, with Undo.
- **A connection others use as their jump host** (decided 2026-12-22). A jump names the jump
  host's id, and a move to another source gives the item a new id, so the connections going
  through it would lose their way. When such a target is chosen, the line above the buttons
  lists them before anything is done ("web-01, web-03 and 2 more go through db-bastion. Moved,
  they lose their jump host; a copy keeps them working."), at most five by name, then "and N
  more". The default button becomes **Copy here** (the original stays and keeps serving them);
  **Move anyway** is the second button. Inside one source the id is kept, so nothing is listed.
  After a move anyway, each of those connections is marked in the tree ("no jump host" at the
  row's end, "Jump host not found" in its tooltip and accessible description; `tree-marks.png`
  and "The M2 marks" below) and its editor
  says so on the jump host field, with the missing name; connecting to it stops at that step
  and says the same. It is never connected without the jump or through another host of that
  name. The same mark shows whenever a jump host is missing, whatever removed it (a delete,
  someone else's change in a share). Reason: never break a working connection silently; the
  user sees who depends on the item before choosing.

### Deleting a folder that holds files my-cm does not show

- **Why it asks**, against principle 8: those files are not in the tree, so the user cannot see
  what they delete, and in a share they may be someone else's (a README, a script).
- **The list**: what `Source::delete_folder` collects (hidden entries, files that are not
  connections, links, folders nested too deep, unreadable files, a copy left out for its id), by
  path inside the folder, in mono, plain text (principle 7; characters a name may not hold shown
  as U+FFFD), one per line, cut with an ellipsis; at most 100 listed (`MAX_UNSHOWN_LISTED`),
  scrolling after five, then "and N more". The counts above it ("3 connections and 1 folder")
  are what the tree shows inside the folder.
- **The answer covers exactly that list**: if an entry is added or removed meanwhile, nothing
  is deleted and the dialog shows the new list (`Unshown` carries a digest of the paths).
- **Buttons**: Cancel is the default (Enter, Escape), as Close is on `host-key-changed.png`;
  Delete all is `neg`; Open folder opens it in the file manager through the portal, so the user
  can look first.
- **Undo** brings everything back for 8 seconds, the other files too: the folder is renamed to a
  hidden name and removed for good only when Undo is no longer offered.

### Names (decided 2026-12-22)

- **One rule everywhere**: a name is used once per folder, by a connection or a folder alike,
  and once among the sources. Rename, New connection, New folder, Duplicate, Move to, Copy to
  another source and imports all follow it. Reason: type-ahead, the filter, quick connect and
  every message ("Moved db-replica to Production") point at an item by its name, and two items
  that read the same cannot be told apart there.
- **Compared without regard to case, after Unicode normalisation**: two names are the same when
  their NFC forms are equal under Unicode's full case folding (not locale-dependent, so "Web",
  "WEB" and "web" are one name, and the answer is the same on every computer of a team whatever
  its language). **NFC**, because it joins only what is the same character written two ways
  ("é" as one code point, or "e" plus a combining accent, as macOS writes names onto shares),
  which no one can tell apart on screen; NFKC would also join characters that look different and
  may be meant ("ﬁ" and "fi", "²" and "2", full-width letters). my-cm writes the names it saves
  in NFC, the form the W3C Character Model recommends and keyboards produce; a name someone else
  wrote is shown as it is.
- **Imports** add " (2)", then " (3)" and on, to a name that collides; the import summary says
  which ones were renamed.
- **A duplicate written by someone else** into a shared folder (another computer, an older
  my-cm, a file copied in by hand) is not refused and not renamed: both stay in the tree, each
  marked "same name" at the row's end ("Same name as another" in its tooltip and accessible
  description; `tree-marks.png`), and Rename on either resolves it. Reason: refusing would hide a connection the
  user may need, and renaming someone else's file in a share behind their back would surprise
  them.

### Adding and moving a source (decided 2026-12-22)

Words only: `settings.png` draws the Sources page, and the folder is chosen in the desktop's
file chooser through the portal.

- **Add a folder…** opens the file chooser for a folder. The new source then appears in the list
  with its name in a field, filled in from the folder's name and selected, so typing replaces it
  and Enter keeps it (as Rename does; the name follows "Names" above).
  - A folder that already holds my-cm files opens as it is, with its connections.
  - An empty folder becomes a new, empty source; nothing is written into it until the first
    connection or folder is saved there.
  - Files my-cm does not know are left alone: never shown, changed or deleted.
  - A folder that is already a source, or lies inside one or holds one, is refused and the
    message says which source it is: its connections would be listed twice with the same ids.
  - A folder my-cm may not write is added as read-only, and its row says so.
- **Move…** (offered for sources on this computer's own disk, as the picture shows it on My
  connections; a shared source is not moved by one person, since the others would keep using the
  old folder) opens the file chooser for an empty folder. Everything in the source is copied
  there, except my-cm's own temporary files, and each copy is checked against the original by
  its content; only then does the source switch to the new folder. While it copies, the source
  takes no edits. If any copy fails or differs, the source stays where it was, the partial copies
  my-cm made are removed, and the message says what failed. The old folder is **never** deleted
  automatically: the message says "My connections now lives in ~/Documents/my-cm. The old
  folder is still at ~/.local/share/my-cm/connections; you can delete it.", with Open folder.
  A source is known by its own id, not by its folder, so its approvals, pinned identities and
  recent connections move with it (ARCHITECTURE 3.1).

### The M2 marks in the tree (drawn 2026-12-22, awaiting the owner's approval)

`tree-marks.png` and `move-to-jump-host.png`, each with its light pair.

- **What the row shows**: a short word group at the row's end, where the open-session mark and a
  source's state already sit, in `warn`, 12 px: "no jump host", "same name". The name keeps its
  place and is never cut for a mark. Reason: the pane is 264 px wide and a connection three
  levels down has about 145 px after its badge; "jump host not found" with the name would not
  fit, and a word is never colour alone (principle 2). No triangle is added: the triangle
  already means "lost or failed" for a session (principle 2), and a mark that read as a failed
  connection would mislead.
- **The full sentence** is the row's tooltip, shown after 600 ms of hover as on icon buttons,
  and the row's accessible description, so a screen reader hears it after the name: "Jump host
  not found: bastion-02 is in no source now. Edit web-02 to choose another one." and "Same name
  as another connection in this folder. Rename one of them." The tooltip is `raised` with a
  `bstrong` edge, radius 6, `small` text, plain (principle 7).
- **On the selected row** the mark is `text`, as other secondary text there (light `warn` is
  under 4.5:1 on `sel`).
- **Both at once**: the row shows only "no jump host", the one that stops a connection; the
  tooltip and the description say both sentences. A long name at a deep level would otherwise
  be cut to make room.
- **The editor** says the same on the General page's jump host field ("Not found: bastion-02 is
  in no source now"), in words, as the Move section above says; it needs no new picture, being the
  approved field with a line of text under it.
- **Move dialog**: when the item is the jump host of others and the target is another source,
  the warning sits where the name clash note sits on `move-to.png`, the default button is Copy
  here (Enter), Move anyway is beside it, Cancel stays first. With a name clash too, both notes
  are shown, the clash first.

### Not drawn yet (2026-12-22)

Each is drawn in this style, light and dark, and shown to the owner at its own step before any
code is written for it (ROADMAP):

- the approval card's "Allowed on … · Withdraw" state and the approval question at connect time
  (M2, with the credential questions asked at connect time);
- the RDP editor's Performance and Advanced pages (M5);
- the VNC editor's pages (M6);
- the Settings pages not drawn yet, Settings › Terminal first (the defaults the editor's
  Terminal page follows), with the place of the connect timeout (M3).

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
