//! What an import says about itself: for every connection and folder, what was carried, changed
//! or left out and why ([`Note`]); every item not imported and why ([`Skipped`]); and what holds
//! for the whole file ([`FileNote`]). The interface turns each into a sentence (DESIGN principle
//! 5); everything quoted from the file is a [`Label`], plain text that cannot hide or fake
//! anything (DESIGN principle 7).

use std::fmt;

use my_cm_model::{Field, FieldProblem, sanitize_line};

use crate::limits::MAX_LABEL_CHARS;

/// Text quoted from an imported file for a report: every character a one-line field refuses
/// (control, direction-changing and invisible characters) replaced with U+FFFD, and cut at
/// [`MAX_LABEL_CHARS`] characters with "…". The characters are kept as data, never acted on: a
/// label is shown as plain text, never as markup.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Label(String);

impl Label {
    /// The label of `text`.
    #[must_use]
    pub fn new(text: &str) -> Self {
        let cut: String = text.chars().take(MAX_LABEL_CHARS).collect();
        let mut label = sanitize_line(&cut);
        if text.chars().nth(MAX_LABEL_CHARS).is_some() {
            label.push('…');
        }
        Self(label)
    }

    /// The text, safe to show on one line.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Label {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Debug for Label {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.0, f)
    }
}

/// What a connection signs in to with a found credential.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CredentialRole {
    /// The connection itself.
    SignIn,
    /// Its Remote Desktop Gateway.
    Gateway,
    /// The passphrase of the key file it signs in with: kept in the vault with the key file's
    /// path and found by it, so the connection does not name it.
    KeyPassphrase,
}

/// Something said about one imported connection or folder.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Note {
    /// A setting of the file that the connection does not carry.
    NotCarried {
        /// The setting, as the file names it.
        setting: Label,
        /// Why.
        reason: NotCarriedReason,
    },
    /// The item has another name than in the file.
    Renamed {
        /// The name in the file.
        from: Label,
        /// Why.
        reason: RenameReason,
    },
    /// A value of the file that my-cm refuses, left out; the connection asks for it or uses the
    /// default instead.
    Dropped {
        /// The field it was for.
        field: Field,
        /// What is wrong with it.
        problem: FieldProblem,
        /// The value.
        value: Label,
    },
    /// The file has a credential for this connection that was not imported.
    CredentialNotImported {
        /// What it was for.
        role: CredentialRole,
        /// Why.
        problem: CredentialProblem,
    },
    /// A `ProxyCommand` was imported. It is switched off: it runs only after the user allowed
    /// it in that connection on this computer (ARCHITECTURE 10.3).
    ProxyCommandOff,
    /// This connection was added as the jump host (or SSH tunnel) of another one, because the
    /// file names a host that is not one of its own connections.
    AddedAsJumpHost {
        /// The first connection that goes through it.
        of: Label,
    },
    /// A setting was carried with a change of meaning.
    Adjusted(Adjustment),
    /// A `Match` criterion of an `ssh_config` that was not evaluated (`exec`, `localnetwork`,
    /// `version`, an unmatched `Include`…): the block it decides was taken as not applying.
    Unevaluated {
        /// The criterion (`exec`).
        criterion: Label,
        /// Its argument as written (a command for `exec`: never run).
        argument: Label,
    },
    /// A `%` token, `${VAR}` or `~` of an `ssh_config` was expanded with this computer's values.
    Expanded {
        /// The keyword (`hostname`, `identityfile`…).
        keyword: Label,
        /// As written.
        written: Label,
        /// As expanded.
        result: Label,
    },
    /// The file sets this setting more than once; the last value is used, as FreeRDP and GLib
    /// read it.
    Repeated {
        /// The setting.
        setting: Label,
    },
    /// More notes than [`crate::limits::MAX_NOTES_PER_ITEM`]; this many were left out.
    More {
        /// How many.
        count: usize,
    },
}

/// Why a setting is not carried.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum NotCarriedReason {
    /// my-cm has no such setting.
    NotSupported,
    /// my-cm has no field for it yet (ROADMAP M2: the SSH host-key settings).
    NotYet,
    /// A command run on this computer or the server (pre-connection scripts, start programs):
    /// never imported.
    Command,
    /// The setting is not one the format's documentation or the reader knows.
    Unknown,
    /// my-cm always checks host keys; `StrictHostKeyChecking` and `ignore certificate` settings
    /// cannot switch that off.
    AlwaysChecked,
    /// Shown only by the program that wrote the file (its window, colours, icons, tabs).
    Appearance,
}

/// Why an item was renamed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RenameReason {
    /// Another item of the folder, or of the folder imported into, has the name (DESIGN
    /// "Names"): " (2)" and on were added.
    Taken,
    /// The name had characters a name cannot hold (control, direction-changing or invisible
    /// characters); each was replaced with U+FFFD.
    Characters,
    /// The name was longer than a name can be, and was cut.
    TooLong,
    /// The name was empty or only spaces; the host is used instead.
    Empty,
    /// The name had spaces at its ends, which were removed.
    Spaces,
}

/// A setting carried with a change of meaning.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Adjustment {
    /// The file uses its gateway only when a direct connection fails (or as the program's
    /// default says); my-cm always goes through it.
    GatewayAlways,
    /// The file shares drives; my-cm shares a folder the user chooses when connecting.
    DrivesAsFolder,
    /// The file plays sound on the remote computer; my-cm plays it here or not at all, and has
    /// it off.
    SoundOnRemoteOff,
    /// The file sizes the screen as this computer's screen; my-cm fits it to the window.
    ScreenFitsWindow,
    /// A Remmina SFTP connection is an SSH connection in my-cm, which has files too.
    SftpAsSsh,
    /// A Remmina tunnel to the tunnel host's own loopback address: the connection's host is
    /// `127.0.0.1` as the tunnel host sees it.
    TunnelLoopback,
    /// A VNC port below 100 is a display number: 5900 was added.
    VncDisplayNumber,
    /// "Public key (automatic)" signs in with the SSH agent's keys.
    AgentKeys,
    /// A RemoteApp connection opens the whole desktop.
    RemoteAppAsDesktop,
    /// Several key files are named; the first is used.
    FirstKeyFile,
}

/// Why a credential found in the file was not imported.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum CredentialProblem {
    /// It is encrypted and its key was not given (an mRemoteNG file protected with a password,
    /// a Remmina file without `remmina.pref`).
    NoKey,
    /// It is encrypted and the key given does not open it.
    WrongKey,
    /// It is encrypted with Windows DPAPI for one Windows account (`.rdp` `password 51`,
    /// mRemoteNG's Windows key protection): only that account can open it.
    WindowsAccount,
    /// The program keeps it in the desktop's keyring (Remmina's `.`), not in the file.
    Keyring,
    /// Remote Desktop Manager encrypts it in a way it does not document.
    Undocumented,
    /// An mRemoteNG file older than version 1.75 (format 2.6), whose encryption my-cm does not
    /// read.
    OldEncryption,
    /// An mRemoteNG cipher other than AES-GCM (Serpent, Twofish, CCM, EAX).
    UnsupportedCipher,
    /// Opening it would pass the work an import spends on key derivation
    /// ([`crate::limits::MAX_KDF_ITERATIONS`]).
    WorkLimit,
    /// It was opened, but is not usable: empty, longer than a vault holds, or not text.
    Unusable,
    /// A key passphrase for a connection that names no key file.
    NoKeyFile,
    /// A smart card PIN: my-cm asks for it when the card is used.
    SmartCardPin,
}

/// An item that was not imported.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Skipped {
    /// The item, as the file names it.
    pub item: Label,
    /// Why.
    pub reason: SkipReason,
}

/// Why an item was not imported.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SkipReason {
    /// A protocol my-cm does not have (Telnet, SPICE, a web page…).
    UnsupportedProtocol {
        /// The protocol as the file names it.
        protocol: Label,
    },
    /// No host is set.
    NoHost,
    /// The server is a local socket (Remmina's `unix://` for VNC), which my-cm does not
    /// connect to.
    LocalSocket,
    /// The host is not a host name or an address my-cm takes.
    Host {
        /// What is wrong.
        problem: FieldProblem,
        /// The host as written.
        value: Label,
    },
    /// The port is not a number from 1 to 65535.
    Port {
        /// The port as written.
        value: Label,
    },
    /// The jump host or SSH tunnel it goes through is not in the file (or not once): a jump is
    /// never skipped, so the connection is not imported (ARCHITECTURE 3.1).
    JumpNotFound {
        /// The jump host as the file names it.
        jump: Label,
    },
    /// More than one connection of the file has the name of the jump host it goes through.
    JumpAmbiguous {
        /// The jump host as the file names it.
        jump: Label,
    },
    /// The jump host it goes through was not imported itself.
    JumpNotImported {
        /// The jump host.
        jump: Label,
    },
    /// The connection it goes through is not an SSH connection.
    JumpNotSsh {
        /// The jump host.
        jump: Label,
    },
    /// Its jump hosts go round in a circle, or are more than
    /// [`my_cm_model::MAX_JUMP_HOPS`] deep.
    JumpChain,
    /// An `ssh_config` chain of jump hosts that one connection per hop cannot say: a hop that is
    /// one of the file's hosts reaches it through other jump hosts than its own.
    JumpChainNotRepresentable,
    /// The `ssh_config` reader refused the host (a bad value, a loop, a bound passed); the
    /// message quotes nothing from the file.
    SshConfig {
        /// The reader's message.
        message: String,
    },
    /// A file of the import that could not be read.
    File {
        /// Why.
        problem: FileProblem,
    },
    /// my-cm already has this connection ([`crate::Import::skip_present`]).
    AlreadyPresent {
        /// The connection my-cm has.
        existing: my_cm_model::ConnectionId,
    },
    /// The import already holds [`crate::limits::MAX_ITEMS`] items.
    TooMany,
    /// The folder it is in is more than [`crate::limits::MAX_FOLDER_DEPTH`] deep.
    TooDeep,
}

/// Why one file of a multi-file import could not be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FileProblem {
    /// Larger than [`crate::limits::MAX_FILE_BYTES`].
    TooLarge,
    /// Empty.
    Empty,
    /// Not UTF-8 or UTF-16 text.
    NotText,
    /// Not a file of the format (a Remmina file without its `[remmina]` group or `name`, a
    /// `.rdp` file without a single setting).
    NotTheFormat,
    /// More keys than [`crate::limits::MAX_KEYS`], or a value longer than
    /// [`crate::limits::MAX_VALUE_BYTES`].
    TooBig,
}

/// Something that holds for the whole import.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum FileNote {
    /// Lines that are not settings of the format were passed over.
    UnreadableLines {
        /// How many.
        count: usize,
    },
    /// The file holds passwords in clear text (a CSV `password` column, a Remote Desktop
    /// Manager `Password`): whoever can read the file can read them. The interface suggests
    /// deleting it once the import is done.
    PasswordsInClearText,
    /// The `.rdp` file is signed; my-cm does not check the signature, and reads it as any
    /// other file.
    SignatureNotChecked,
    /// The file's passwords could not be opened (the reason is on each connection).
    CredentialsNotOpened {
        /// Why.
        problem: CredentialProblem,
    },
    /// Columns or settings of the whole file that are not read.
    NotRead {
        /// The column or setting.
        setting: Label,
    },
}
