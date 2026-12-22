//! The bounds every import keeps, whatever the file says (ARCHITECTURE 3.4). An imported file
//! may be written by an attacker: each bound turns a hostile size, count or depth into a typed
//! error or a reported skip, never into unbounded memory or time.

/// The largest file read, in bytes. mRemoteNG files of several thousand connections are a few
/// MiB; anything larger is refused before it is parsed.
pub const MAX_FILE_BYTES: usize = 16 * 1024 * 1024;

/// The most files one import reads (`.rdp` and Remmina files come one connection per file).
pub const MAX_FILES: usize = 10_000;

/// The most bytes all the files of one import hold together.
pub const MAX_TOTAL_BYTES: usize = 64 * 1024 * 1024;

/// The most folders and connections one import makes together: the size of a source
/// (ARCHITECTURE 3.1).
pub const MAX_ITEMS: usize = 100_000;

/// The deepest folder an import makes, counted from the folder it is imported into: the
/// nesting a source allows (ARCHITECTURE 3.1).
pub const MAX_FOLDER_DEPTH: usize = 32;

/// The deepest XML element nesting read: an mRemoteNG folder is one element, so this leaves
/// room for [`MAX_FOLDER_DEPTH`] folders and the document's own levels.
pub const MAX_XML_DEPTH: usize = 48;

/// The most XML elements one document holds.
pub const MAX_XML_ELEMENTS: usize = 1_000_000;

/// The most attributes one XML element holds (an mRemoteNG node has about 200).
pub const MAX_XML_ATTRIBUTES: usize = 1024;

/// The longest single value (an attribute, an element's text, an INI or CSV value, a JSON
/// string), in bytes. Every value the model keeps is far shorter; this bounds what is held while
/// reading.
pub const MAX_VALUE_BYTES: usize = 64 * 1024;

/// The most keys one `.rdp` or Remmina file holds.
pub const MAX_KEYS: usize = 4096;

/// The longest secret carried (a password or a passphrase), in bytes: the vault's limit for a
/// secret value (docs/VAULT-FORMAT.md 4.1).
pub const MAX_SECRET_BYTES: usize = 16_384;

/// The most PBKDF2 iterations one import spends on opening mRemoteNG passwords: each encrypted
/// value has its own salt, so a file of many values at mRemoteNG's highest setting (50,000)
/// could otherwise take minutes. 2^25 iterations of HMAC-SHA1 took about 10 seconds in a release
/// build on an AMD Ryzen AI 9 HX 370 (3.3 million a second, 2026-12-22): enough for 3,300
/// passwords at 10,000 rounds, 33,000 at 1,000. Passwords past the budget are reported, not
/// opened.
pub const MAX_KDF_ITERATIONS: u64 = 1 << 25;

/// The most notes kept for one connection or folder; past it, one note counts the rest.
pub const MAX_NOTES_PER_ITEM: usize = 64;

/// The most skipped items listed one by one; past it, [`crate::Import::skipped_unlisted`]
/// counts the rest.
pub const MAX_SKIPPED_LISTED: usize = 10_000;

/// The longest text quoted from a file in a report ([`crate::Label`]), in characters.
pub const MAX_LABEL_CHARS: usize = 128;
