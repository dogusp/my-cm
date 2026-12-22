//! Why a whole import failed. An error never quotes the file: it may hold passwords, and its
//! text is the attacker's. Positions (a line, a column) are given instead.

use crate::limits::{MAX_FILE_BYTES, MAX_FILES, MAX_TOTAL_BYTES, MAX_XML_DEPTH};

/// Why an import failed as a whole. One bad item never fails an import: it is skipped and
/// reported ([`crate::Skipped`]); these are the problems that leave nothing to import.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ImportError {
    /// The file is larger than [`MAX_FILE_BYTES`].
    #[error("The file is larger than {} MiB.", MAX_FILE_BYTES / (1024 * 1024))]
    TooLarge,
    /// More files than [`MAX_FILES`], or more bytes than [`MAX_TOTAL_BYTES`] together.
    #[error(
        "Import at most {MAX_FILES} files and {} MiB at a time.",
        MAX_TOTAL_BYTES / (1024 * 1024)
    )]
    TooManyFiles,
    /// No file, or an empty one.
    #[error("The file is empty.")]
    Empty,
    /// The file is not UTF-8 or UTF-16 text.
    #[error("The file is not text (UTF-8 or UTF-16).")]
    NotText,
    /// The file is not of the format chosen.
    #[error("This is not {expected}.")]
    NotTheFormat {
        /// The format, in words ("an mRemoteNG connection file").
        expected: &'static str,
    },
    /// The XML cannot be read.
    #[error("The XML cannot be read at line {line}: {problem}")]
    Xml {
        /// The line, from 1.
        line: usize,
        /// What is wrong.
        problem: XmlProblem,
    },
    /// The JSON cannot be read.
    #[error("The JSON cannot be read at line {line}, column {column}.")]
    Json {
        /// The line, from 1.
        line: usize,
        /// The column, from 1.
        column: usize,
    },
    /// The CSV cannot be read: a quoted field that does not end, or a quote inside an
    /// unquoted one.
    #[error("The CSV cannot be read at line {line}: a quote is not closed or is out of place.")]
    Csv {
        /// The line, from 1.
        line: usize,
    },
    /// A CSV without a column that is required.
    #[error("The CSV has no “{column}” column. The first line names the columns.")]
    MissingColumn {
        /// The column.
        column: &'static str,
    },
    /// A CSV that names one column twice.
    #[error("The CSV names a column twice.")]
    DuplicateColumn,
    /// The mRemoteNG file is encrypted as a whole with a password, which was not given.
    #[error("The file is protected with a password. Enter it to import the file.")]
    NeedsPassword,
    /// The password given does not open the mRemoteNG file.
    #[error("The password does not open the file.")]
    WrongPassword,
    /// The mRemoteNG file's own key is protected by Windows (DPAPI), which only its Windows
    /// account can open, and its whole contents are encrypted with it.
    #[error(
        "The file is protected by a Windows account. Export it again from mRemoteNG with a \
         password or without encryption."
    )]
    WindowsProtected,
    /// An mRemoteNG file whose encryption my-cm does not read: older than format 2.6
    /// (mRemoteNG 1.75) and encrypted as a whole, or encrypted with a cipher other than
    /// AES-GCM.
    #[error(
        "mRemoteNG encrypted this file in a way my-cm does not read. Save it again with \
         mRemoteNG 1.76 or later, with AES and GCM in its security settings."
    )]
    UnsupportedEncryption,
    /// An mRemoteNG file of a format version newer than my-cm reads.
    #[error("The file is from a newer mRemoteNG than my-cm reads.")]
    UnsupportedVersion,
    /// mRemoteNG's key derivation count is outside what mRemoteNG itself allows (1,000 to
    /// 50,000).
    #[error("The file's key derivation setting is not one mRemoteNG uses.")]
    KdfIterations,
    /// A Remote Desktop Manager file that is encrypted as a whole (with a master key) or is not
    /// an export of connections.
    #[error(
        "This Remote Desktop Manager file is encrypted or is not an export of entries. Export \
         the entries again without a master key."
    )]
    RdmEncrypted,
    /// A Remmina `remmina.pref` without a usable `secret`.
    #[error("This remmina.pref has no usable secret.")]
    RemminaKey,
}

/// What is wrong with an XML document.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum XmlProblem {
    /// A document type declaration: refused, so no entity can be declared, expanded or fetched.
    #[error("a document type declaration is not allowed.")]
    DocumentType,
    /// An entity other than XML's five (`&lt;` `&gt;` `&amp;` `&apos;` `&quot;`) or a
    /// character reference.
    #[error("only XML's own entities are allowed.")]
    UnknownEntity,
    /// A character reference to a character XML does not allow.
    #[error("a character reference is not valid.")]
    BadCharacterReference,
    /// Elements nested deeper than [`MAX_XML_DEPTH`].
    #[error("elements nest more than {MAX_XML_DEPTH} levels deep.")]
    TooDeep,
    /// More elements, attributes or longer values than the bounds of [`crate::limits`].
    #[error("the document is too large.")]
    TooLarge,
    /// The document is not well formed (an unclosed or mismatched tag, an attribute twice,
    /// more than one root element, text outside it).
    #[error("the document is not well formed.")]
    NotWellFormed,
    /// No root element.
    #[error("there is no element.")]
    NoRoot,
}
