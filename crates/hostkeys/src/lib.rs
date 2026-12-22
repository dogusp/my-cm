//! SSH host-key trust for my-cm's main process (ARCHITECTURE sections 2.5, 3 and 4.1).
//!
//! A session worker passes on the host key blob its server offered; the main process decides
//! here whether it is trusted, against my-cm's own known_hosts file
//! (`$XDG_DATA_HOME/my-cm/known_hosts`, read and written) and the user's and the system's
//! OpenSSH files (read only). Nothing here opens a network connection or links russh: the
//! crate parses keys, certificates and known_hosts files and nothing else.
//!
//! - [`HostKey::from_wire`] reads the blob (at most [`MAX_KEY_BLOB`] bytes) and verifies a
//!   certificate's CA signature over the exact bytes received.
//! - [`KnownHosts::snapshot`] reads the files (each at most [`MAX_FILE_SIZE`] bytes, lines at
//!   most [`MAX_LINE_LENGTH`]); [`Snapshot::check`] gives a [`Verdict`]: known, unknown (ask),
//!   changed (stop, with the saved keys), revoked (stop). The rules are OpenSSH 10.6p1's:
//!   plain and hashed names, `*` and `?` wildcards, `!` negation, `[host]:port`,
//!   `@cert-authority` (only for certificates), `@revoked` (always wins). A host certificate is
//!   checked for its CA, validity window, principals, critical options and CA signature
//!   algorithm ([`CertificateProblem`]). Host names are first written as `ssh` writes them
//!   ([`canonical_host_name`]).
//! - `RevokedHostKeys` files ([`KnownHosts::with_revoked_host_keys`]): key revocation lists
//!   (`PROTOCOL.krl`: keys, hashes, certificate serials, serial ranges and key ids per CA) and
//!   lists of keys, checked before everything else; a file that is set but cannot be read,
//!   or is damaged, stops every connection, as in OpenSSH.
//! - [`KnownHosts::trust`], [`KnownHosts::replace`] and [`KnownHosts::forget`] change my-cm's
//!   own file only: under a lock shared by the threads of this process and, through
//!   `flock(2)` on two sibling files (a gate and the lock), by other processes, each one
//!   rereads the file, decides
//!   again on what it holds now ([`KnownHostsError::KeyChangedMeanwhile`]) and replaces it
//!   atomically; no writer loses another's entry.
//! - [`PublicKey::fingerprint`] prints like `ssh-keygen -l`: `SHA256:` and unpadded Base64.
//!
//! There is no way to switch the check off: every path ends in a [`Verdict`].
//!
//! # Example
//!
//! ```
//! use std::time::SystemTime;
//! use my_cm_hostkeys::{HostKey, PublicKey, Snapshot, Source, Target, Verdict};
//!
//! let key = PublicKey::from_openssh(
//!     "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJqCYPJAzU3si4cB1C/HSKw4itGEF6d6pi62laOd7U/7",
//! )?;
//! let file = format!("web.example.org {}\n", key.to_openssh()?);
//! let snapshot = Snapshot::from_contents(vec![(
//!     Source::MyCm,
//!     "known_hosts".into(),
//!     file.into_bytes(),
//! )])?;
//! let offered = HostKey::from_wire(&key.to_wire()?)?;
//! let target = Target::new("Web.Example.org", 22)?;
//! let check = snapshot.check(&target, &offered, SystemTime::now());
//! assert!(matches!(check.verdict, Verdict::Known(_)));
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

mod address;
mod cert;
mod error;
mod hashed;
mod key;
mod known_hosts;
mod krl;
mod pattern;
mod store;
mod time;

pub use address::canonical_host_name;
pub use cert::{CertificateProblem, DEFAULT_CA_SIGNATURE_ALGORITHMS};
pub use error::{KeyError, KnownHostsError, algorithm_name};
pub use key::{CertificateKind, Fingerprint, HostCertificate, HostKey, MAX_KEY_BLOB, PublicKey};
pub use known_hosts::{
    Entry, Line, LineProblem, MAX_FILE_SIZE, MAX_LINE_LENGTH, Marker, lines, parse_line,
};
pub use krl::MAX_REVOKED_KEYS_FILE;
pub use store::{
    CertificateOutcome, Check, EntryRef, KnownHosts, RevokedKey, SavedKey, SkippedLine, Snapshot,
    Source, Target, TrustedBy, UnreadFile, Verdict,
};
