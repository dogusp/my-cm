//! Stable ids of connections, folders, tunnels and sources: UUIDs, version 7 when my-cm makes
//! them.
//!
//! An id is what local state (recent connections, tree state, pinned certificates, the approval of
//! a `ProxyCommand`) is keyed by, so a rename or a move keeps it. Local state is keyed by
//! (source, id), never by the id alone ([`SourceId`]). Version 7 is time-ordered
//! (RFC 9562), so ids made one after another sort in creation order. Ids read from a file may be
//! of any version (a script may have made them), but never the nil or the max UUID, which are
//! placeholders rather than ids.

use std::fmt;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use uuid::Uuid;

use crate::error::FieldProblem;

/// Length of an id in its written form, `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`.
const HYPHENATED_LEN: usize = 36;

macro_rules! id_type {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        #[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub struct $name(Uuid);

        impl $name {
            /// A new id, UUID version 7: the current time in milliseconds and 74 random bits.
            pub fn generate() -> Self {
                Self(Uuid::now_v7())
            }

            /// Reads an id in its written form: 36 characters, hexadecimal digits in groups of
            /// 8-4-4-4-12 separated by hyphens. Upper and lower case are both accepted; the nil
            /// and max UUIDs are refused.
            pub fn parse(text: &str) -> Result<Self, FieldProblem> {
                if text.len() != HYPHENATED_LEN {
                    return Err(FieldProblem::InvalidId);
                }
                let uuid = Uuid::try_parse(text).map_err(|_| FieldProblem::InvalidId)?;
                Self::from_uuid(uuid)
            }

            /// Wraps a UUID, refusing the nil and max UUIDs.
            pub fn from_uuid(uuid: Uuid) -> Result<Self, FieldProblem> {
                if uuid.is_nil() || uuid.is_max() {
                    return Err(FieldProblem::InvalidId);
                }
                Ok(Self(uuid))
            }

            /// The UUID.
            pub fn as_uuid(&self) -> Uuid {
                self.0
            }

            /// When the id was made, for a version 7 id; `None` for other versions.
            pub fn created(&self) -> Option<SystemTime> {
                created(self.0)
            }
        }

        impl fmt::Display for $name {
            /// The written form: lower-case, hyphenated.
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                fmt::Display::fmt(&self.0.hyphenated(), f)
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, concat!(stringify!($name), "({})"), self.0.hyphenated())
            }
        }
    };
}

id_type!(
    /// The stable id of a connection.
    ConnectionId
);
id_type!(
    /// The stable id of a folder (written in its `folder.toml`).
    FolderId
);
id_type!(
    /// The stable id of a tunnel inside its connection, so a rewrite can keep the keys a newer
    /// my-cm wrote into that tunnel even when the list was reordered.
    TunnelId
);
id_type!(
    /// A source's local id (ARCHITECTURE section 3.1): made when the source is added on this
    /// computer and kept in the settings with its folder and name, never written into the source.
    /// Local state is keyed by it, not by the folder, so moving a source keeps its approvals,
    /// pinned identities and recent connections, and the same shared folder added on two
    /// computers has a different id on each.
    SourceId
);

/// The creation time of a version 7 UUID.
fn created(uuid: Uuid) -> Option<SystemTime> {
    if uuid.get_version_num() != 7 {
        return None;
    }
    let (seconds, nanos) = uuid.get_timestamp()?.to_unix();
    UNIX_EPOCH.checked_add(Duration::new(seconds, nanos))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_ids_are_version_7_and_parse_back() {
        let id = ConnectionId::generate();
        assert_eq!(id.as_uuid().get_version_num(), 7);
        assert_eq!(ConnectionId::parse(&id.to_string()), Ok(id));
        let age = SystemTime::now()
            .duration_since(id.created().unwrap())
            .unwrap_or_default();
        assert!(age < Duration::from_secs(60));
    }

    #[test]
    fn generated_ids_sort_in_creation_order() {
        let ids: Vec<_> = (0..100).map(|_| FolderId::generate()).collect();
        let mut sorted = ids.clone();
        sorted.sort();
        assert_eq!(ids, sorted);
    }

    #[test]
    fn upper_case_is_accepted_and_written_lower_case() {
        let id = TunnelId::parse("0193B2C4-7D1E-7A3B-9C4D-5E6F7A8B9C0D").unwrap();
        assert_eq!(id.to_string(), "0193b2c4-7d1e-7a3b-9c4d-5e6f7a8b9c0d");
    }

    #[test]
    fn other_versions_are_accepted_but_have_no_creation_time() {
        let v4 = ConnectionId::parse("6f1c0b0e-5b7a-4d3e-9f2a-1b2c3d4e5f60").unwrap();
        assert_eq!(v4.created(), None);
    }

    #[test]
    fn malformed_nil_and_max_are_refused() {
        for text in [
            "",
            "not an id",
            "00000000-0000-0000-0000-000000000000",
            "ffffffff-ffff-ffff-ffff-ffffffffffff",
            "0193b2c47d1e7a3b9c4d5e6f7a8b9c0d",
            "{0193b2c4-7d1e-7a3b-9c4d-5e6f7a8b9c0d}",
            "urn:uuid:0193b2c4-7d1e-7a3b-9c4d-5e6f7a8b9c0d",
            "0193b2c4-7d1e-7a3b-9c4d-5e6f7a8b9c0g",
        ] {
            assert_eq!(
                ConnectionId::parse(text),
                Err(FieldProblem::InvalidId),
                "{text}"
            );
        }
    }
}
