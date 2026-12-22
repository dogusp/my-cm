//! What the worker tells the main process: its confinement, and the detail of a fatal error.

use my_cm_ipc::{
    BoundedString, LandlockStatus, MAX_FATAL_DETAIL_BYTES, NamespaceStatus, SandboxReport,
};
use my_cm_sandbox::NamespaceFacts;
use my_cm_worker::namespace_step;

/// The confinement report sent in `Ready`: the facts `confine` established, never a verdict
/// (the main process works out the walls from them). `seccomp` is always true: `confine`
/// installs its filter last and fails if it cannot.
pub(crate) fn to_ipc(report: &my_cm_sandbox::SandboxReport) -> SandboxReport {
    let namespaces = match &report.namespaces {
        None => NamespaceStatus::NotUsed,
        Some(namespaces) => namespace_status(
            namespaces.facts(),
            namespaces
                .failure
                .map(|failure| (failure.step, failure.errno)),
        ),
    };
    SandboxReport {
        landlock: landlock_status(report.landlock.as_ref().map(|l| l.enforced_abi)),
        seccomp: true,
        namespaces,
    }
}

fn landlock_status(enforced_abi: Option<u32>) -> LandlockStatus {
    match enforced_abi {
        // An ABI above 255 does not exist yet; saturating keeps "at least this new" true.
        Some(abi) => LandlockStatus::Enforced {
            abi: u8::try_from(abi).unwrap_or(u8::MAX),
        },
        None => LandlockStatus::NotEnforced,
    }
}

/// The namespace facts as the sandbox states them, with the step that failed by its code.
fn namespace_status(facts: NamespaceFacts, failure: Option<(&str, i32)>) -> NamespaceStatus {
    let (step, errno) = failure.map_or((0, 0), |(step, errno)| (namespace_step::code(step), errno));
    match facts {
        NamespaceFacts::NotUsed => NamespaceStatus::NotUsed,
        NamespaceFacts::NotEntered => NamespaceStatus::NotEntered { step, errno },
        NamespaceFacts::NetworkOnly => NamespaceStatus::NetworkOnly { step, errno },
        NamespaceFacts::Full => NamespaceStatus::Full,
    }
}

/// An error and its sources, as one line for Show log, cut to what a report may carry. Errors
/// here come from the sandbox, the channel and the runtime: they name steps and system errors,
/// never credentials or session content.
pub(crate) fn detail(error: &dyn std::error::Error) -> BoundedString<MAX_FATAL_DETAIL_BYTES> {
    let mut text = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        text.push_str(": ");
        text.push_str(&cause.to_string());
        source = cause.source();
    }
    BoundedString::truncating(&text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn landlock_is_reported_by_its_abi() {
        assert_eq!(
            landlock_status(Some(7)),
            LandlockStatus::Enforced { abi: 7 }
        );
        assert_eq!(landlock_status(None), LandlockStatus::NotEnforced);
        assert_eq!(
            landlock_status(Some(1000)),
            LandlockStatus::Enforced { abi: u8::MAX }
        );
    }

    #[test]
    fn namespaces_are_reported_as_facts() {
        assert_eq!(
            namespace_status(NamespaceFacts::Full, None),
            NamespaceStatus::Full
        );
        assert_eq!(
            namespace_status(NamespaceFacts::NotUsed, None),
            NamespaceStatus::NotUsed
        );
        assert_eq!(
            namespace_status(NamespaceFacts::NetworkOnly, Some(("pivot_root", 1))),
            NamespaceStatus::NetworkOnly {
                step: namespace_step::code("pivot_root"),
                errno: 1
            }
        );
        assert_eq!(
            namespace_status(
                NamespaceFacts::NotEntered,
                Some((my_cm_sandbox::NAMESPACE_STEPS[0], 22))
            ),
            NamespaceStatus::NotEntered { step: 1, errno: 22 }
        );
        assert_eq!(
            namespace_status(
                NamespaceFacts::NotEntered,
                Some(("a step from the future", 5))
            ),
            NamespaceStatus::NotEntered { step: 0, errno: 5 }
        );
    }

    #[derive(Debug, thiserror::Error)]
    #[error("outer")]
    struct Outer(#[source] std::io::Error);

    #[test]
    fn the_detail_carries_the_chain_within_the_limit() {
        let error = Outer(std::io::Error::from_raw_os_error(libc::EPERM));
        let text = detail(&error);
        assert!(text.starts_with("outer: "), "{}", text.as_str());
        assert!(
            text.contains("Operation not permitted"),
            "{}",
            text.as_str()
        );

        #[derive(Debug, thiserror::Error)]
        #[error("{0}")]
        struct Long(String);
        let long = detail(&Long("é".repeat(MAX_FATAL_DETAIL_BYTES)));
        assert!(long.len() <= MAX_FATAL_DETAIL_BYTES);
    }
}
