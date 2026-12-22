//! Jump-host chains: the hops a connection goes through, outermost first, and the checks that
//! need the other connections (a cycle, a missing or non-SSH hop, too many hops).

use std::collections::HashSet;

use crate::connection::Protocol;
use crate::id::ConnectionId;

/// The most hops before the target. OpenSSH sets no limit; a chain longer than this is far more
/// likely a mistake (or a hostile source) than a network.
pub const MAX_JUMP_HOPS: usize = 8;

/// What a jump-chain walk needs to know about one connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JumpHop {
    /// The connection's protocol: a hop must be SSH.
    pub protocol: Protocol,
    /// The connection's own jump host.
    pub jump: Option<ConnectionId>,
}

/// Why a jump chain cannot be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum JumpError {
    /// A hop names a connection that is not loaded (deleted, or in a source that is offline).
    #[error("The jump host {0} is not in any source. Choose another jump host.")]
    Missing(ConnectionId),
    /// A hop is not an SSH connection.
    #[error("The jump host {0} is not an SSH connection. Choose an SSH connection.")]
    NotSsh(ConnectionId),
    /// The chain comes back to a connection already in it.
    #[error("The jump hosts go round in a circle through {0}. Choose another jump host.")]
    Cycle(ConnectionId),
    /// More hops than [`MAX_JUMP_HOPS`].
    #[error("The connection goes through more than {MAX_JUMP_HOPS} jump hosts.")]
    TooManyHops,
}

/// The jump hosts `target` goes through, outermost first: for "you → bastion-01 → web-01" the
/// chain of `web-01` is `[bastion-01]`. `first_jump` is `target`'s own jump host (passed apart so
/// the editor can check a value before it is saved); `lookup` gives each other connection's
/// protocol and jump host.
pub fn jump_chain<F>(
    target: ConnectionId,
    first_jump: Option<ConnectionId>,
    lookup: F,
) -> Result<Vec<ConnectionId>, JumpError>
where
    F: Fn(ConnectionId) -> Option<JumpHop>,
{
    let mut seen = HashSet::from([target]);
    let mut chain = Vec::new();
    let mut next = first_jump;
    while let Some(id) = next {
        if !seen.insert(id) {
            return Err(JumpError::Cycle(id));
        }
        if chain.len() == MAX_JUMP_HOPS {
            return Err(JumpError::TooManyHops);
        }
        let hop = lookup(id).ok_or(JumpError::Missing(id))?;
        if hop.protocol != Protocol::Ssh {
            return Err(JumpError::NotSsh(id));
        }
        chain.push(id);
        next = hop.jump;
    }
    chain.reverse();
    Ok(chain)
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    fn ids(n: usize) -> Vec<ConnectionId> {
        (0..n).map(|_| ConnectionId::generate()).collect()
    }

    fn table(
        links: &[(ConnectionId, Protocol, Option<ConnectionId>)],
    ) -> HashMap<ConnectionId, JumpHop> {
        links
            .iter()
            .map(|&(id, protocol, jump)| (id, JumpHop { protocol, jump }))
            .collect()
    }

    #[test]
    fn chains_list_the_outermost_hop_first() {
        let [target, inner, outer] = ids(3)[..] else {
            unreachable!()
        };
        let hops = table(&[
            (inner, Protocol::Ssh, Some(outer)),
            (outer, Protocol::Ssh, None),
        ]);
        assert_eq!(
            jump_chain(target, Some(inner), |id| hops.get(&id).copied()),
            Ok(vec![outer, inner])
        );
        assert_eq!(
            jump_chain(target, None, |id| hops.get(&id).copied()),
            Ok(vec![])
        );
    }

    #[test]
    fn cycles_are_found_including_back_to_the_target() {
        let [target, a, b] = ids(3)[..] else {
            unreachable!()
        };
        let hops = table(&[(a, Protocol::Ssh, Some(b)), (b, Protocol::Ssh, Some(a))]);
        assert_eq!(
            jump_chain(target, Some(a), |id| hops.get(&id).copied()),
            Err(JumpError::Cycle(a))
        );
        let hops = table(&[(a, Protocol::Ssh, Some(target))]);
        assert_eq!(
            jump_chain(target, Some(a), |id| hops.get(&id).copied()),
            Err(JumpError::Cycle(target))
        );
        assert_eq!(
            jump_chain(target, Some(target), |_| None),
            Err(JumpError::Cycle(target))
        );
    }

    #[test]
    fn missing_and_non_ssh_hops_are_refused() {
        let [target, a, b] = ids(3)[..] else {
            unreachable!()
        };
        let hops = table(&[(a, Protocol::Ssh, Some(b))]);
        assert_eq!(
            jump_chain(target, Some(a), |id| hops.get(&id).copied()),
            Err(JumpError::Missing(b))
        );
        let hops = table(&[(a, Protocol::Rdp, None)]);
        assert_eq!(
            jump_chain(target, Some(a), |id| hops.get(&id).copied()),
            Err(JumpError::NotSsh(a))
        );
    }

    #[test]
    fn long_chains_are_refused() {
        let chain = ids(MAX_JUMP_HOPS + 2);
        let target = chain[0];
        let build = |len: usize| {
            let mut links = Vec::new();
            for i in 1..=len {
                let next = if i < len { Some(chain[i + 1]) } else { None };
                links.push((chain[i], Protocol::Ssh, next));
            }
            table(&links)
        };
        let hops = build(MAX_JUMP_HOPS);
        assert_eq!(
            jump_chain(target, Some(chain[1]), |id| hops.get(&id).copied()).map(|c| c.len()),
            Ok(MAX_JUMP_HOPS)
        );
        let hops = build(MAX_JUMP_HOPS + 1);
        assert_eq!(
            jump_chain(target, Some(chain[1]), |id| hops.get(&id).copied()),
            Err(JumpError::TooManyHops)
        );
    }
}
