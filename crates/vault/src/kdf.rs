//! Argon2id: the password's key-encryption key (RFC 9106, ARCHITECTURE section 3.2).

use argon2::{Algorithm, Argon2, Block, Params, Version};
use zeroize::Zeroizing;

use crate::error::VaultError;
use crate::secret::{KEY_LEN, Key32};

/// The Argon2 version byte stored in the file: 0x13, the version RFC 9106 specifies.
pub(crate) const ARGON2_VERSION: u8 = 0x13;

/// The length of the password slot's salt in bytes (RFC 9106 recommends 16).
pub const SALT_LEN: usize = 16;

/// Which parameter bounds a reader applies.
///
/// The product always uses [`Policy::Production`]. Only this crate's own tests can choose
/// [`Policy::TestVectors`], which accepts the tiny parameters of the test vectors; the variant
/// does not exist outside `cfg(test)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Policy {
    Production,
    #[cfg(test)]
    TestVectors,
}

/// Argon2id cost parameters of the password slot.
///
/// Only values within the bounds below can be built ([`KdfParams::new`]); a file that carries
/// other values is refused when it is opened ([`VaultError::KdfParamsRejected`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    memory_kib: u32,
    passes: u32,
    lanes: u32,
}

impl KdfParams {
    /// The default: 256 MiB, 3 passes, 4 lanes (ARCHITECTURE section 3.2).
    pub const DEFAULT: Self = Self {
        memory_kib: 256 * 1024,
        passes: 3,
        lanes: Self::LANES,
    };

    /// The floor, RFC 9106's second recommendation: 64 MiB, 3 passes, 4 lanes. Used only when the
    /// machine cannot spare the default's memory; nothing weaker is written or read.
    pub const MINIMUM: Self = Self {
        memory_kib: Self::MIN_MEMORY_KIB,
        passes: Self::MIN_PASSES,
        lanes: Self::LANES,
    };

    /// The least memory accepted, in KiB (64 MiB).
    pub const MIN_MEMORY_KIB: u32 = 64 * 1024;
    /// The most memory accepted, in KiB (1 GiB): a hostile file cannot make opening it take more.
    pub const MAX_MEMORY_KIB: u32 = 1024 * 1024;
    /// The fewest passes accepted.
    pub const MIN_PASSES: u32 = 3;
    /// The most passes accepted.
    pub const MAX_PASSES: u32 = 10;
    /// The lanes, always 4.
    pub const LANES: u32 = 4;

    /// Parameters with `memory_kib` KiB of memory and `passes` passes, on 4 lanes.
    ///
    /// # Errors
    /// [`VaultError::KdfParamsRejected`] when a value is outside the bounds above.
    pub fn new(memory_kib: u32, passes: u32) -> Result<Self, VaultError> {
        let params = Self {
            memory_kib,
            passes,
            lanes: Self::LANES,
        };
        params.check(Policy::Production)?;
        Ok(params)
    }

    /// The parameters to use on a machine with `available_bytes` of memory available (usually
    /// [`available_memory`]): the default when it is at most a quarter of what is available,
    /// otherwise the floor.
    #[must_use]
    pub fn for_available_memory(available_bytes: u64) -> Self {
        let default_bytes = u64::from(Self::DEFAULT.memory_kib) * 1024;
        if available_bytes / 4 >= default_bytes {
            Self::DEFAULT
        } else {
            Self::MINIMUM
        }
    }

    /// Memory in KiB.
    #[must_use]
    pub const fn memory_kib(&self) -> u32 {
        self.memory_kib
    }

    /// Passes over the memory.
    #[must_use]
    pub const fn passes(&self) -> u32 {
        self.passes
    }

    /// Lanes.
    #[must_use]
    pub const fn lanes(&self) -> u32 {
        self.lanes
    }

    /// Whether these parameters cost less than `other` in memory or in passes: the vault's
    /// password slot should then be rewrapped with `other` (see
    /// [`crate::Vault::change_password`]).
    #[must_use]
    pub const fn is_weaker_than(&self, other: &Self) -> bool {
        self.memory_kib < other.memory_kib || self.passes < other.passes
    }

    /// Parameters for this crate's tests only; refused by every reader outside `cfg(test)`.
    #[cfg(test)]
    pub(crate) const fn test(memory_kib: u32, passes: u32) -> Self {
        Self {
            memory_kib,
            passes,
            lanes: Self::LANES,
        }
    }

    /// Parameters read from a file, not yet checked.
    pub(crate) const fn unchecked(memory_kib: u32, passes: u32, lanes: u32) -> Self {
        Self {
            memory_kib,
            passes,
            lanes,
        }
    }

    pub(crate) fn check(&self, policy: Policy) -> Result<(), VaultError> {
        let (min_memory, min_passes) = match policy {
            Policy::Production => (Self::MIN_MEMORY_KIB, Self::MIN_PASSES),
            // Argon2's own minimum: 8 KiB per lane.
            #[cfg(test)]
            Policy::TestVectors => (8 * Self::LANES, 1),
        };
        let accepted = self.lanes == Self::LANES
            && (min_memory..=Self::MAX_MEMORY_KIB).contains(&self.memory_kib)
            && (min_passes..=Self::MAX_PASSES).contains(&self.passes);
        if accepted {
            Ok(())
        } else {
            Err(VaultError::KdfParamsRejected {
                memory_kib: self.memory_kib,
                passes: self.passes,
                lanes: self.lanes,
            })
        }
    }
}

impl Default for KdfParams {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// The memory the system can give this process now, in bytes: `MemAvailable` from
/// `/proc/meminfo`, lowered to what the process's control group (cgroup v2) and each of its
/// ancestors still allow (`memory.max` minus `memory.current`). `None` when none of them can be
/// read.
///
/// The vault checks it before every key derivation; [`KdfParams::for_available_memory`] takes
/// it to choose the parameters of a new password.
#[must_use]
pub fn available_memory() -> Option<u64> {
    let system = std::fs::read_to_string("/proc/meminfo")
        .ok()
        .and_then(|text| mem_available(&text));
    let group = std::fs::read_to_string("/proc/self/cgroup")
        .ok()
        .and_then(|text| cgroup_headroom(&text));
    match (system, group) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}

/// `MemAvailable` from the text of `/proc/meminfo`, in bytes.
fn mem_available(meminfo: &str) -> Option<u64> {
    let line = meminfo
        .lines()
        .find_map(|line| line.strip_prefix("MemAvailable:"))?;
    let kib = line.trim().strip_suffix("kB")?.trim().parse::<u64>().ok()?;
    kib.checked_mul(1024)
}

/// The cgroup v2 path of the process from the text of `/proc/self/cgroup` (`0::/path`).
fn cgroup_path(cgroup: &str) -> Option<&str> {
    cgroup
        .lines()
        .find_map(|line| line.strip_prefix("0::"))
        .map(|path| path.trim_end())
        .filter(|path| path.starts_with('/'))
}

/// What a group with limit `max` (`max` for none) and usage `current` still allows.
fn headroom(max: &str, current: &str) -> Option<u64> {
    let max = max.trim();
    if max == "max" {
        return None;
    }
    let max = max.parse::<u64>().ok()?;
    let current = current.trim().parse::<u64>().ok()?;
    Some(max.saturating_sub(current))
}

/// The least headroom of the process's cgroup and its ancestors, from `/sys/fs/cgroup`.
fn cgroup_headroom(cgroup: &str) -> Option<u64> {
    let root = std::path::Path::new("/sys/fs/cgroup");
    let path = cgroup_path(cgroup)?;
    let mut group = root.join(path.trim_start_matches('/'));
    let mut least: Option<u64> = None;
    while group.starts_with(root) && group != root {
        let read = |name: &str| std::fs::read_to_string(group.join(name)).ok();
        if let (Some(max), Some(current)) = (read("memory.max"), read("memory.current"))
            && let Some(room) = headroom(&max, &current)
        {
            least = Some(least.map_or(room, |least| least.min(room)));
        }
        if !group.pop() {
            break;
        }
    }
    least
}

/// Derives the 32-byte key-encryption key from `password` with Argon2id.
///
/// First the memory it needs is compared with what the system has available
/// ([`available_memory`]): when it is short, [`VaultError::NotEnoughMemory`] is returned at once
/// rather than meeting the out-of-memory killer halfway. The working memory is then allocated
/// here, fallibly (an allocation failure is [`VaultError::OutOfMemory`], not an abort), and
/// wiped before it is freed: it holds values derived from the password. This takes as long as
/// the parameters say (about a second at the default on the reference machine): call it off the
/// interface thread.
pub(crate) fn derive_kek(
    password: &[u8],
    salt: &[u8; SALT_LEN],
    params: &KdfParams,
) -> Result<Key32, VaultError> {
    derive_kek_within(password, salt, params, available_memory())
}

fn derive_kek_within(
    password: &[u8],
    salt: &[u8; SALT_LEN],
    params: &KdfParams,
    available: Option<u64>,
) -> Result<Key32, VaultError> {
    let rejected = || VaultError::KdfParamsRejected {
        memory_kib: params.memory_kib,
        passes: params.passes,
        lanes: params.lanes,
    };
    let needed = u64::from(params.memory_kib) * 1024;
    if let Some(available) = available
        && needed > available
    {
        return Err(VaultError::NotEnoughMemory { needed, available });
    }
    let argon_params = Params::new(
        params.memory_kib,
        params.passes,
        params.lanes,
        Some(KEY_LEN),
    )
    .map_err(|_| rejected())?;
    let blocks = argon_params.block_count();
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params);
    let mut memory: Zeroizing<Vec<Block>> = Zeroizing::new(Vec::new());
    memory
        .try_reserve_exact(blocks)
        .map_err(|_| VaultError::OutOfMemory)?;
    memory.resize(blocks, Block::default());

    let mut kek = Key32::zeroed();
    argon
        .hash_password_into_with_memory(password, salt, kek.expose_mut(), memory.as_mut_slice())
        .map_err(|_| rejected())?;
    Ok(kek)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 9106 section 5.3, the Argon2id test vector, through the same `argon2` call the vault
    /// makes (`hash_password_into_with_memory` with memory we allocate). The vector also uses a
    /// secret and associated data, which the vault does not, so this checks the primitive.
    #[test]
    fn argon2id_matches_rfc9106() {
        let params = argon2::ParamsBuilder::new()
            .m_cost(32)
            .t_cost(3)
            .p_cost(4)
            .data(argon2::AssociatedData::new(&[4; 12]).unwrap())
            .output_len(32)
            .build()
            .unwrap();
        let mut memory = vec![Block::default(); params.block_count()];
        let argon =
            Argon2::new_with_secret(&[3; 8], Algorithm::Argon2id, Version::V0x13, params).unwrap();
        let mut out = [0u8; 32];
        argon
            .hash_password_into_with_memory(&[1; 32], &[2; 16], &mut out, memory.as_mut_slice())
            .unwrap();
        assert_eq!(
            hex(&out),
            "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659"
        );
    }

    #[test]
    fn derive_kek_is_deterministic_and_salted() {
        let params = KdfParams::test(64, 1);
        let a = derive_kek(b"pw", &[1; 16], &params).unwrap();
        let b = derive_kek(b"pw", &[1; 16], &params).unwrap();
        let c = derive_kek(b"pw", &[2; 16], &params).unwrap();
        let d = derive_kek(b"pW", &[1; 16], &params).unwrap();
        assert_eq!(a.expose(), b.expose());
        assert_ne!(a.expose(), c.expose());
        assert_ne!(a.expose(), d.expose());
    }

    #[test]
    fn bounds() {
        assert!(KdfParams::new(KdfParams::MIN_MEMORY_KIB, 3).is_ok());
        assert!(KdfParams::new(KdfParams::MAX_MEMORY_KIB, 10).is_ok());
        assert!(KdfParams::new(KdfParams::MIN_MEMORY_KIB - 1, 3).is_err());
        assert!(KdfParams::new(KdfParams::MIN_MEMORY_KIB, 2).is_err());
        assert!(KdfParams::new(KdfParams::MAX_MEMORY_KIB + 1, 3).is_err());
        assert!(KdfParams::new(KdfParams::MIN_MEMORY_KIB, 11).is_err());
        assert!(KdfParams::DEFAULT.check(Policy::Production).is_ok());
        assert!(KdfParams::MINIMUM.check(Policy::Production).is_ok());
        assert!(
            KdfParams::unchecked(KdfParams::MIN_MEMORY_KIB, 3, 1)
                .check(Policy::Production)
                .is_err()
        );
        // The test parameters exist only for the vectors, and production refuses them.
        assert!(KdfParams::test(64, 1).check(Policy::Production).is_err());
        assert!(KdfParams::test(64, 1).check(Policy::TestVectors).is_ok());
    }

    #[test]
    fn available_memory_picks_default_or_floor() {
        let gib = 1024 * 1024 * 1024;
        assert_eq!(KdfParams::for_available_memory(8 * gib), KdfParams::DEFAULT);
        assert_eq!(KdfParams::for_available_memory(gib), KdfParams::DEFAULT);
        assert_eq!(KdfParams::for_available_memory(gib - 1), KdfParams::MINIMUM);
        assert_eq!(KdfParams::for_available_memory(0), KdfParams::MINIMUM);
        assert!(KdfParams::MINIMUM.is_weaker_than(&KdfParams::DEFAULT));
        assert!(!KdfParams::DEFAULT.is_weaker_than(&KdfParams::MINIMUM));
        assert!(!KdfParams::DEFAULT.is_weaker_than(&KdfParams::DEFAULT));
    }

    #[test]
    fn a_derivation_that_does_not_fit_is_not_started() {
        let params = KdfParams::test(64, 1);
        assert!(matches!(
            derive_kek_within(b"pw", &[1; 16], &params, Some(64 * 1024 - 1)),
            Err(VaultError::NotEnoughMemory {
                needed: 65_536,
                available: 65_535
            })
        ));
        assert!(derive_kek_within(b"pw", &[1; 16], &params, Some(64 * 1024)).is_ok());
        assert!(derive_kek_within(b"pw", &[1; 16], &params, None).is_ok());
    }

    #[test]
    fn available_memory_is_read_from_the_system_and_the_cgroup() {
        let meminfo =
            "MemTotal:       32000000 kB\nMemFree:  100 kB\nMemAvailable:   20000000 kB\n";
        assert_eq!(mem_available(meminfo), Some(20_000_000 * 1024));
        assert_eq!(mem_available("MemTotal: 1 kB\n"), None);
        assert_eq!(mem_available("MemAvailable: lots\n"), None);
        assert_eq!(
            cgroup_path("0::/user.slice/user-1000.slice/app.scope\n"),
            Some("/user.slice/user-1000.slice/app.scope")
        );
        assert_eq!(cgroup_path("1:name=systemd:/x\n"), None);
        assert_eq!(headroom("max\n", "123\n"), None);
        assert_eq!(headroom("1000\n", "300\n"), Some(700));
        assert_eq!(headroom("1000", "3000"), Some(0));
        assert_eq!(headroom("junk", "1"), None);
        // On this machine at least one source is readable and says something sensible.
        let available = available_memory().unwrap();
        assert!(available > 0);
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }
}
