//! M0: how long Argon2id takes on this machine for candidate vault parameters.
//!
//! Prints one JSON line per parameter set: memory in MiB, passes, lanes, whether the lanes ran on
//! threads, and the median and spread of five runs in milliseconds.

use std::time::Instant;

use argon2::{Algorithm, Argon2, Params, Version};

const RUNS: usize = 5;

fn main() {
    // (memory in MiB, passes, lanes). The first two are RFC 9106's recommendations
    // (section 4: 2 GiB / 1 pass / 4 lanes, and 64 MiB / 3 passes / 4 lanes); the rest
    // fill the range between them.
    let candidates: &[(u32, u32, u32)] = &[
        (64, 3, 4),
        (128, 3, 4),
        (256, 2, 4),
        (256, 3, 4),
        (512, 2, 4),
        (1024, 1, 4),
        (2048, 1, 4),
    ];
    let password = b"correct horse battery staple";
    let salt = [7u8; 16];
    for &(mib, passes, lanes) in candidates {
        let params = Params::new(mib * 1024, passes, lanes, Some(32)).expect("valid parameters");
        let kdf = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        let mut out = [0u8; 32];
        let mut times = Vec::with_capacity(RUNS);
        for _ in 0..RUNS {
            let start = Instant::now();
            kdf.hash_password_into(password, &salt, &mut out)
                .expect("hashing succeeds");
            times.push(start.elapsed().as_secs_f64() * 1000.0);
        }
        times.sort_by(f64::total_cmp);
        println!(
            "{{\"mib\":{mib},\"passes\":{passes},\"lanes\":{lanes},\"threaded\":{threaded},\"median_ms\":{:.1},\"min_ms\":{:.1},\"max_ms\":{:.1}}}",
            times[RUNS / 2],
            times[0],
            times[RUNS - 1],
            threaded = cfg!(feature = "parallel"),
        );
    }
}
