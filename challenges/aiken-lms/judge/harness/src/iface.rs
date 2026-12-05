//! The toy challenge's interface: a program takes two Data integers and
//! returns their sum. A challenge maker replaces this file (and
//! `tests/toy.rs`) with their own cases.

use crate::{Case, Expect};
use num_bigint::BigInt;
use rand_chacha::ChaCha20Rng;
use rand_core::{RngCore, SeedableRng};
use uplc_kit::data;
use uplc_kit::watchdog::TimeLimits;

/// The wall-clock limits of `verify` and `bench`: 90 s per case, and in
/// total 60 s + 0.8 s per case (`uplc_kit::watchdog`), for `verify`'s run and
/// for each of `bench`'s two phases (reference, then candidate). A challenge
/// whose honest cases take longer than a transaction-sized case raises
/// `per_case` (and `case`) here.
///
/// The judge's own time-limit message wins over `cb`'s one-hour timeout on a
/// verify or bench run only while the run's limits sum to at most an hour:
/// `verify` up to 4,425 cases (60 + 4,425 × 0.8 = 3,600 s), `bench` up to a
/// workload of 2,175 (2 × (60 + 2,175 × 0.8) = 3,600 s). Beyond that, a run
/// that reaches the hour is ended by `cb` and counted as infra.
pub const TIME_LIMITS: TimeLimits = TimeLimits::DEFAULT;

/// Mixed into the seed of the salted verify cases ("VERIFY").
const VERIFY_SALT: u64 = 0x5645_5249_4659;

fn sum_case(class: &'static str, a: i64, b: i64) -> Case {
    let (a, b) = (BigInt::from(a), BigInt::from(b));
    Case {
        class,
        args: vec![data::int(&a), data::int(&b)],
        expect: Expect::Int(a + b),
    }
}

/// A value in [−2^62, 2^62): every sum of two fits one 64-bit word, so
/// every case costs the same.
fn draw(rng: &mut ChaCha20Rng) -> i64 {
    (rng.next_u64() as i64) >> 1
}

/// Classes in order: "edge" (fixed), "salted" (32 pairs), "malformed" (1).
/// RNG: ChaCha20Rng::seed_from_u64(seed ^ 0x5645_5249_4659).
pub fn verify_cases(seed: u64) -> Vec<Case> {
    let mut cases: Vec<Case> = [
        (2, 3),
        (-7, 0),
        (0, 0),
        (4_611_686_018_427_387_903, 1),
        (-5, 5),
    ]
    .into_iter()
    .map(|(a, b)| sum_case("edge", a, b))
    .collect();
    let mut rng = ChaCha20Rng::seed_from_u64(seed ^ VERIFY_SALT);
    for _ in 0..32 {
        let (a, b) = (draw(&mut rng), draw(&mut rng));
        cases.push(sum_case("salted", a, b));
    }
    cases.push(Case {
        class: "malformed",
        args: vec![data::bytes(&[0x00]), data::int(&1.into())],
        expect: Expect::Error,
    });
    cases
}

/// 64 pairs, class "workload", expect Int(a + b). RNG: ChaCha20Rng::seed_from_u64(seed).
pub fn workload(seed: u64) -> Vec<Case> {
    let mut rng = ChaCha20Rng::seed_from_u64(seed);
    (0..64)
        .map(|_| {
            let (a, b) = (draw(&mut rng), draw(&mut rng));
            sum_case("workload", a, b)
        })
        .collect()
}
