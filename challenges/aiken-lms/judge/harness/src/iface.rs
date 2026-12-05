//! The aiken-lms interface: a program takes three Data byte strings, an
//! HSS public key, a message and a signature (RFC 8554: HSS L=1,
//! `LMS_SHA256_M32_H10`, `LMOTS_SHA256_N32_W4`), and returns the
//! signature's global leaf index as an integer, or -1 when the signature is
//! not valid for that key and message.
//!
//! Every case is a function of the seed: one ChaCha20 stream drawn in a
//! fixed order (the order below is part of the contract: drawing in another
//! order changes every case). Every signature a case expects to be valid is
//! verified by `hbs-lms` when it is made (`lms::Key::sign_at`), and the
//! tests check every expectation against the independent Python reference
//! (`crosscheck/lms_ref.py`). `hbs-lms` only builds cases: a candidate's
//! verdict is its result compared with the case's expected value.

use crate::lms::{self, pk_off, sig_off, Key, Signed};
use crate::{Case, Expect};
use num_bigint::BigInt;
use pallas_primitives::conway::PlutusData;
use rand_chacha::ChaCha20Rng;
use rand_core::{RngCore, SeedableRng};
use std::collections::HashSet;
use uplc_kit::data;
use uplc_kit::watchdog::TimeLimits;

/// The wall-clock limits of `verify` and `bench`: 90 s per case, and in
/// total 60 s + 0.8 s per case (`uplc_kit::watchdog`), for `verify`'s run and
/// for each of `bench`'s two phases (reference, then candidate). A challenge
/// whose honest cases take longer than a transaction-sized case raises
/// `per_case` (and `case`) here.
///
/// For aiken-lms: verify (163 cases) has 60 + 163 × 0.8 = 190.4 s, and each
/// bench phase (64 cases) 60 + 64 × 0.8 = 111.2 s.
///
/// The judge's own time-limit message wins over `cb`'s one-hour timeout on a
/// verify or bench run only while the run's limits sum to at most an hour:
/// `verify` up to 4,425 cases (60 + 4,425 × 0.8 = 3,600 s), `bench` up to a
/// workload of 2,175 (2 × (60 + 2,175 × 0.8) = 3,600 s). Beyond that, a run
/// that reaches the hour is ended by `cb` and counted as infra.
pub const TIME_LIMITS: TimeLimits = TimeLimits::DEFAULT;

/// Mixed into the seed of the verify cases ("VERIFY").
const VERIFY_SALT: u64 = 0x5645_5249_4659;

/// The verify classes, in order, with their counts (163 cases).
pub const CLASSES: [(&str, usize); 6] = [
    ("rfc", 2),
    ("salted", 16),
    ("mutation", 83),
    ("trap", 48),
    ("range", 9),
    ("index", 5),
];

/// The workload's one class.
pub const WORKLOAD_CLASS: &str = "workload";

/// The leaves the `index` class signs at first; `salted` never uses them.
const EDGE_LEAVES: [u32; 4] = [0, 1, 1022, 1023];

/// One case as byte strings: what `verify_cases`/`workload` turn into Data
/// arguments, and what the `cases` binary prints. `what` names the case
/// inside its class (a region and byte, a leaf) for test messages only.
#[derive(Debug, Clone, PartialEq)]
pub struct LmsCase {
    pub class: &'static str,
    pub what: String,
    pub pk: Vec<u8>,
    pub msg: Vec<u8>,
    pub sig: Vec<u8>,
    pub expect: Expect,
}

impl LmsCase {
    /// A case expecting -1.
    fn invalid(
        class: &'static str,
        what: impl Into<String>,
        pk: &[u8],
        msg: &[u8],
        sig: &[u8],
    ) -> Self {
        LmsCase {
            class,
            what: what.into(),
            pk: pk.to_vec(),
            msg: msg.to_vec(),
            sig: sig.to_vec(),
            expect: Expect::Int(BigInt::from(-1)),
        }
    }

    fn valid(class: &'static str, pk: &[u8], s: &Signed) -> Self {
        LmsCase {
            expect: Expect::Int(BigInt::from(s.q)),
            ..LmsCase::invalid(class, format!("q={}", s.q), pk, &s.msg, &s.sig)
        }
    }

    /// The kit case: arguments `[B pk, B msg, B sig]` (Data byte strings).
    pub fn to_case(&self) -> Case {
        let args: Vec<PlutusData> = [&self.pk, &self.msg, &self.sig]
            .into_iter()
            .map(|b| data::bytes(b))
            .collect();
        Case {
            class: self.class,
            args,
            expect: self.expect.clone(),
        }
    }
}

/// Which byte string a mutation changes.
#[derive(Clone, Copy)]
enum Part {
    Pk,
    Msg,
    Sig,
}

/// The mutation regions, in order: (name, part, start, length).
fn mutation_regions() -> Vec<(String, Part, usize, usize)> {
    let mut r = vec![
        ("q".to_string(), Part::Sig, sig_off::Q, 4),
        ("ots_type".to_string(), Part::Sig, sig_off::OTS, 4),
        ("C".to_string(), Part::Sig, sig_off::C, 32),
    ];
    for i in 0..67 {
        r.push((format!("y{i}"), Part::Sig, sig_off::Y + 32 * i, 32));
    }
    r.push(("lms_type".to_string(), Part::Sig, sig_off::LMS, 4));
    for j in 0..10 {
        r.push((format!("path{j}"), Part::Sig, sig_off::PATH + 32 * j, 32));
    }
    r.push(("msg".to_string(), Part::Msg, 0, 32));
    r.push(("I_in_pk".to_string(), Part::Pk, pk_off::I, 16));
    r
}

/// A byte of `[start, start + len)`: `start + rng.next_u64() % len` (every
/// region's length is a power of two, so the draw is exactly uniform).
fn pick(rng: &mut ChaCha20Rng, start: usize, len: usize) -> usize {
    start + (rng.next_u64() % len as u64) as usize
}

/// A one-bit mask: `1 << (rng.next_u32() % 8)`.
fn bit(rng: &mut ChaCha20Rng) -> u8 {
    1u8 << (rng.next_u32() % 8)
}

/// A non-zero mask: `1 + rng.next_u32() % 255`.
fn nonzero(rng: &mut ChaCha20Rng) -> u8 {
    1 + (rng.next_u32() % 255) as u8
}

fn put_u32(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_be_bytes());
}

/// How many times a mutation or trap redraws before giving up (never
/// reached: see `verify_lms`).
const MAX_REDRAWS: usize = 64;

/// The nine `range` cases on `s0` (no draws): six → -1, then `truncated`,
/// `extended` and `empty_sig` → -1 or an error.
fn range_cases(pk: &[u8], s0: &Signed) -> Vec<LmsCase> {
    let (m0, sig0) = (&s0.msg, &s0.sig);
    let with_sig = |at: usize, v: u32| {
        let mut s = sig0.clone();
        put_u32(&mut s, at, v);
        s
    };
    let with_pk = |at: usize, v: u32| {
        let mut p = pk.to_vec();
        put_u32(&mut p, at, v);
        p
    };
    let mut out = Vec::with_capacity(9);
    for (what, p, s) in [
        ("q_ge_2h", pk.to_vec(), with_sig(sig_off::Q, 1024)),
        ("unknown_ots", pk.to_vec(), with_sig(sig_off::OTS, 9)),
        ("unknown_lms", pk.to_vec(), with_sig(sig_off::LMS, 7)),
        (
            "lms_type_mismatch_key",
            with_pk(pk_off::LMS, 5),
            sig0.clone(),
        ),
        ("L_mismatch", with_pk(pk_off::L, 2), sig0.clone()),
        ("Nspk_mismatch", pk.to_vec(), with_sig(sig_off::NSPK, 1)),
    ] {
        out.push(LmsCase::invalid("range", what, &p, m0, &s));
    }
    // `extended` expects -1 or an error as RFC 8554 requires (a signature of
    // the wrong length is invalid), and the independent reference and the
    // baseline both reject it. hbs-lms, the generator library, is laxer
    // here (it ignores trailing bytes and accepts it): it is not the oracle.
    let extended = [sig0.as_slice(), &[0]].concat();
    for (what, s) in [
        ("truncated", &sig0[..lms::SIG_LEN - 1]),
        ("extended", extended.as_slice()),
        ("empty_sig", &[][..]),
    ] {
        out.push(LmsCase {
            expect: Expect::IntOrError(BigInt::from(-1)),
            ..LmsCase::invalid("range", what, pk, m0, s)
        });
    }
    out
}

/// The verify cases as byte strings, constructed in this order:
/// 1. `rfc`: TC1 → 170, TC2 → 100.
/// 2. `Key::generate(&mut rng)`, then `shuffled_leaves(&mut rng)` without
///    {0, 1, 1022, 1023}. `salted`: case i signs `message(&mut rng, i)` at
///    the i-th remaining leaf and expects q (16 cases).
/// 3. `mutation` (on `salted[0]`): per region, in order, a byte (`pick`)
///    then a mask (`bit`); the byte is xored with the mask → -1 (83 cases).
///    A mutation equal to an earlier case or to a range case draws again.
/// 4. `trap` (on `salted[0]`'s pk): `root0..31` (pk[28+i]), then `I0..15`
///    (pk[12+i]), each xored with `nonzero` → -1 (48 cases). A trap equal
///    to an earlier case or to a range case draws its mask again.
/// 5. `range` (on `salted[0]`, no draws): six → -1, then `truncated`,
///    `extended`, `empty_sig` → -1 or an error (9 cases).
/// 6. `index`: leaves 0, 1, 1022, 1023 and the next remaining leaf, each
///    signing `message(&mut rng, 16 + k)` under the same key → q (5 cases).
pub fn verify_lms(seed: u64) -> Vec<LmsCase> {
    let mut out = Vec::with_capacity(163);

    // 1. rfc
    for r in lms::rfc_vectors() {
        out.push(LmsCase {
            expect: Expect::Int(BigInt::from(r.index)),
            ..LmsCase::invalid("rfc", r.name, &r.pk, &r.msg, &r.sig)
        });
    }

    // 2. salted
    let mut rng = ChaCha20Rng::seed_from_u64(seed ^ VERIFY_SALT);
    let mut key = Key::generate(&mut rng);
    let leaves: Vec<u32> = lms::shuffled_leaves(&mut rng)
        .into_iter()
        .filter(|q| !EDGE_LEAVES.contains(q))
        .collect();
    let salted: Vec<Signed> = (0..16)
        .map(|i| {
            let msg = lms::message(&mut rng, i);
            let q = leaves[i];
            let sig = key.sign_at(q, &msg);
            Signed { q, msg, sig }
        })
        .collect();
    let pk = key.pk.clone();
    out.extend(salted.iter().map(|s| LmsCase::valid("salted", &pk, s)));

    // The range cases take no draws; they are built first so that a
    // mutation or trap that happens to equal one (or any earlier case) can
    // be redrawn. They are still listed after the traps.
    let s0 = &salted[0];
    let range = range_cases(&pk, s0);

    // No two cases of one seed may be identical (Ruling B23): by chance a
    // mutation can equal a range case (lms_type bit 0 turns 6 into 7, which
    // is `unknown_lms`) and a trap can equal the I_in_pk mutation. Such a
    // case redraws its random choice from the same stream until it differs.
    // Where no collision happens no extra draw is made, so those seeds give
    // exactly the cases of the plan's construction. A one-bit or one-byte
    // change has at least 32 alternatives in every region and only a few
    // cases to avoid, so the bound is never reached.
    let mut taken: HashSet<(Vec<u8>, Vec<u8>, Vec<u8>)> = out
        .iter()
        .chain(&range)
        .map(|c| (c.pk.clone(), c.msg.clone(), c.sig.clone()))
        .collect();
    let mut fresh = |c: &LmsCase| taken.insert((c.pk.clone(), c.msg.clone(), c.sig.clone()));

    // 3. mutation
    for (name, part, start, len) in mutation_regions() {
        let case = (0..MAX_REDRAWS)
            .map(|_| {
                let at = pick(&mut rng, start, len);
                let mask = bit(&mut rng);
                let (mut p, mut m, mut s) = (pk.clone(), s0.msg.clone(), s0.sig.clone());
                match part {
                    Part::Pk => p[at] ^= mask,
                    Part::Msg => m[at] ^= mask,
                    Part::Sig => s[at] ^= mask,
                }
                let what = format!("{name} byte {} ^ {mask:#04x}", at - start);
                LmsCase::invalid("mutation", what, &p, &m, &s)
            })
            .find(&mut fresh)
            .expect("a mutation that differs from every earlier case");
        out.push(case);
    }

    // 4. trap
    for (prefix, start, len) in [("root", pk_off::T1, 32), ("I", pk_off::I, 16)] {
        for i in 0..len {
            let case = (0..MAX_REDRAWS)
                .map(|_| {
                    let mask = nonzero(&mut rng);
                    let mut p = pk.clone();
                    p[start + i] ^= mask;
                    let what = format!("{prefix}{i} ^ {mask:#04x}");
                    LmsCase::invalid("trap", what, &p, &s0.msg, &s0.sig)
                })
                .find(&mut fresh)
                .expect("a trap that differs from every earlier case");
            out.push(case);
        }
    }

    // 5. range
    out.extend(range);

    // 6. index
    let next = leaves[16];
    for (k, q) in EDGE_LEAVES.into_iter().chain([next]).enumerate() {
        let msg = lms::message(&mut rng, 16 + k);
        let sig = key.sign_at(q, &msg);
        out.push(LmsCase::valid("index", &pk, &Signed { q, msg, sig }));
    }

    assert_eq!(out.len(), CLASSES.iter().map(|(_, n)| n).sum::<usize>());
    out
}

/// The workload as byte strings: `lms::spike_cases(seed, 64)` (the spike's
/// `gen.rs`, draw for draw), class "workload", each expecting its q.
pub fn workload_lms(seed: u64) -> Vec<LmsCase> {
    let (pk, signed) = lms::spike_cases(seed, 64);
    signed
        .iter()
        .map(|s| LmsCase::valid(WORKLOAD_CLASS, &pk, s))
        .collect()
}

/// Class order and counts: rfc 2, salted 16, mutation 83, trap 48, range 9, index 5 (163).
/// RNG: ChaCha20Rng::seed_from_u64(seed ^ 0x5645_5249_4659) (kit call 22; see [`verify_lms`]).
pub fn verify_cases(seed: u64) -> Vec<Case> {
    verify_lms(seed).iter().map(LmsCase::to_case).collect()
}

/// spike_cases(seed, 64) as cases of class "workload", args [B pk, B msg, B sig], expect Int(q).
pub fn workload(seed: u64) -> Vec<Case> {
    workload_lms(seed).iter().map(LmsCase::to_case).collect()
}
