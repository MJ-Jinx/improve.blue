//! The aiken-lms interface.
//!
//! **The contract.** A program takes three Data byte strings, a public key,
//! a message and a signature, for RFC 8554 HSS with exactly these
//! parameters and nothing else: L = 1, `LMS_SHA256_M32_H10` (typecode 6),
//! `LMOTS_SHA256_N32_W4` (typecode 3); a 60-byte public key and a
//! 2,512-byte signature. If the signature is a valid signature of the
//! message under the key, the program returns its leaf index q (0..1023) as
//! an integer. For anything else (another parameter set, even one RFC 8554
//! defines; another L; a wrong length; any changed byte) it returns -1. An
//! evaluation error is accepted instead of -1 only where a case's class says
//! so (`shape`: a key or signature of the wrong length).
//!
//! The RFC 8554 Appendix F vectors are L = 2 and use H5 and W8, so they are
//! outside the contract and are not verify cases. They check the judge's
//! own LMS code (hbs-lms and the Python reference); a harness test also
//! pins that the committed reference program, a general HSS verifier,
//! returns 170 and 100 on them. That is a fact about the reference, not a
//! requirement on submissions.
//!
//! Every case is a function of the seed: one ChaCha20 stream drawn in a
//! fixed order (see [`verify_lms`]; drawing in another order changes the
//! cases). Every signature a case expects to be valid is verified by
//! `hbs-lms` when it is made (`lms::Key::sign_at`), and the tests check
//! every expectation against the independent Python reference
//! (`crosscheck/lms_ref.py`) and run a suite of wrong verifiers
//! (`crosscheck/lms_mutants.py`) that the classes must each catch.
//! `hbs-lms` only builds cases: a candidate's verdict is its result
//! compared with the case's expected value.

use crate::lms::{self, pk_off, sig_off, Key, Signed, PK_LEN, SIG_LEN};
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
/// For aiken-lms: verify (197 cases) has 60 + 197 × 0.8 = 217.6 s, and each
/// bench phase (64 cases) 60 + 64 × 0.8 = 111.2 s.
///
/// The judge's own time-limit message wins over `cb`'s one-hour timeout on a
/// verify or bench run only while the run's limits sum to at most an hour:
/// `verify` up to 4,425 cases (60 + 4,425 × 0.8 = 3,600 s), `bench` up to a
/// workload of 2,175 (2 × (60 + 2,175 × 0.8) = 3,600 s). Beyond that, a run
/// that reaches the hour is ended by `cb` and counted as infra.
pub const TIME_LIMITS: TimeLimits = TimeLimits::DEFAULT;

/// The contract in one line (see the module doc), for messages.
pub const CONTRACT: &str = "HSS L=1, LMS_SHA256_M32_H10, LMOTS_SHA256_N32_W4 only; \
the RFC 8554 Appendix F vectors are self-tests of the judge, not verify cases";

/// Mixed into the seed of the verify cases ("VERIFY").
const VERIFY_SALT: u64 = 0x5645_5249_4659;

/// The verify classes, in order, with their counts (197 cases): the valid
/// classes, then the fixed rejection classes, then the seed-drawn ones.
pub const CLASSES: [(&str, usize); 7] = [
    ("salted", 16),
    ("index", 5),
    ("header", 21),
    ("range", 12),
    ("shape", 8),
    ("mutation", 87),
    ("trap", 48),
];

/// The workload's one class.
pub const WORKLOAD_CLASS: &str = "workload";

/// The leaves the `index` class signs at first; `salted` never uses them.
const EDGE_LEAVES: [u32; 4] = [0, 1, 1022, 1023];

/// A typecode no LMS or LM-OTS parameter set has: neither RFC 8554 nor
/// NIST SP 800-208 assigns 0xFF.
const UNASSIGNED: u32 = 0xFF;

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

    /// A case expecting -1 or an evaluation error.
    fn invalid_or_error(
        class: &'static str,
        what: impl Into<String>,
        pk: &[u8],
        msg: &[u8],
        sig: &[u8],
    ) -> Self {
        LmsCase {
            expect: Expect::IntOrError(BigInt::from(-1)),
            ..LmsCase::invalid(class, what, pk, msg, sig)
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

    fn args(&self) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        (self.pk.clone(), self.msg.clone(), self.sig.clone())
    }
}

/// Which byte string a change applies to.
#[derive(Clone, Copy, PartialEq)]
enum Part {
    Pk,
    Msg,
    Sig,
}

/// The seven u32 header fields, in order: (name, part, offset).
const HEADERS: [(&str, Part, usize); 7] = [
    ("sig_Nspk", Part::Sig, sig_off::NSPK),
    ("sig_q", Part::Sig, sig_off::Q),
    ("sig_ots_type", Part::Sig, sig_off::OTS),
    ("sig_lms_type", Part::Sig, sig_off::LMS),
    ("pk_L", Part::Pk, pk_off::L),
    ("pk_lms_type", Part::Pk, pk_off::LMS),
    ("pk_ots_type", Part::Pk, pk_off::OTS),
];

/// The mutation regions, in order: (name, part, start, length).
fn mutation_regions() -> Vec<(String, Part, usize, usize)> {
    let mut r = vec![
        ("Nspk".to_string(), Part::Sig, sig_off::NSPK, 4),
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
    r.push(("pk_L".to_string(), Part::Pk, pk_off::L, 4));
    r.push(("pk_lms_type".to_string(), Part::Pk, pk_off::LMS, 4));
    r.push(("pk_ots_type".to_string(), Part::Pk, pk_off::OTS, 4));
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

/// A non-zero byte: `1 + rng.next_u32() % 255`.
fn nonzero(rng: &mut ChaCha20Rng) -> u8 {
    1 + (rng.next_u32() % 255) as u8
}

fn put_u32(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_be_bytes());
}

/// How many times a mutation or trap redraws before giving up (never
/// reached: see `verify_lms`).
const MAX_REDRAWS: usize = 64;

/// `pk`, `msg`, `sig` with one byte of `part` changed by `f`.
fn changed(
    pk: &[u8],
    msg: &[u8],
    sig: &[u8],
    part: Part,
    at: usize,
    f: impl Fn(u8) -> u8,
) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let (mut p, mut m, mut s) = (pk.to_vec(), msg.to_vec(), sig.to_vec());
    let b = match part {
        Part::Pk => &mut p[at],
        Part::Msg => &mut m[at],
        Part::Sig => &mut s[at],
    };
    *b = f(*b);
    (p, m, s)
}

/// The twelve `range` cases on `s0` (no draws), each → -1: one u32 field
/// set to a value outside the contract, on an otherwise valid signature.
fn range_cases(pk: &[u8], s0: &Signed) -> Vec<LmsCase> {
    let (m0, sig0) = (&s0.msg, &s0.sig);
    let sig_with = |at: usize, v: u32| {
        let mut s = sig0.clone();
        put_u32(&mut s, at, v);
        LmsCase::invalid("range", "", pk, m0, &s)
    };
    let pk_with = |at: usize, v: u32| {
        let mut p = pk.to_vec();
        put_u32(&mut p, at, v);
        LmsCase::invalid("range", "", &p, m0, sig0)
    };
    [
        // q = 2^h, the first leaf the tree does not have; and the largest u32.
        ("q_ge_2h", sig_with(sig_off::Q, 1024)),
        ("q_max", sig_with(sig_off::Q, u32::MAX)),
        // Defined by RFC 8554 but not this parameter set, then unassigned.
        ("sig_ots_w8", sig_with(sig_off::OTS, 4)),
        ("sig_ots_unassigned", sig_with(sig_off::OTS, UNASSIGNED)),
        ("sig_lms_h15", sig_with(sig_off::LMS, 7)),
        ("sig_lms_unassigned", sig_with(sig_off::LMS, UNASSIGNED)),
        ("pk_ots_w8", pk_with(pk_off::OTS, 4)),
        ("pk_ots_unassigned", pk_with(pk_off::OTS, UNASSIGNED)),
        ("pk_lms_h5", pk_with(pk_off::LMS, 5)),
        ("pk_lms_unassigned", pk_with(pk_off::LMS, UNASSIGNED)),
        // HSS levels: the key says L = 2, or the signature says Nspk = 1.
        ("pk_L_2", pk_with(pk_off::L, 2)),
        ("sig_Nspk_1", sig_with(sig_off::NSPK, 1)),
    ]
    .into_iter()
    .map(|(what, c)| LmsCase {
        what: what.into(),
        ..c
    })
    .collect()
}

/// The eight `shape` cases on `s0`: a signature or key of the wrong length,
/// each → -1 or an evaluation error. `extra` is the seed-drawn byte
/// appended in `pk_extended_byte`.
///
/// `sig_extended` expects -1 or an error as RFC 8554 requires (a signature
/// of the wrong length is invalid), and the independent reference and the
/// baseline both reject it. hbs-lms, the generator library, is laxer here
/// (it ignores trailing bytes and accepts it): it is not the oracle.
fn shape_cases(pk: &[u8], s0: &Signed, extra: u8) -> Vec<LmsCase> {
    let (m0, sig0) = (&s0.msg, &s0.sig);
    let sig_ext = [sig0.as_slice(), &[0]].concat();
    let pk_zero = [pk, &[0]].concat();
    let pk_byte = [pk, &[extra]].concat();
    [
        ("sig_truncated", pk, &sig0[..SIG_LEN - 1]),
        ("sig_extended", pk, sig_ext.as_slice()),
        ("sig_empty", pk, &[][..]),
        ("pk_truncated", &pk[..PK_LEN - 1], sig0.as_slice()),
        ("pk_extended_zero", pk_zero.as_slice(), sig0.as_slice()),
        ("pk_extended_byte", pk_byte.as_slice(), sig0.as_slice()),
        ("pk_empty", &[][..], sig0.as_slice()),
        ("pk_prefix4", &pk[..4], sig0.as_slice()),
    ]
    .into_iter()
    .map(|(what, p, s)| LmsCase::invalid_or_error("shape", what, p, m0, s))
    .collect()
}

/// The verify cases as byte strings. The stream is drawn in this order,
/// which is also the order of the classes:
/// 1. `Key::generate(&mut rng)`, then `shuffled_leaves(&mut rng)` without
///    {0, 1, 1022, 1023}. `salted`: case i signs `message(&mut rng, i)` at
///    the i-th remaining leaf → q (16 cases).
/// 2. `index`: leaves 0, 1, 1022, 1023 and the next remaining leaf, each
///    signing `message(&mut rng, 16 + k)` under the same key → q (5 cases).
/// 3. `header` (on `salted[0]`): for each u32 header field (signature Nspk,
///    q, LM-OTS type, LMS type; key L, LMS type, LM-OTS type), each of its
///    three high bytes, most significant first, set to `nonzero` (for q's
///    byte 2, to `4 + rng.next_u32() % 252`, so that q ≥ 1024) → -1
///    (21 cases). Every byte of every header is thus covered: the low byte
///    by `range` below, the high bytes here.
/// 4. `range` (no draws): q = 1024 and q = 2^32 − 1; typecodes RFC 8554
///    defines but this contract excludes (signature W8 and H15, key W8 and
///    H5) and unassigned ones (0xFF) on each side; key L = 2; signature
///    Nspk = 1 → -1 (12 cases).
/// 5. `shape`: the signature truncated by one byte, extended by a zero
///    byte, empty; the key truncated by one byte, extended by a zero byte,
///    extended by `nonzero`, empty, its first 4 bytes only → -1 or an
///    evaluation error (8 cases).
/// 6. `mutation` (on `salted[0]`): per region, in order, a byte (`pick`)
///    then a mask (`bit`); the byte is xored with the mask → -1 (87 cases).
///    The regions cover every field of the signature, the message and every
///    field of the key but its root (the traps cover the root).
/// 7. `trap` (on `salted[0]`'s key): `root0..31` (pk[28+i]), then `I0..15`
///    (pk[12+i]), each xored with `nonzero` → -1 (48 cases).
///
/// No two cases of one seed are identical (Ruling B23). Classes 1–5 cannot
/// coincide: they change different bytes or lengths, or set a byte to a
/// value the others cannot have. A mutation or trap equal to any earlier
/// case (for example a mutation of a header high byte that equals a
/// `header` case) redraws its random choice from the same stream until it
/// differs. Where no collision happens no extra draw is made.
pub fn verify_lms(seed: u64) -> Vec<LmsCase> {
    verify_lms_traced(seed).0
}

/// [`verify_lms`], and the mutations and traps that had to redraw (by
/// class and region), for the tests.
pub fn verify_lms_traced(seed: u64) -> (Vec<LmsCase>, Vec<String>) {
    let mut out = Vec::with_capacity(197);
    let mut redrawn = Vec::new();
    let mut rng = ChaCha20Rng::seed_from_u64(seed ^ VERIFY_SALT);

    // 1. salted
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

    // 2. index
    let next = leaves[16];
    for (k, q) in EDGE_LEAVES.into_iter().chain([next]).enumerate() {
        let msg = lms::message(&mut rng, 16 + k);
        let sig = key.sign_at(q, &msg);
        out.push(LmsCase::valid("index", &pk, &Signed { q, msg, sig }));
    }

    // 3. header
    let s0 = &salted[0];
    for (name, part, off) in HEADERS {
        for b in 0..3 {
            // q < 1024 may already have a non-zero byte 2 (its bits 8 and 9):
            // there the drawn value is at least 4, so q becomes at least 1024
            // and the byte always changes. Every other high byte is 0 in a
            // valid key and signature.
            let v = if name == "sig_q" && b == 2 {
                4 + (rng.next_u32() % 252) as u8
            } else {
                nonzero(&mut rng)
            };
            let (p, m, s) = changed(&pk, &s0.msg, &s0.sig, part, off + b, |_| v);
            let what = format!("{name} byte {b} = {v:#04x}");
            out.push(LmsCase::invalid("header", what, &p, &m, &s));
        }
    }

    // 4. range
    out.extend(range_cases(&pk, s0));

    // 5. shape
    let extra = nonzero(&mut rng);
    out.extend(shape_cases(&pk, s0, extra));

    let mut taken: HashSet<(Vec<u8>, Vec<u8>, Vec<u8>)> = HashSet::new();
    for c in &out {
        assert!(
            taken.insert(c.args()),
            "{} {} repeats a case",
            c.class,
            c.what
        );
    }
    let mut fresh = |c: &LmsCase| taken.insert(c.args());

    // 6. mutation
    for (name, part, start, len) in mutation_regions() {
        let mut tries = 0;
        let case = (0..MAX_REDRAWS)
            .map(|_| {
                tries += 1;
                let at = pick(&mut rng, start, len);
                let mask = bit(&mut rng);
                let (p, m, s) = changed(&pk, &s0.msg, &s0.sig, part, at, |x| x ^ mask);
                let what = format!("{name} byte {} ^ {mask:#04x}", at - start);
                LmsCase::invalid("mutation", what, &p, &m, &s)
            })
            .find(&mut fresh)
            .expect("a mutation that differs from every earlier case");
        if tries > 1 {
            redrawn.push(format!("mutation {name}"));
        }
        out.push(case);
    }

    // 7. trap
    for (prefix, start, len) in [("root", pk_off::T1, 32), ("I", pk_off::I, 16)] {
        for i in 0..len {
            let mut tries = 0;
            let case = (0..MAX_REDRAWS)
                .map(|_| {
                    tries += 1;
                    let mask = nonzero(&mut rng);
                    let (p, m, s) =
                        changed(&pk, &s0.msg, &s0.sig, Part::Pk, start + i, |x| x ^ mask);
                    let what = format!("{prefix}{i} ^ {mask:#04x}");
                    LmsCase::invalid("trap", what, &p, &m, &s)
                })
                .find(&mut fresh)
                .expect("a trap that differs from every earlier case");
            if tries > 1 {
                redrawn.push(format!("trap {prefix}{i}"));
            }
            out.push(case);
        }
    }

    assert_eq!(out.len(), CLASSES.iter().map(|(_, n)| n).sum::<usize>());
    (out, redrawn)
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

/// Class order and counts: salted 16, index 5, header 21, range 12, shape 8,
/// mutation 87, trap 48 (197). RNG: ChaCha20Rng::seed_from_u64(seed ^
/// 0x5645_5249_4659), drawn as [`verify_lms`] says.
pub fn verify_cases(seed: u64) -> Vec<Case> {
    verify_lms(seed).iter().map(LmsCase::to_case).collect()
}

/// spike_cases(seed, 64) as cases of class "workload", args [B pk, B msg, B sig], expect Int(q).
pub fn workload(seed: u64) -> Vec<Case> {
    workload_lms(seed).iter().map(LmsCase::to_case).collect()
}
