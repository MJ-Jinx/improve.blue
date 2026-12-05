//! The aiken-lms adapter (`harness::iface`): the baseline is the spike's
//! program; the seven verify classes are built as the contract says; the
//! baseline passes them and costs what the spike measured; every
//! expectation agrees with the independent Python reference; every
//! rejection case is really a rejection; and every wrong verifier in the
//! mutant suite (`crosscheck/lms_mutants.py`) fails at least one case on
//! every seed tried.

use harness::iface::{self, LmsCase, CLASSES};
use harness::lms::{pk_off, rfc_vectors, sig_off};
use harness::{bench, check_expect, verify, Expect};
use hbs_lms::Sha256_256;
use num_bigint::BigInt;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use uplc_kit::costs::mainnet;
use uplc_kit::data;
use uplc_kit::eval::{evaluate_cases, Outcome};
use uplc_kit::program::read_program;

const BASE: &[u8] = include_bytes!("../../../baseline/program.flat.hex");
const REFERENCE: &[u8] = include_bytes!("../../../reference/program.flat.hex");
const CASES: &str = env!("CARGO_BIN_EXE_cases");

/// Where each class starts in a verify set (217 cases).
const SALTED: usize = 0;
const INDEX: usize = 16;
const HEADER: usize = 23;
const RANGE: usize = 44;
const SHAPE: usize = 74;
const MUTATION: usize = 82;
const TRAP: usize = 169;
const N: usize = 217;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(text: &[u8]) -> Vec<u8> {
    let s: String = String::from_utf8(text.to_vec())
        .unwrap()
        .split_whitespace()
        .collect();
    hex::decode(s).unwrap()
}

fn class_counts(classes: impl IntoIterator<Item = &'static str>) -> Vec<(&'static str, usize)> {
    let mut counts: Vec<(&str, usize)> = Vec::new();
    for c in classes {
        match counts.iter_mut().find(|(k, _)| *k == c) {
            Some((_, n)) => *n += 1,
            None => counts.push((c, 1)),
        }
    }
    counts
}

fn q_of(c: &LmsCase) -> i64 {
    match &c.expect {
        Expect::Int(n) => i64::try_from(n).unwrap(),
        e => panic!("{} {}: not an Int: {e:?}", c.class, c.what),
    }
}

fn names(cs: &[LmsCase], class: &str) -> Vec<String> {
    cs.iter()
        .filter(|c| c.class == class)
        .map(|c| c.what.clone())
        .collect()
}

#[test]
fn baseline_is_the_spike_program() {
    let flat = unhex(BASE);
    assert_eq!(flat.len(), 1852);
    assert_eq!(
        hex(&Sha256::digest(&flat)),
        "631cbb95d7c36e95dbb86f6f70781db1e6f511043cd7286dfdd99124f5e02192"
    );
    assert_eq!(REFERENCE, BASE, "reference/ and baseline/ differ");
    // Lowercase hex, 80 columns, a final newline.
    let text = std::str::from_utf8(BASE).unwrap();
    assert!(text.ends_with('\n') && !text.ends_with("\n\n"));
    let lines: Vec<&str> = text.lines().collect();
    assert!(lines[..lines.len() - 1].iter().all(|l| l.len() == 80));
    assert!(lines.iter().all(|l| l
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))));
}

#[test]
fn verify_cases_have_seven_classes_in_order() {
    let one = iface::verify_cases(1);
    let counts = [
        ("salted", 16),
        ("index", 7),
        ("header", 21),
        ("range", 30),
        ("shape", 8),
        ("mutation", 87),
        ("trap", 48),
    ];
    assert_eq!(class_counts(one.iter().map(|c| c.class)), counts);
    assert_eq!(CLASSES, counts);
    assert_eq!(one.len(), N);
    let starts = [SALTED, INDEX, HEADER, RANGE, SHAPE, MUTATION, TRAP];
    for ((class, _), start) in counts.iter().zip(starts) {
        assert_eq!(one[start].class, *class);
        assert!(start == 0 || one[start - 1].class != *class);
    }
    assert_eq!(one, iface::verify_cases(1), "not a function of the seed");
    let salted_qs = |seed| -> Vec<i64> {
        iface::verify_lms(seed)
            .iter()
            .filter(|c| c.class == "salted")
            .map(q_of)
            .collect()
    };
    let (q1, q2) = (salted_qs(1), salted_qs(2));
    assert_ne!(q1, q2);
    let minus_one = Expect::Int(BigInt::from(-1));
    let or_error = Expect::IntOrError(BigInt::from(-1));
    for c in &one {
        match c.class {
            "salted" | "index" => assert!(matches!(&c.expect, Expect::Int(q) if *q >= 0.into())),
            "shape" => assert_eq!(c.expect, or_error),
            _ => assert_eq!(c.expect, minus_one),
        }
    }
    let lms = iface::verify_lms(1);
    let index: Vec<i64> = lms
        .iter()
        .filter(|c| c.class == "index")
        .map(q_of)
        .collect();
    assert_eq!(index[..4], [0, 1, 1022, 1023]);
    let leaves: HashSet<i64> = q1.iter().chain(&index).copied().collect();
    assert_eq!(leaves.len(), 23);
    // The two fixed messages (Ruling B25): empty, and 4,096 bytes i mod 251.
    let fixed: Vec<&LmsCase> = lms.iter().filter(|c| c.class == "index").skip(5).collect();
    assert_eq!(fixed[0].msg, b"");
    assert_eq!(
        fixed[1].msg,
        (0..4096).map(|i| (i % 251) as u8).collect::<Vec<u8>>()
    );
    assert!(q1.iter().all(|q| ![0, 1, 1022, 1023].contains(q)));
    assert_eq!(
        names(&lms, "range"),
        [
            "q_ge_2h",
            "q_max",
            "sig_ots_w8",
            "sig_ots_unassigned",
            "sig_lms_h15",
            "sig_lms_unassigned",
            "pk_ots_w8",
            "pk_ots_unassigned",
            "pk_lms_h5",
            "pk_lms_unassigned",
            "pk_L_2",
            "sig_Nspk_1",
            "both_ots_w8",
            "both_lms_h5",
            "both_lms_h15",
            "L2_Nspk1",
            "both_ots_unassigned",
            "both_lms_unassigned",
            "both_ots_0",
            "both_lms_0",
            "both_ots_shake_w4",
            "both_lms_shake_h10",
            "both_ots_high_3",
            "both_lms_high_6",
            "both_ots_0xc5fae18c",
            "both_ots_0xcd4b1c3e",
            "both_lms_0x12a85ea8",
            "both_lms_0xe43ed629",
            "L3_Nspk2",
            "L6_Nspk5"
        ]
    );
    assert_eq!(
        names(&lms, "shape"),
        [
            "sig_truncated",
            "sig_extended",
            "sig_empty",
            "pk_truncated",
            "pk_extended_zero",
            "pk_extended_byte",
            "pk_empty",
            "pk_prefix4"
        ]
    );
    let shapes: Vec<(usize, usize)> = lms[SHAPE..MUTATION]
        .iter()
        .map(|c| (c.pk.len(), c.sig.len()))
        .collect();
    assert_eq!(
        shapes,
        [
            (60, 2511),
            (60, 2513),
            (60, 0),
            (59, 2512),
            (61, 2512),
            (61, 2512),
            (0, 2512),
            (4, 2512)
        ]
    );
}

/// The header class sets each of the three high bytes of each of the seven
/// u32 header fields, one byte per case, on salted[0]; q's third byte is
/// set so that q is at least 1024.
#[test]
fn the_header_class_covers_every_high_byte() {
    for seed in [1, 2, 3] {
        let cs = iface::verify_lms(seed);
        let s0 = &cs[SALTED];
        let fields = [
            (false, sig_off::NSPK),
            (false, sig_off::Q),
            (false, sig_off::OTS),
            (false, sig_off::LMS),
            (true, pk_off::L),
            (true, pk_off::LMS),
            (true, pk_off::OTS),
        ];
        let mut k = HEADER;
        for (in_pk, off) in fields {
            for b in 0..3 {
                let c = &cs[k];
                let (got, base) = if in_pk {
                    (&c.pk, &s0.pk)
                } else {
                    (&c.sig, &s0.sig)
                };
                assert_eq!(c.msg, s0.msg);
                let diff: Vec<usize> = (0..base.len()).filter(|&i| got[i] != base[i]).collect();
                assert_eq!(diff, [off + b], "seed {seed} {}", c.what);
                assert_ne!(got[off + b], 0);
                if in_pk {
                    assert_eq!(c.sig, s0.sig);
                } else {
                    assert_eq!(c.pk, s0.pk);
                }
                if !in_pk && off == sig_off::Q && b == 2 {
                    let q = u32::from_be_bytes(c.sig[4..8].try_into().unwrap());
                    assert!(q >= 1024, "seed {seed}: q = {q}");
                }
                k += 1;
            }
        }
        assert_eq!(k, RANGE);
    }
}

/// A case's three arguments.
type Args<'a> = (&'a [u8], &'a [u8], &'a [u8]);

/// Pairs of identical cases (by label): there must be none (Ruling B23).
fn duplicates(cs: &[LmsCase]) -> Vec<(String, String)> {
    let kit: Vec<_> = cs.iter().map(LmsCase::to_case).collect();
    let labels = harness::labels(&kit);
    let mut first: HashMap<Args, usize> = HashMap::new();
    let mut pairs = Vec::new();
    for (j, c) in cs.iter().enumerate() {
        let key = (c.pk.as_slice(), c.msg.as_slice(), c.sig.as_slice());
        if let Some(&i) = first.get(&key) {
            pairs.push((labels[i].clone(), labels[j].clone()));
        } else {
            first.insert(key, j);
        }
    }
    pairs
}

/// The seeds of 1..=256 on which a mutation or trap redraws (the ignored
/// sweep below asserts this list).
const REDRAWING: [u64; 22] = [
    4, 6, 28, 30, 39, 50, 60, 73, 76, 89, 91, 104, 105, 115, 136, 146, 169, 197, 234, 242, 243, 251,
];

/// Seeds of `REDRAWING`, one of each kind, with what redraws: the redraw
/// rule is exercised on every run.
const REDRAW_SEEDS: [(u64, &[&str]); 5] = [
    (4, &["mutation pk_lms_type"]),
    (6, &["mutation lms_type"]),
    (30, &["mutation Nspk"]),
    (104, &["mutation pk_ots_type"]),
    (115, &["mutation Nspk", "trap I1"]),
];

/// No two cases of a seed share their arguments, on seeds where a mutation
/// or trap had to redraw and on 1, 7 and 1000, where none does.
#[test]
fn no_repeated_case_and_the_redraws_happen() {
    for (seed, want) in REDRAW_SEEDS {
        let (cs, redrawn) = iface::verify_lms_traced(seed);
        assert_eq!(redrawn, want, "seed {seed}");
        assert_eq!(duplicates(&cs), [], "seed {seed}");
    }
    for seed in [1, 7, 1000] {
        let (cs, redrawn) = iface::verify_lms_traced(seed);
        assert_eq!(redrawn, Vec::<String>::new(), "seed {seed}");
        assert_eq!(duplicates(&cs), [], "seed {seed}");
    }
}

/// A seed, what redraws on it and its repeated cases.
type Sweep = (u64, Vec<String>, Vec<(String, String)>);

/// Seeds 1..=256: no repeated case, and the seeds that redraw are exactly
/// `REDRAWING` (each printed with what redraws). Slow (about 4 s of key
/// generation per seed, on every core): run with
/// `cargo test --test lms_iface -- --ignored --nocapture`.
#[test]
#[ignore]
fn no_repeated_case_over_256_seeds() {
    let threads = std::thread::available_parallelism().map_or(4, |n| n.get()) as u64;
    let mut found: Vec<Sweep> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..threads)
            .map(|t| {
                scope.spawn(move || {
                    (1..=256u64)
                        .filter(|s| s % threads == t)
                        .map(|s| {
                            let (cs, redrawn) = iface::verify_lms_traced(s);
                            (s, redrawn, duplicates(&cs))
                        })
                        .filter(|(_, r, d)| !r.is_empty() || !d.is_empty())
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        handles
            .into_iter()
            .flat_map(|h| h.join().unwrap())
            .collect()
    });
    found.sort();
    for (s, r, _) in &found {
        println!("seed {s} redraws {r:?}");
    }
    assert!(found.iter().all(|(_, _, d)| d.is_empty()), "{found:?}");
    let seeds: Vec<u64> = found.iter().map(|(s, _, _)| *s).collect();
    assert_eq!(seeds, REDRAWING);
}

/// The cases Ruling B25 appended (`index.5`, `index.6`, `range.12..15`).
fn appended_b25(label: &str) -> bool {
    [
        "index[5]",
        "index[6]",
        "range[12]",
        "range[13]",
        "range[14]",
        "range[15]",
    ]
    .contains(&label)
}

/// The cases Ruling B27 appended (`range.16..29`).
fn appended_b27(label: &str) -> bool {
    (16..30).any(|i| label == format!("range[{i}]"))
}

/// sha256 over a seed's verify cases, in order (all of them, or only those
/// for which `keep(label)` holds): for each case, its raw public key,
/// message and signature bytes (not their Data encoding), each as u32 BE
/// length || bytes, then its expectation as text (`q`, `-1` or `-1|error`)
/// and a newline.
fn case_set_sha256(seed: u64, keep: impl Fn(&str) -> bool) -> String {
    let cs = iface::verify_lms(seed);
    let labels = harness::labels(&cs.iter().map(LmsCase::to_case).collect::<Vec<_>>());
    let mut h = Sha256::new();
    for (c, label) in cs.iter().zip(&labels) {
        if !keep(label) {
            continue;
        }
        for b in [&c.pk, &c.msg, &c.sig] {
            h.update((b.len() as u32).to_be_bytes());
            h.update(b);
        }
        let e = match &c.expect {
            Expect::Int(n) => n.to_string(),
            Expect::IntOrError(n) => format!("{n}|error"),
            e => panic!("{e:?}"),
        };
        h.update(format!("{e}\n"));
    }
    hex(&h.finalize())
}

/// Regression pins of the whole construction (computed by this generator;
/// see `case_set_sha256` for the bytes covered).
const PINS: [(u64, &str); 3] = [
    (
        1,
        "d7021ee6ce3336410e1b131f401b964d888a1cb1c39516501ab12178e53a2989",
    ),
    (
        7,
        "425bf78164a1aa545722e08862eee7d08abca01711fc4eb5dddd9f0ffd279b8b",
    ),
    (
        1000,
        "5b074bacde58200fa2e705c6ffd7923b4ddfeda467d3f5a70ec0f7c7d9fb7a84",
    ),
];

/// The same digest over every case but those Ruling B27 appended: the pins
/// of the 203-case set before B27 (commit 02bb6ea).
const PINS_BEFORE_B27: [(u64, &str); 3] = [
    (
        1,
        "84d2fab938593f6f824d3807f15da6dd401d34ab4dc12b2b64af4ef6b700dbc7",
    ),
    (
        7,
        "6c1d4eb71ebddf2a7bb9c5bcc49224ee2ccc457c5f3dc3bd6cbe3f676504c254",
    ),
    (
        1000,
        "873922159f54af6d4627958e406d2288fb3c3b8ec399eca9ebd1d9d43d0c033d",
    ),
];

/// The same digest over every case but those Rulings B25 and B27 appended:
/// the pins of the 197-case set before B25 (commit 04f666f). Every earlier
/// case keeps its label and its (pk, msg, sig, expect) bytes.
const PINS_BEFORE_B25: [(u64, &str); 3] = [
    (
        1,
        "ecd212dcfb5e651692e69f991e93b9639d7d89ff3253fb43beeff84e6faf20a7",
    ),
    (
        7,
        "040fd06053355e69d297d960e991a89f43ce45939779832c59f5a9fd6be70a9c",
    ),
    (
        1000,
        "e081820fc4ca48a97bdfba402e9b6bf632190bbd7ee831f767811702c4d4c0cb",
    ),
];

#[test]
fn the_case_sets_of_seeds_1_7_1000_are_pinned() {
    for (seed, want) in PINS {
        assert_eq!(case_set_sha256(seed, |_| true), want, "seed {seed}");
    }
    for (seed, want) in PINS_BEFORE_B27 {
        assert_eq!(
            case_set_sha256(seed, |l| !appended_b27(l)),
            want,
            "seed {seed}: a case before B27 changed"
        );
    }
    for (seed, want) in PINS_BEFORE_B25 {
        assert_eq!(
            case_set_sha256(seed, |l| !appended_b25(l) && !appended_b27(l)),
            want,
            "seed {seed}: a case before B25 changed"
        );
    }
}

thread_local! {
    /// Set only while `hbs_lms_accepts` runs hbs-lms's `verify` on this thread.
    static EXPECTING_HBS_PANIC: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Panics hbs-lms's `verify` raises on malformed input (its parser unwraps)
/// are caught by `hbs_lms_accepts` and counted as rejections. The hook keeps
/// exactly those off the test output: a panic from inside hbs-lms while
/// this thread is in that call. Any other panic, including one from hbs-lms
/// elsewhere (key generation, `sign_at`), is printed as usual.
fn quiet_expected_hbs_lms_panics() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let default = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            let in_hbs = info
                .location()
                .is_some_and(|l| l.file().contains("hbs-lms"));
            if !(in_hbs && EXPECTING_HBS_PANIC.with(|e| e.get())) {
                default(info);
            }
        }));
    });
}

fn hbs_lms_accepts(c: &LmsCase) -> bool {
    quiet_expected_hbs_lms_panics();
    EXPECTING_HBS_PANIC.with(|e| e.set(true));
    let r =
        std::panic::catch_unwind(|| hbs_lms::verify::<Sha256_256>(&c.msg, &c.sig, &c.pk).is_ok());
    EXPECTING_HBS_PANIC.with(|e| e.set(false));
    r.unwrap_or(false)
}

/// Rejection cases hbs-lms 0.2.0-alpha.1 accepts: it ignores bytes after a
/// complete signature or key. RFC 8554, the Python reference and the
/// baseline reject them; hbs-lms builds cases and is not the oracle.
const HBS_LMS_LAX: [&str; 3] = ["sig_extended", "pk_extended_zero", "pk_extended_byte"];

/// Every mutation is one bit of salted[0] (pk, msg or sig), every trap one
/// byte of its pk. Every valid case verifies under hbs-lms, and every
/// rejection case does not, but for hbs-lms's known laxness.
#[test]
fn every_case_is_what_its_class_says() {
    for seed in [1, 2, 3] {
        let cs = iface::verify_lms(seed);
        let s0 = cs[SALTED].clone();
        let mut lax = Vec::new();
        for c in &cs {
            let id = format!("seed {seed} {} {}", c.class, c.what);
            let hbs = hbs_lms_accepts(c);
            match c.class {
                "salted" | "index" => {
                    assert!(hbs, "{id}: hbs-lms rejects a valid case");
                    let q = u32::from_be_bytes(c.sig[4..8].try_into().unwrap());
                    assert_eq!(i64::from(q), q_of(c), "{id}");
                }
                _ if hbs => lax.push(c.what.clone()),
                _ => {}
            }
            let bits = |a: &[u8], b: &[u8]| -> u32 {
                a.iter().zip(b).map(|(x, y)| (x ^ y).count_ones()).sum()
            };
            let bytes = |a: &[u8], b: &[u8]| a.iter().zip(b).filter(|(x, y)| x != y).count();
            match c.class {
                "mutation" => {
                    let changed =
                        bits(&c.pk, &s0.pk) + bits(&c.msg, &s0.msg) + bits(&c.sig, &s0.sig);
                    assert_eq!(changed, 1, "{id}");
                }
                "trap" => {
                    assert_eq!((&c.msg, &c.sig), (&s0.msg, &s0.sig), "{id}");
                    assert_eq!(bytes(&c.pk, &s0.pk), 1, "{id}");
                }
                _ => {}
            }
        }
        assert_eq!(lax, HBS_LMS_LAX, "seed {seed}");
        // The agreed cases (Ruling B27): both sides carry the same code, and
        // the drawn codes avoid the contract's, the RFC's other SHA-256 ones
        // and the fixed ones, and differ from each other.
        let agreed = &cs[RANGE + 16..RANGE + 30];
        let be = |b: &[u8], at: usize| u32::from_be_bytes(b[at..at + 4].try_into().unwrap());
        let ots: Vec<u32> = agreed[..12]
            .iter()
            .filter(|c| c.pk[8..12] != s0.pk[8..12])
            .map(|c| {
                assert_eq!(be(&c.pk, 8), be(&c.sig, 8));
                be(&c.pk, 8)
            })
            .collect();
        let lms: Vec<u32> = agreed[..12]
            .iter()
            .filter(|c| c.pk[4..8] != s0.pk[4..8])
            .map(|c| {
                assert_eq!(be(&c.pk, 4), be(&c.sig, 2188));
                be(&c.pk, 4)
            })
            .collect();
        assert_eq!(ots[..4], [0xFF, 0, 0x0B, 0x0100_0003]);
        assert_eq!(lms[..4], [0xFF, 0, 0x10, 0x0100_0006]);
        assert_eq!((ots.len(), lms.len()), (6, 6));
        for (codes, other) in [(&ots, &[1u32, 2, 3, 4][..]), (&lms, &[5, 6, 7, 8, 9])] {
            let drawn = &codes[4..];
            assert!(drawn[0] != drawn[1], "seed {seed}");
            assert!(
                drawn
                    .iter()
                    .all(|v| !other.contains(v) && !codes[..4].contains(v)),
                "seed {seed}: {drawn:?}"
            );
        }
        for (c, l) in agreed[12..].iter().zip([Some(3), None]) {
            let (big_l, nspk) = (be(&c.pk, 0), be(&c.sig, 0));
            assert_eq!(nspk + 1, big_l, "seed {seed}");
            assert!(l.map_or((4..=8).contains(&big_l), |l| big_l == l));
        }
        // The mutations reach every field of the key but the root (the
        // traps cover the root): L, both typecodes and I.
        let pk_regions: Vec<&str> = cs[MUTATION..TRAP]
            .iter()
            .filter(|c| c.pk != s0.pk)
            .map(|c| c.what.split(' ').next().unwrap())
            .collect();
        assert_eq!(
            pk_regions,
            ["pk_L", "pk_lms_type", "pk_ots_type", "I_in_pk"]
        );
    }
}

fn run_cases(args: &[&str]) -> Value {
    let out = Command::new(CASES).args(args).output().unwrap();
    assert!(out.status.success(), "cases {args:?}: {:?}", out);
    let text = String::from_utf8(out.stdout).unwrap();
    assert_eq!(text.lines().count(), 1, "{text}");
    serde_json::from_str(&text).unwrap()
}

#[test]
fn cases_bin_prints_the_kit_format() {
    let v = run_cases(&["--seed", "1", "--set", "verify"]);
    let cases = v["cases"].as_array().unwrap();
    assert_eq!(cases.len(), N);
    assert_eq!(cases[0]["id"], "salted.0");
    assert_eq!(cases[INDEX]["id"], "index.0");
    assert_eq!(cases[N - 1]["id"], "trap.47");
    let lms = iface::verify_lms(1);
    for (c, l) in cases.iter().zip(&lms) {
        assert_eq!(c.as_object().unwrap().len(), 2, "{c}");
        let args = c["args"].as_array().unwrap();
        assert_eq!(args.len(), 3);
        for (a, b) in args.iter().zip([&l.pk, &l.msg, &l.sig]) {
            assert_eq!(a, &json!({"bytes": hex(b)}));
        }
    }
    let w = run_cases(&["--seed", "1", "--set", "workload"]);
    let w = w["cases"].as_array().unwrap();
    assert_eq!(w.len(), 64);
    assert_eq!(
        (&w[0]["id"], &w[63]["id"]),
        (&json!("workload.0"), &json!("workload.63"))
    );
    let raw = run_cases(&["--seed", "1", "--set", "verify", "--raw"]);
    let raw = raw["cases"].as_array().unwrap();
    assert_eq!(raw.len(), N);
    for (c, l) in raw.iter().zip(&lms) {
        let keys: Vec<&str> = c.as_object().unwrap().keys().map(|k| k.as_str()).collect();
        assert_eq!(keys, ["expect", "id", "msg", "pk", "sig"], "{c}");
        assert_eq!(c["pk"], hex(&l.pk));
        let want = match &l.expect {
            Expect::Int(n) => json!(i64::try_from(n).unwrap()),
            Expect::IntOrError(_) => json!("-1|error"),
            e => panic!("{e:?}"),
        };
        assert_eq!(c["expect"], want);
    }
    assert_eq!(raw[SHAPE]["expect"], "-1|error");
    assert_eq!(raw[SHAPE]["id"], "shape.0");
    // --classes keeps the named classes and their ids.
    let sub = run_cases(&["--seed", "1", "--set", "verify", "--classes", "index,shape"]);
    let ids: Vec<&str> = sub["cases"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids.len(), 15);
    assert_eq!(
        (ids[0], ids[6], ids[7], ids[14]),
        ("index.0", "index.6", "shape.0", "shape.7")
    );
    // `rfc` is not a class: the message lists the classes and the contract.
    let out = Command::new(CASES)
        .args(["--seed", "1", "--set", "verify", "--classes", "rfc"])
        .output()
        .unwrap();
    let err = String::from_utf8(out.stderr).unwrap();
    assert!(
        err.contains("this set has salted,index,header,range,shape,mutation,trap")
            && err.contains(iface::CONTRACT),
        "{err}"
    );
    // Errors: exit 2, nothing on stdout.
    for bad in [
        &["--seed", "1", "--set", "verify", "--classes", "rfc"][..],
        &["--seed", "1", "--set", "verify", "--classes", "salted,nope"],
        &["--seed", "1", "--set", "workload", "--classes", "salted"],
        &["--seed", "x", "--set", "verify"],
        &["--set", "verify"],
        &["--seed", "1", "--set", "other"],
    ] {
        let out = Command::new(CASES).args(bad).output().unwrap();
        assert_eq!(out.status.code(), Some(2), "{bad:?}");
        assert!(out.stdout.is_empty(), "{bad:?}");
    }
}

fn crosscheck(file: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../crosscheck")
        .join(file)
}

/// `python3 -I -B` (no bytecode written into the tree).
fn python() -> Command {
    let mut c = Command::new("python3");
    c.args(["-I", "-B"]).env("PYTHONDONTWRITEBYTECODE", "1");
    c
}

/// `cases --raw` piped into `python3 -I -B lms_ref.py --check -`.
fn python_check(args: &[&str]) -> (i32, Value) {
    let raw = Command::new(CASES)
        .args(args)
        .arg("--raw")
        .output()
        .unwrap();
    assert!(raw.status.success());
    let mut py = python()
        .arg(crosscheck("lms_ref.py"))
        .args(["--check", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("python3 runs");
    py.stdin.take().unwrap().write_all(&raw.stdout).unwrap();
    let out = py.wait_with_output().unwrap();
    let text = String::from_utf8(out.stdout).unwrap();
    (
        out.status.code().unwrap_or(-1),
        serde_json::from_str(text.trim()).unwrap_or_else(|e| panic!("{e}: {text}")),
    )
}

/// Every expectation, valid (q) and rejected (-1, or -1 or an error),
/// agrees with the independent Python implementation of RFC 8554, which
/// parses every case (none malformed).
#[test]
fn the_python_reference_agrees_with_every_case() {
    for seed in ["1", "2", "7"] {
        let (code, r) = python_check(&["--seed", seed, "--set", "verify"]);
        assert_eq!(
            (code, &r["ok"], &r["n"], &r["malformed"]),
            (0, &json!(true), &json!(N), &json!(0)),
            "seed {seed}: {r}"
        );
    }
    let (code, r) = python_check(&["--seed", "1000", "--set", "workload"]);
    assert_eq!(
        (code, &r["ok"], &r["n"], &r["malformed"]),
        (0, &json!(true), &json!(64), &json!(0)),
        "{r}"
    );
}

/// Every mutant `lms_mutants.py` runs (its `MUTANTS`), compared exactly.
const MUTANTS: [&str; 38] = [
    "skip_root",
    "root_prefix8",
    "root_but_last",
    "path_order_q0",
    "constant_q",
    "q_low2",
    "low_Nspk",
    "low_q",
    "low_sig_ots",
    "low_sig_lms",
    "low_L",
    "low_pk_lms",
    "low_pk_ots",
    "ignore_pk_ots",
    "ignore_pk_lms",
    "ignore_L",
    "ignore_Nspk",
    "ignore_sig_lms",
    "ignore_sig_ots",
    "ots_types_match",
    "lms_types_match",
    "nspk_plus_one_is_L",
    "agreed_unknown_code_defaults_to_contract",
    "agreed_code_blacklist",
    "nspk_plus_one_is_L_except_2",
    "trailing_sig",
    "truncated_path",
    "trailing_pk",
    "ignore_pk_len",
    "skip_last_chain",
    "skip_checksum",
    "skip_chain_33",
    "ignore_msg",
    "ignore_C",
    "ignore_I",
    "swap_level_5",
    "stop_early",
    "memorise",
];

/// Mutants that answer every input as the contract does, so no case can
/// catch them (they are not wrong verifiers), with the reason.
const NOT_WRONG: [(&str, &str); 1] = [(
    "truncated_path",
    "accepts a signature cut short in its path and climbs with the short or \
     missing nodes, but then the computed root cannot equal the key's root \
     (short of a SHA-256 second preimage), so it returns -1 exactly where \
     the contract does",
)];

/// The mutant suite: every wrong verifier in `lms_mutants.py` fails at
/// least one case on every seed 1..=8, and the unmutated model passes them
/// all. Prints, per mutant, the class that caught it first on each seed.
#[test]
fn every_shortcut_fails_a_case_on_every_seed() {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("lms-mutants");
    std::fs::create_dir_all(&dir).unwrap();
    let files: Vec<PathBuf> = (1..=8).map(|s| dir.join(format!("seed{s}.json"))).collect();
    let children: Vec<_> = files
        .iter()
        .enumerate()
        .map(|(i, f)| {
            let seed = (i + 1).to_string();
            Command::new(CASES)
                .args(["--seed", &seed, "--set", "verify", "--raw"])
                .stdout(std::fs::File::create(f).unwrap())
                .spawn()
                .unwrap()
        })
        .collect();
    for mut c in children {
        assert!(c.wait().unwrap().success());
    }
    let out = python()
        .arg(crosscheck("lms_mutants.py"))
        .args(&files)
        .output()
        .expect("python3 runs");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let r: Value = serde_json::from_slice(&out.stdout).unwrap();
    for f in &files {
        let key = f.to_str().unwrap();
        assert_eq!(r["model"][key], json!([]), "the model fails {key}");
    }
    let mutants = r["mutants"].as_object().unwrap();
    let names: Vec<&str> = mutants.keys().map(|k| k.as_str()).collect();
    let mut want = MUTANTS.to_vec();
    want.sort_unstable();
    assert_eq!(names, want, "the mutant list changed");
    let mut survivors = Vec::new();
    for (name, per) in mutants {
        let first: Vec<Option<&str>> = files
            .iter()
            .map(|f| per[f.to_str().unwrap()].as_str())
            .collect();
        if first.iter().all(Option::is_none) {
            survivors.push(name.as_str());
            continue;
        }
        let missed: Vec<usize> = (0..first.len()).filter(|&i| first[i].is_none()).collect();
        assert!(
            missed.is_empty(),
            "{name} survives seeds {missed:?} (0-based)"
        );
        let classes: Vec<&str> = first
            .iter()
            .map(|id| id.unwrap().split('.').next().unwrap())
            .collect();
        println!("mutant {name:<16} first caught by {}", classes.join(" "));
    }
    let not_wrong: Vec<&str> = NOT_WRONG.iter().map(|(n, _)| *n).collect();
    assert_eq!(survivors, not_wrong);
}

#[test]
fn the_baseline_passes_every_class() {
    for seed in [1, 2] {
        let v = verify(BASE, &iface::verify_cases(seed), &mainnet().unwrap());
        assert_eq!(
            v["detail"],
            "217 cases passed: salted 16, index 7, header 21, range 30, shape 8, mutation 87, trap 48",
            "{v}"
        );
    }
}

#[test]
fn workload_1000_reproduces_the_spike() {
    let m = &bench(BASE, BASE, &iface::workload(1000), &mainnet().unwrap()).unwrap()["metrics"];
    assert_eq!(m["fee_ratio"], 1.0);
    assert_eq!(m["script_bytes"], 1852);
    assert_eq!(m["fits_tx"], true);
    assert!(
        (m["cpu_mean"].as_f64().unwrap() - 3_383_128_596.0).abs() < 1.0,
        "{m}"
    );
    assert!(
        (m["mem_mean"].as_f64().unwrap() - 6_436_213.0).abs() < 1.0,
        "{m}"
    );
    assert_eq!(
        (m["cpu_max"].as_i64(), m["mem_max"].as_i64()),
        (Some(3_878_718_848), Some(6_993_123))
    );
}

/// The committed reference program is a general HSS verifier: on the
/// RFC 8554 Appendix F vectors (L = 2, H5/W8; outside the contract, and not
/// verify cases) it returns their leaf indices, at these costs. A fact
/// about this program, not a requirement on submissions.
#[test]
fn the_reference_program_is_a_general_hss_verifier() {
    let costs = mainnet().unwrap();
    let program = read_program(BASE, &costs).unwrap();
    let rfc: Vec<_> = rfc_vectors()
        .iter()
        .map(|r| vec![data::bytes(&r.pk), data::bytes(&r.msg), data::bytes(&r.sig)])
        .collect();
    let e = evaluate_cases(&program, None, &rfc, &costs, costs.eval_cap()).unwrap();
    let got: Vec<(Outcome, i64, i64)> = e
        .iter()
        .map(|e| (e.outcome.clone(), e.used.cpu, e.used.mem))
        .collect();
    // Within 2% of the spike's 35.7e9 / 43.6e6 and 21.8e9 / 28.9e6
    // (recorded in challenges/aiken-lms/README.md).
    assert_eq!(
        got,
        [
            (Outcome::Int(170.into()), 35_688_156_628, 43_590_653),
            (Outcome::Int(100.into()), 21_818_066_178, 28_901_710),
        ]
    );
}

// ---- what counts as "-1 or an error" ----

fn program(src: &str) -> String {
    let p = uplc::parser::program(src).unwrap().to_debruijn().unwrap();
    hex(&p.to_flat().unwrap())
}

/// The `shape` cases (IntOrError(-1)) accept an evaluation error with an
/// accepted code, and refuse running out of budget, an evaluator panic and
/// the evaluator's own `overflow`.
#[test]
fn the_error_cases_accept_only_genuine_evaluation_errors() {
    let c = mainnet().unwrap();
    let shape: Vec<_> = iface::verify_cases(1)[SHAPE..MUTATION].to_vec();
    assert!(shape
        .iter()
        .all(|t| t.expect == Expect::IntOrError(BigInt::from(-1))));
    let three = |body: &str| {
        program(&format!(
            "(program 1.1.0 (lam pk (lam msg (lam sig {body}))))"
        ))
    };
    let error = three("(error)");
    let v = verify(error.as_bytes(), &shape, &c);
    assert_eq!(v["ok"], true, "{v}");
    let minus_one = three("(con integer -1)");
    assert_eq!(verify(minus_one.as_bytes(), &shape, &c)["ok"], true);
    for (body, got) in [
        (
            "[[[(builtin sliceByteString) (con integer 18446744073709551616)] (con integer 1)] [(builtin unBData) sig]]",
            "an evaluator panic",
        ),
        (
            "[[(builtin constrData) (con integer -1)] (con (list data) [])]",
            "an error the judge does not accept (overflow)",
        ),
        ("[(lam x [x x]) (lam x [x x])]", "budget exceeded"),
        ("(con integer 0)", "0"),
    ] {
        let v = verify(three(body).as_bytes(), &shape, &c);
        assert_eq!(
            v["detail"],
            format!("shape[0]: expected -1 or an error, got {got}"),
            "{body}: {v}"
        );
        assert!(v.get("infra").is_none(), "{v}");
    }
    // A plain -1 case does not accept an error at all.
    let v = verify(
        error.as_bytes(),
        &iface::verify_cases(1)[MUTATION..MUTATION + 1],
        &c,
    );
    assert!(
        v["detail"]
            .as_str()
            .unwrap()
            .starts_with("mutation[0]: expected -1, got error (error-term"),
        "{v}"
    );
    assert!(check_expect(&Expect::Int(BigInt::from(-1)), &Outcome::Int((-1).into())).is_ok());
}

#[test]
fn the_limits_follow_the_number_of_cases() {
    let secs = |l: uplc_kit::watchdog::Limits| (l.case.as_secs_f64(), l.total.as_secs_f64());
    let v = harness::verify_limits(&iface::verify_cases(1));
    let b = harness::bench_phase_limits(&iface::workload(1));
    let near = |(c, t): (f64, f64), want: (f64, f64)| {
        assert!(c == want.0 && (t - want.1).abs() < 1e-9, "{c} {t}")
    };
    near(secs(v), (90.0, 233.6));
    near(secs(b), (90.0, 111.2));
    assert!(secs(v).1 < 3_600.0 && 2.0 * secs(b).1 < 3_600.0);
}

// ---- case ids (Ruling B23) ----

/// The kit's rule for a cases-file id (`uplc-judge`'s `valid_id`):
/// 1 to 64 characters from `A-Z a-z 0-9 . _ -`.
fn kit_id(id: &str) -> bool {
    (1..=64).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// This workspace's `uplc-judge`, in the profile this test was built with:
/// built by `cargo test` of the whole workspace (the kit's own tests use
/// it), else built here.
fn uplc_judge() -> PathBuf {
    let exe =
        Path::new(CASES).with_file_name(format!("uplc-judge{}", std::env::consts::EXE_SUFFIX));
    if !exe.exists() {
        let mut cargo = Command::new(env!("CARGO"));
        cargo.args(["build", "-p", "uplc-kit", "--bin", "uplc-judge"]);
        if !cfg!(debug_assertions) {
            cargo.arg("--release");
        }
        let status = cargo
            .current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/.."))
            .status()
            .expect("cargo runs");
        assert!(status.success(), "cargo build uplc-judge");
    }
    exe
}

#[test]
fn every_id_is_one_the_judge_accepts() {
    for seed in ["1", "7", "1000"] {
        for set in ["verify", "workload"] {
            for raw in [false, true] {
                let mut args = vec!["--seed", seed, "--set", set];
                if raw {
                    args.push("--raw");
                }
                let v = run_cases(&args);
                let ids: Vec<&str> = v["cases"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|c| c["id"].as_str().unwrap())
                    .collect();
                assert!(ids.iter().all(|id| kit_id(id)), "{args:?}: {ids:?}");
                let unique: HashSet<&str> = ids.iter().copied().collect();
                assert_eq!(unique.len(), ids.len(), "{args:?}");
            }
        }
    }
    // The kit's own parser takes the cases file as printed: `uplc-judge
    // eval` on the baseline with seed 1's verify cases. (`differential`
    // parses with the same function, but off Linux x86_64 it stops before
    // reading the cases: exit 3, "not run".)
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("lms-ids");
    std::fs::create_dir_all(&dir).unwrap();
    let cases = dir.join("cases.json");
    let program = dir.join("program.flat.hex");
    let out = Command::new(CASES)
        .args(["--seed", "1", "--set", "verify"])
        .output()
        .unwrap();
    assert!(out.status.success());
    std::fs::write(&cases, &out.stdout).unwrap();
    std::fs::write(&program, BASE).unwrap();
    let out = Command::new(uplc_judge())
        .arg("eval")
        .arg("--program")
        .arg(&program)
        .arg("--cases")
        .arg(&cases)
        .output()
        .unwrap();
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(out.status.code(), Some(0), "{v}");
    assert_eq!(v["summary"]["n"], N, "{}", v["summary"]);
    assert_eq!(v["summary"]["errors"], 0, "{}", v["summary"]);
    let ids: Vec<&str> = v["cases"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["id"].as_str().unwrap())
        .collect();
    assert_eq!(
        (ids[0], ids[INDEX], ids[N - 1]),
        ("salted.0", "index.0", "trap.47")
    );
}
