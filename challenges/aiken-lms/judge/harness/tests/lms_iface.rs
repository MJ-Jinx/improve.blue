//! The aiken-lms adapter (`harness::iface`): the baseline is the spike's
//! program, the six verify classes are built as the plan says, the baseline
//! passes them and costs what the spike measured, every expectation agrees
//! with the independent Python reference, and every rejection case is
//! really a rejection.

use harness::iface::{self, LmsCase, CLASSES};
use harness::{bench, check_expect, verify, Expect};
use hbs_lms::Sha256_256;
use num_bigint::BigInt;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use uplc_kit::costs::mainnet;
use uplc_kit::eval::{evaluate_cases, Outcome};
use uplc_kit::program::read_program;

const BASE: &[u8] = include_bytes!("../../../baseline/program.flat.hex");
const REFERENCE: &[u8] = include_bytes!("../../../reference/program.flat.hex");
const CASES: &str = env!("CARGO_BIN_EXE_cases");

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
fn verify_cases_have_six_classes_in_order() {
    let one = iface::verify_cases(1);
    assert_eq!(class_counts(one.iter().map(|c| c.class)), CLASSES);
    assert_eq!(
        class_counts(one.iter().map(|c| c.class)),
        [
            ("rfc", 2),
            ("salted", 16),
            ("mutation", 83),
            ("trap", 48),
            ("range", 9),
            ("index", 5)
        ]
    );
    assert_eq!(one.len(), 163);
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
            "mutation" | "trap" => assert_eq!(c.expect, minus_one),
            _ => {}
        }
    }
    let range: Vec<&Expect> = one
        .iter()
        .filter(|c| c.class == "range")
        .map(|c| &c.expect)
        .collect();
    assert_eq!(range[..6], [&minus_one; 6]);
    assert_eq!(range[6..], [&or_error; 3]);
    let lms = iface::verify_lms(1);
    let index: Vec<i64> = lms
        .iter()
        .filter(|c| c.class == "index")
        .map(q_of)
        .collect();
    assert_eq!(index[..4], [0, 1, 1022, 1023]);
    // The rfc class is the Appendix F vectors; salted and index leaves are distinct.
    let rfc: Vec<i64> = lms.iter().filter(|c| c.class == "rfc").map(q_of).collect();
    assert_eq!(rfc, [170, 100]);
    let leaves: HashSet<i64> = q1.iter().chain(&index).copied().collect();
    assert_eq!(leaves.len(), 21);
    assert!(q1.iter().all(|q| ![0, 1, 1022, 1023].contains(q)));
    let names: Vec<&str> = lms
        .iter()
        .filter(|c| c.class == "range")
        .map(|c| c.what.as_str())
        .collect();
    assert_eq!(
        names,
        [
            "q_ge_2h",
            "unknown_ots",
            "unknown_lms",
            "lms_type_mismatch_key",
            "L_mismatch",
            "Nspk_mismatch",
            "truncated",
            "extended",
            "empty_sig"
        ]
    );
}

/// Pairs of identical cases (by label). The construction allows exactly two
/// kinds, by chance: the `lms_type` mutation flips bit 0 of the typecode's
/// last byte (6 -> 7), which is `range`'s `unknown_lms` (probability 1/32
/// per seed), and the `I_in_pk` mutation's byte and bit equal a `trap` I
/// byte's mask (1/255). Both cases of a pair expect -1, so a duplicate is
/// redundant, never wrong; see the Task 4 report.
fn duplicates(cs: &[LmsCase]) -> Vec<(String, String)> {
    let kit: Vec<_> = cs.iter().map(LmsCase::to_case).collect();
    let labels = harness::labels(&kit);
    let mut pairs = Vec::new();
    for i in 0..cs.len() {
        for j in i + 1..cs.len() {
            let (a, b) = (&cs[i], &cs[j]);
            if (&a.pk, &a.msg, &a.sig) == (&b.pk, &b.msg, &b.sig) {
                pairs.push((labels[i].clone(), labels[j].clone()));
            }
        }
    }
    pairs
}

/// Seeds 1, 2, 3: seed 2 draws the lms_type collision.
const DUPLICATES: [&[(&str, &str)]; 3] = [&[], &[("mutation[70]", "range[2]")], &[]];

fn as_strs(v: &[(String, String)]) -> Vec<(&str, &str)> {
    v.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect()
}

/// What a rejection case changed: every mutation is one bit of salted[0]
/// (pk, msg or sig), every trap one byte of its pk; the range cases are
/// the fixed edits. Every valid case verifies under hbs-lms, every
/// rejection case does not, and no two cases are the same.
#[test]
fn every_case_is_what_its_class_says() {
    for seed in [1, 2, 3] {
        let cs = iface::verify_lms(seed);
        let s0 = cs.iter().find(|c| c.class == "salted").unwrap().clone();
        assert_eq!(
            as_strs(&duplicates(&cs)),
            DUPLICATES[seed as usize - 1],
            "seed {seed}"
        );
        for c in &cs {
            let id = format!("seed {seed} {} {}", c.class, c.what);
            // hbs-lms 0.2.0-alpha.1 panics (an unwrap in its signature
            // parser) on an unknown LM-OTS typecode: a panic is a rejection.
            let hbs = std::panic::catch_unwind(|| {
                hbs_lms::verify::<Sha256_256>(&c.msg, &c.sig, &c.pk).is_ok()
            })
            .unwrap_or(false);
            match c.class {
                "rfc" | "salted" | "index" => {
                    assert!(hbs, "{id}: hbs-lms rejects a valid case");
                    if c.class != "rfc" {
                        let q = u32::from_be_bytes(c.sig[4..8].try_into().unwrap());
                        assert_eq!(i64::from(q), q_of(c), "{id}");
                    }
                }
                // hbs-lms 0.2.0-alpha.1 ignores bytes after a complete
                // signature, so it accepts `extended`; RFC 8554 (and the
                // Python reference, which the cross-check test runs on
                // every case) rejects it.
                _ if c.what == "extended" => assert!(hbs, "{id}: hbs-lms changed"),
                _ => assert!(!hbs, "{id}: hbs-lms accepts a rejection case"),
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
    assert_eq!(cases.len(), 163);
    assert_eq!(cases[0]["id"], "rfc[0]");
    assert_eq!(cases[2]["id"], "salted[0]");
    assert_eq!(cases[162]["id"], "index[4]");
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
        (&json!("workload[0]"), &json!("workload[63]"))
    );
    let raw = run_cases(&["--seed", "1", "--set", "verify", "--raw"]);
    let raw = raw["cases"].as_array().unwrap();
    assert_eq!(raw.len(), 163);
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
    assert_eq!(raw[0]["expect"], 170);
    assert_eq!(raw[155]["expect"], "-1|error");
    assert_eq!(raw[155]["id"], "range[6]");
    // --classes keeps the named classes and their ids.
    let sub = run_cases(&["--seed", "1", "--set", "verify", "--classes", "rfc,range"]);
    let ids: Vec<&str> = sub["cases"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids.len(), 11);
    assert_eq!(
        (ids[0], ids[2], ids[10]),
        ("rfc[0]", "range[0]", "range[8]")
    );
    // Errors: exit 2, nothing on stdout.
    for bad in [
        &["--seed", "1", "--set", "verify", "--classes", "rfc,nope"][..],
        &["--seed", "1", "--set", "workload", "--classes", "rfc"],
        &["--seed", "x", "--set", "verify"],
        &["--set", "verify"],
        &["--seed", "1", "--set", "other"],
    ] {
        let out = Command::new(CASES).args(bad).output().unwrap();
        assert_eq!(out.status.code(), Some(2), "{bad:?}");
        assert!(out.stdout.is_empty(), "{bad:?}");
    }
}

fn lms_ref() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../crosscheck/lms_ref.py")
}

/// `cases --raw` piped into `python3 -I lms_ref.py --check -`.
fn python_check(args: &[&str]) -> (i32, Value) {
    let raw = Command::new(CASES)
        .args(args)
        .arg("--raw")
        .output()
        .unwrap();
    assert!(raw.status.success());
    let mut py = Command::new("python3")
        .arg("-I")
        .arg(lms_ref())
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
            (0, &json!(true), &json!(163), &json!(0)),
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

#[test]
fn the_baseline_passes_every_class() {
    for seed in [1, 2] {
        let v = verify(BASE, &iface::verify_cases(seed), &mainnet().unwrap());
        assert_eq!(
            v["detail"],
            "163 cases passed: rfc 2, salted 16, mutation 83, trap 48, range 9, index 5",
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

#[test]
fn the_rfc_cases_cost_what_the_spike_measured() {
    let costs = mainnet().unwrap();
    let program = read_program(BASE, &costs).unwrap();
    let rfc: Vec<_> = iface::verify_cases(1)
        .into_iter()
        .filter(|c| c.class == "rfc")
        .map(|c| c.args)
        .collect();
    let e = evaluate_cases(&program, None, &rfc, &costs, costs.eval_cap()).unwrap();
    let got: Vec<(Outcome, i64, i64)> = e
        .iter()
        .map(|e| (e.outcome.clone(), e.used.cpu, e.used.mem))
        .collect();
    // Measured here; within 2% of the spike's 35.7e9 / 43.6e6 and 21.8e9 /
    // 28.9e6 (recorded in challenges/aiken-lms/README.md). Both are over one
    // transaction's 10e9 cpu, under the evaluation cap (100e9 / 165e6).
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

/// The three IntOrError(-1) cases (truncated, extended, empty_sig) accept
/// an evaluation error with an accepted code, and refuse running out of
/// budget, an evaluator panic and the evaluator's own `overflow`.
#[test]
fn the_error_cases_accept_only_genuine_evaluation_errors() {
    let c = mainnet().unwrap();
    // range[6..9]: cases 2 + 16 + 83 + 48 + 6 = 155 to 157.
    let tail: Vec<_> = iface::verify_cases(1)[155..158].to_vec();
    assert!(tail
        .iter()
        .all(|t| t.expect == Expect::IntOrError(BigInt::from(-1))));
    let three = |body: &str| {
        program(&format!(
            "(program 1.1.0 (lam pk (lam msg (lam sig {body}))))"
        ))
    };
    let error = three("(error)");
    let v = verify(error.as_bytes(), &tail, &c);
    assert_eq!(v["ok"], true, "{v}");
    let minus_one = three("(con integer -1)");
    assert_eq!(verify(minus_one.as_bytes(), &tail, &c)["ok"], true);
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
        let v = verify(three(body).as_bytes(), &tail, &c);
        assert_eq!(
            v["detail"],
            format!("range[0]: expected -1 or an error, got {got}"),
            "{body}: {v}"
        );
        assert!(v.get("infra").is_none(), "{v}");
    }
    // A plain -1 case does not accept an error at all.
    let v = verify(
        error.as_bytes(),
        &iface::verify_cases(1)[2 + 16..2 + 16 + 1],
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
    assert_eq!(secs(v), (90.0, 60.0 + 163.0 * 0.8));
    assert_eq!(secs(b), (90.0, 60.0 + 64.0 * 0.8));
    assert!(secs(v).1 < 3_600.0 && 2.0 * secs(b).1 < 3_600.0);
}
