//! The LMS test-case generator (`harness::lms`): it reproduces the spike's
//! `gen.rs` exactly, the RFC 8554 Appendix F vectors are the published
//! ones, and an independent Python implementation of RFC 8554
//! (`crosscheck/lms_ref.py`, stdlib only) agrees with hbs-lms on every
//! generated signature and on every flipped one.

use harness::lms::{rfc_vectors, spike_cases, Signed, SIG_LEN};
use hbs_lms::Sha256_256;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::process::Command;

fn sha256_hex(b: &[u8]) -> String {
    hex::encode(Sha256::digest(b))
}

fn lms_ref() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../crosscheck/lms_ref.py")
}

/// Runs `python3 -I -B lms_ref.py --check <file>` (no bytecode written) on `cases` and returns its
/// exit code and its JSON line.
fn python_check(name: &str, cases: Vec<Value>) -> (i32, Value) {
    let file = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("{name}.json"));
    std::fs::write(&file, json!({ "cases": cases }).to_string()).unwrap();
    let out = Command::new("python3")
        .args(["-I", "-B"])
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .arg(lms_ref())
        .arg("--check")
        .arg(&file)
        .output()
        .expect("python3 runs");
    let stdout = String::from_utf8(out.stdout).unwrap();
    let report: Value = serde_json::from_str(stdout.trim()).unwrap_or_else(|e| {
        panic!(
            "lms_ref.py printed no JSON ({e}): {stdout}\nstderr: {}",
            String::from_utf8_lossy(&out.stderr)
        )
    });
    (out.status.code().unwrap_or(-1), report)
}

fn case(pk: &[u8], s: &Signed, sig: &[u8], expect: i64) -> Value {
    json!({
        "pk": hex::encode(pk),
        "msg": hex::encode(&s.msg),
        "sig": hex::encode(sig),
        "expect": expect,
    })
}

#[test]
fn rfc_vectors_are_appendix_f() {
    let v = rfc_vectors();
    assert_eq!(
        v.iter().map(|r| (r.name, r.index)).collect::<Vec<_>>(),
        [("tc1", 170), ("tc2", 100)]
    );
    assert_eq!(
        sha256_hex(include_bytes!("../../../vectors/rfc8554-appendix-f.json")),
        "9786f71ab1cc897bb938fa547a6eccf4e73a56427daee600fdb7267018b1f777"
    );
}

#[test]
fn hbs_lms_accepts_the_rfc_vectors_and_rejects_a_changed_message() {
    for r in rfc_vectors() {
        assert!(
            hbs_lms::verify::<Sha256_256>(&r.msg, &r.sig, &r.pk).is_ok(),
            "{} does not verify",
            r.name
        );
        let changed = [r.msg.as_slice(), b"x"].concat();
        assert!(
            hbs_lms::verify::<Sha256_256>(&changed, &r.sig, &r.pk).is_err(),
            "{} verifies with a changed message",
            r.name
        );
    }
}

#[test]
fn spike_cases_reproduce_gen_rs() {
    let (pk, cs) = spike_cases(1000, 64);
    assert_eq!(
        sha256_hex(&pk),
        "0c05df01486766939fa499e8f9e5a1dd8c6926a0dda98dccaf656b033bbddb3c"
    );
    assert_eq!(hex::encode(&pk[..12]), "000000010000000600000003");
    assert_eq!(
        cs.iter().take(5).map(|c| c.q).collect::<Vec<_>>(),
        [855, 105, 72, 493, 335]
    );
    assert_eq!((cs[0].msg.len(), cs[0].sig.len()), (32, SIG_LEN));
    // Case 1 has an odd index: its length is drawn (next_u64() % 1025).
    assert_eq!(cs[1].msg.len(), 995);
    // All 64 cases: sha256 over, for each case in order,
    //   u32 BE q || u32 BE len(msg) || msg || u32 BE len(sig) || sig.
    // The expected value was computed from the spike's own generator's output
    // (`aiken-lms-spike/eval/target/release/gen 1000 64`, byte-identical to
    // the spike's `data/seed1000.jsonl`), not from this generator.
    let mut all = Sha256::new();
    for c in &cs {
        all.update(c.q.to_be_bytes());
        all.update((c.msg.len() as u32).to_be_bytes());
        all.update(&c.msg);
        all.update((c.sig.len() as u32).to_be_bytes());
        all.update(&c.sig);
    }
    assert_eq!(
        hex::encode(all.finalize()),
        "b5e90ac124d143ea26645e52a2687ff9ea1eb52b0d5280339c1aa2a10a508690"
    );
    assert_eq!(
        sha256_hex(&cs[0].sig),
        "4eda21b0a106959e33e8853d3c2d8a39947e546fb4a38f35ea1cc559fb9bb326"
    );
}

#[test]
fn the_python_reference_agrees_on_twenty_signatures_and_twenty_flips() {
    let (pk, cs) = spike_cases(7, 20);
    let mut cases = Vec::new();
    for s in &cs {
        cases.push(case(&pk, s, &s.sig, i64::from(s.q)));
    }
    for (i, s) in cs.iter().enumerate() {
        let mut sig = s.sig.clone();
        sig[44 + 32 * (i % 67) + 31] ^= 1;
        cases.push(case(&pk, s, &sig, -1));
    }
    let (code, report) = python_check("lms_gen_crosscheck", cases);
    assert_eq!(report["ok"], json!(true), "{report}");
    assert_eq!(report["n"], json!(40), "{report}");
    assert_eq!(code, 0, "{report}");
}

/// The global leaf index of each RFC vector, as the Python reference reads
/// it from the two-level signature.
#[test]
fn the_python_reference_gives_the_rfc_indices() {
    let cases = rfc_vectors()
        .iter()
        .map(|r| {
            json!({
                "id": r.name,
                "pk": hex::encode(&r.pk),
                "msg": hex::encode(&r.msg),
                "sig": hex::encode(&r.sig),
                "expect": r.index,
            })
        })
        .collect();
    let (code, report) = python_check("lms_gen_rfc", cases);
    assert_eq!(
        (code, &report["ok"], &report["n"]),
        (0, &json!(true), &json!(2)),
        "{report}"
    );
}
