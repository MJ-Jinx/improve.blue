//! The Haskell differential's fixed inputs are aiken-lms's own (README,
//! "What a maker replaces", item 7). The kit's file names stay, because
//! run-ci.sh and the kit's tests read them:
//! - `differential/programs/`: `baseline.flat.hex` (= baseline/program.flat.hex)
//!   and one program per `preflight/broken/<name>.patch`, that patch's
//!   program.flat.hex.
//! - `differential/toy-cases.json`: five cases of `cases --seed 1 --set
//!   verify`, byte for byte: salted.0 and index.0 (valid signatures, at
//!   leaves 612 and 0), header.0 (refused at the header), range.0 (refused by
//!   a range check), trap.0 (refused after a full verification).
//! - `differential/sample/base-case-{a,e}.uplc`: the baseline applied to
//!   salted.0 and to header.0, exactly as the judge applies it
//!   (`uplc_kit::eval::apply`), as text. run-ci.sh section 2 runs them
//!   directly through the Haskell executable.
//!
//! `cargo test --release --test differential_files -- --ignored write_samples`
//! rewrites the two samples from the baseline and toy-cases.json.

use serde_json::Value;
use std::process::Command;
use uplc::ast::{DeBruijn, Name, Program};
use uplc_kit::costs::mainnet;
use uplc_kit::data;
use uplc_kit::eval::apply;
use uplc_kit::program::{read_program, with_programs};

const DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../differential");
const BASELINE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../baseline/program.flat.hex"
);
const BROKEN: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../preflight/broken");
const CASES_BIN: &str = env!("CARGO_BIN_EXE_cases");
/// The sample files and the case each applies the baseline to.
const SAMPLES: [(&str, &str); 2] = [("a", "salted.0"), ("e", "header.0")];
const CASE_IDS: [&str; 5] = ["salted.0", "index.0", "header.0", "range.0", "trap.0"];

fn read(path: &str) -> String {
    std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

/// The committed fixed cases.
fn fixed_cases() -> Value {
    serde_json::from_str(&read(&format!("{DIR}/toy-cases.json"))).unwrap()
}

/// The arguments of case `id` in the committed fixed cases, as Data.
fn args_of(id: &str) -> Vec<pallas_primitives::conway::PlutusData> {
    let cases = fixed_cases();
    let case = cases["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == id)
        .unwrap_or_else(|| panic!("no case {id} in toy-cases.json"));
    case["args"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| data::from_json(a).unwrap())
        .collect()
}

/// The baseline applied to `id`'s arguments, as the judge builds it, passed
/// to `f` (on the kit's guarded thread).
fn applied<R: Send + 'static>(id: &str, f: fn(Program<DeBruijn>) -> R) -> R {
    let c = mainnet().unwrap();
    let base = read_program(read(BASELINE).as_bytes(), &c).unwrap();
    let args = args_of(id);
    with_programs(&[&base], move |ps| f(apply(&ps[0], &args))).unwrap()
}

/// Textual UPLC to flat, on a big stack (the parser recurses per nested term).
fn text_to_flat(text: String) -> Vec<u8> {
    std::thread::Builder::new()
        .stack_size(1 << 30)
        .spawn(move || {
            uplc::parser::program(&text)
                .unwrap()
                .to_debruijn()
                .unwrap()
                .to_flat()
                .unwrap()
        })
        .unwrap()
        .join()
        .unwrap()
}

#[test]
fn the_programs_are_the_baseline_and_the_broken_patches() {
    let mut want: Vec<String> = std::fs::read_dir(BROKEN)
        .unwrap()
        .filter_map(|e| {
            let name = e.ok()?.file_name().into_string().ok()?;
            Some(format!("{}.flat.hex", name.strip_suffix(".patch")?))
        })
        .collect();
    want.push("baseline.flat.hex".into());
    want.sort();
    let mut got: Vec<String> = std::fs::read_dir(format!("{DIR}/programs"))
        .unwrap()
        .filter_map(|e| e.ok()?.file_name().into_string().ok())
        .collect();
    got.sort();
    assert_eq!(got, want);
    assert_eq!(
        read(&format!("{DIR}/programs/baseline.flat.hex")),
        read(BASELINE)
    );
    // Each broken program is its patch's new program.flat.hex: the patch's
    // added lines in that file, read after its `+++ b/program.flat.hex`.
    for name in want.iter().filter(|n| *n != "baseline.flat.hex") {
        let stem = name.strip_suffix(".flat.hex").unwrap();
        let patch = read(&format!("{BROKEN}/{stem}.patch"));
        let program = read(&format!("{DIR}/programs/{name}"));
        let section = patch
            .split("diff --git ")
            .find(|s| s.starts_with("a/program.flat.hex "))
            .unwrap_or_else(|| panic!("{stem}.patch does not change program.flat.hex"));
        for line in section
            .lines()
            .filter(|l| l.starts_with('+') && !l.starts_with("+++"))
        {
            assert!(
                program.contains(&line[1..]),
                "{stem}: {line} is not in programs/{name}"
            );
        }
        let c = mainnet().unwrap();
        read_program(program.as_bytes(), &c).unwrap_or_else(|_| panic!("{name} is refused"));
    }
}

#[test]
fn the_cases_are_verify_cases_of_seed_1() {
    let out = Command::new(CASES_BIN)
        .args(["--seed", "1", "--set", "verify"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let all: Value = serde_json::from_slice(&out.stdout).unwrap();
    let want: Vec<&Value> = CASE_IDS
        .iter()
        .map(|id| {
            all["cases"]
                .as_array()
                .unwrap()
                .iter()
                .find(|c| c["id"] == *id)
                .unwrap()
        })
        .collect();
    let fixed = fixed_cases();
    let got: Vec<&Value> = fixed["cases"].as_array().unwrap().iter().collect();
    assert_eq!(got, want);
    assert_eq!(fixed.as_object().unwrap().len(), 1, "only \"cases\"");
}

#[test]
fn the_samples_are_what_the_judge_applies() {
    for (file, id) in SAMPLES {
        let text = read(&format!("{DIR}/sample/base-case-{file}.uplc"));
        assert!(!text.contains("KIT-TOY"));
        let want = applied(id, |p| p.to_flat().unwrap());
        assert!(
            text_to_flat(text) == want,
            "sample/base-case-{file}.uplc is not the baseline applied to {id}"
        );
    }
}

#[test]
#[ignore = "rewrites differential/sample/; run by hand after changing the baseline or the cases"]
fn write_samples() {
    for (file, id) in SAMPLES {
        // One line: the pretty-printer's indentation would make it some 650 KB.
        let pretty = applied(id, |p| Program::<Name>::try_from(p).unwrap().to_pretty());
        let pretty = pretty.split_whitespace().collect::<Vec<_>>().join(" ");
        let text = format!(
            "-- The baseline (baseline/program.flat.hex) applied to case {id} of\n\
             -- toy-cases.json (cases --seed 1 --set verify), as the judge applies it;\n\
             -- run-ci.sh section 2 runs it directly. Written by\n\
             -- harness/tests/differential_files.rs (write_samples), which pins it.\n\
             {pretty}\n"
        );
        std::fs::write(format!("{DIR}/sample/base-case-{file}.uplc"), text).unwrap();
    }
}
