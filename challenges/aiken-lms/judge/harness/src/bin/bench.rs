//! `bench`: scores `candidate/program.flat.hex` against
//! `reference/program.flat.hex` (relative to the working directory) on the
//! workload for the seed in `CB_SEED`.
//!
//! Prints exactly one JSON object on one line, on every path:
//! - exit 0: `{"metrics": {…}, "n": n, "reference": {…}}` (see `harness::bench`);
//! - exit 1, the candidate's fault: `{"error": "…"}` (refused, missing or
//!   unreadable — `"cannot read candidate/program.flat.hex"` —, a wrong
//!   workload result, or `"time limit exceeded at workload[i]"`);
//! - exit 2, not the candidate's fault: `{"error": "…", "infra": true}` (no or
//!   a bad `CB_SEED`, a cost-model error, the reference missing,
//!   refused, wrong or past a time limit, a judge fault).

use harness::{
    bench_phase_limits, bench_watched, iface, labels, quiet_panics, read_program_file,
    seed_from_env, Failure, FileError, CANDIDATE, REFERENCE,
};
use serde_json::{json, Value};
use std::panic::{self, AssertUnwindSafe};
use uplc_kit::costs;
use uplc_kit::watchdog::{self, Progress};

fn infra(error: impl Into<String>) -> (u8, Value) {
    (2, json!({"error": error.into(), "infra": true}))
}

fn run() -> (u8, Value) {
    let seed = match seed_from_env() {
        Ok(s) => s,
        Err(e) => return infra(e),
    };
    let costs = match costs::mainnet() {
        Ok(c) => c,
        Err(e) => return infra(format!("cost model: {e}")),
    };
    let candidate = match read_program_file(CANDIDATE) {
        Ok(h) => h,
        // A missing or unreadable candidate is the candidate's failure; the
        // OS error text is not published.
        Err(FileError::Unreadable(_)) => {
            return (1, json!({"error": format!("cannot read {CANDIDATE}")}))
        }
        Err(FileError::TooLarge(r)) => {
            let error = format!("program refused ({}): {}", r.code, r.detail);
            return (1, json!({"error": error}));
        }
    };
    let reference = match read_program_file(REFERENCE) {
        Ok(h) => h,
        Err(FileError::Unreadable(e)) => return infra(e),
        Err(FileError::TooLarge(r)) => return infra(format!("the reference: {}", r.detail)),
    };
    let workload = iface::workload(seed);
    let n = workload.len();
    let labels = labels(&workload);
    let progress = Progress::new();
    let limits = watchdog::limits_for_this_build(bench_phase_limits(&workload));
    // The reference runs cases 0..n in the first phase, then the candidate
    // n..2n in a second phase with its own limits (see `bench_watched`).
    let watched = watchdog::watch(progress.clone(), limits, move |trip| match trip.case {
        Some(i) if i >= n => match labels.get(i - n) {
            Some(l) => (1, json!({"error": format!("time limit exceeded at {l}")})),
            None => infra("time limit exceeded"),
        },
        Some(i) => infra(format!(
            "the reference: time limit exceeded at {}",
            labels.get(i).map_or("its workload", String::as_str)
        )),
        None => infra("time limit exceeded before the first case"),
    });
    if let Err(e) = watched {
        return infra(e);
    }
    match bench_watched(&candidate, &reference, &workload, &costs, Some(progress)) {
        Ok(v) => (0, v),
        Err(Failure::Candidate(e)) => (1, json!({"error": e})),
        Err(Failure::Infra(e)) => infra(e),
    }
}

fn main() {
    quiet_panics("bench");
    let (code, v) = panic::catch_unwind(AssertUnwindSafe(run))
        .unwrap_or_else(|_| infra("the judge panicked (details on stderr)"));
    watchdog::emit_and_exit(code, &v)
}
