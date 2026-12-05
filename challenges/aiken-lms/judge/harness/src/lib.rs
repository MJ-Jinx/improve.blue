//! The challenge harness: the generic `verify` and `bench` every UPLC
//! challenge runs. The challenge-specific part, which cases to run and what
//! each must return, lives in `iface`.
//!
//! - `verify` reads the candidate, checks every case argument against the
//!   node's limits, evaluates the cases in order and stops at the first one
//!   whose outcome is not the expected one.
//! - `bench` evaluates the reference and then the candidate on the workload,
//!   both of which must be right on every case, and scores the candidate by
//!   the mainnet fee of one run (Ruling K3): the execution fee plus the
//!   reference-script fee (15 lovelace per byte of the program wrapped as a
//!   CBOR bytestring). `fee_ratio` = Σ fee(reference) / Σ fee(candidate) over
//!   the workload, from exact integer sums in 1e-7 lovelace.
//!
//! Text in the printed JSON never quotes the submission: refusal details are
//! `uplc_kit`'s fixed, published text; an outcome is described by its value
//! only when it is a small integer or a boolean (see [`describe`]).

pub mod iface;
pub mod lms;

use num_bigint::BigInt;
use pallas_primitives::conway::PlutusData;
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Instant;
use uplc_kit::costs::{Costs, ExUnits};
use uplc_kit::eval::{evaluate_cases_watched, Evaluation, Outcome, EVALUATION_ERROR_CODES};
use uplc_kit::program::{check_data, read_program, Checked, Fault, Refusal};
use uplc_kit::watchdog::{self, Limits, Progress};

/// The candidate's program, relative to the challenge directory.
pub const CANDIDATE: &str = "candidate/program.flat.hex";
/// The reference program, relative to the challenge directory.
pub const REFERENCE: &str = "reference/program.flat.hex";
/// A program file larger than this cannot hold 16,384 bytes of flat in any
/// sane layout; it is refused without being read in full.
pub const MAX_PROGRAM_FILE: u64 = 1 << 20;
/// The longest integer an outcome description quotes; a longer one is
/// described by its number of digits.
const SHOWN_DIGITS: usize = 100;

/// What a case must return. An expected integer must be at most 4,096
/// bytes (`uplc_kit::eval::MAX_RESULT_BYTES`): a larger result comes back
/// as a digest and can never match.
///
/// An "error" is a genuine evaluation failure: an `Outcome::Error` whose
/// code is in `uplc_kit::eval::EVALUATION_ERROR_CODES`. A budget overrun, an
/// evaluator panic or an unknown error kind never satisfies it.
#[derive(Debug, Clone, PartialEq)]
pub enum Expect {
    Int(BigInt),
    Bool(bool),
    /// A genuine evaluation error (see above).
    Error,
    IntOrError(BigInt),
    BoolOrError(bool),
}

/// One case: its class (for messages and counts), its Data arguments, and
/// what it must return.
#[derive(Debug, Clone, PartialEq)]
pub struct Case {
    pub class: &'static str,
    pub args: Vec<PlutusData>,
    pub expect: Expect,
}

/// Ok, or "expected 5, got 6" / "expected an error, got 5" / "expected -1 or
/// an error, got 3" / "expected 5, got budget exceeded" / "expected 5, got
/// error (<fixed text>)".
///
/// `Expect::Error` (and the `…OrError` forms) accept only an error whose
/// code is in `EVALUATION_ERROR_CODES`: running out of budget, an evaluator
/// panic or an unknown kind is a failure, never a valid error ("expected an
/// error, got budget exceeded" / "… got an evaluator panic"). Error text is
/// never compared, only the code.
pub fn check_expect(e: &Expect, o: &Outcome) -> Result<(), String> {
    let error_ok = matches!(
        o,
        Outcome::Error {
            code,
            budget_exceeded: false,
            ..
        } if EVALUATION_ERROR_CODES.contains(code)
    );
    let ok = match e {
        Expect::Int(n) => matches!(o, Outcome::Int(m) if m == n),
        Expect::Bool(b) => matches!(o, Outcome::Bool(c) if c == b),
        Expect::Error => error_ok,
        Expect::IntOrError(n) => error_ok || matches!(o, Outcome::Int(m) if m == n),
        Expect::BoolOrError(b) => error_ok || matches!(o, Outcome::Bool(c) if c == b),
    };
    if ok {
        return Ok(());
    }
    let wanted = match e {
        Expect::Int(n) => show_int(n),
        Expect::Bool(b) => b.to_string(),
        Expect::Error => "an error".into(),
        Expect::IntOrError(n) => format!("{} or an error", show_int(n)),
        Expect::BoolOrError(b) => format!("{b} or an error"),
    };
    Err(format!("expected {wanted}, got {}", describe(o)))
}

/// An outcome in a few words: a small integer or a boolean by its value,
/// anything else by its kind and size, an error by its fixed text. Nothing
/// the program wrote (strings, bytes, terms) is quoted.
pub fn describe(o: &Outcome) -> String {
    match o {
        Outcome::Int(i) => show_int(i),
        Outcome::Bool(b) => b.to_string(),
        Outcome::Unit => "unit".into(),
        Outcome::Bytes(b) => format!("a {}-byte bytes value", b.len()),
        Outcome::Data(_) => "a Data value".into(),
        Outcome::Digest { kind, len, .. } => match *kind {
            "int" => format!("a {len}-character int value"),
            kind => format!("a {len}-byte {kind} value"),
        },
        Outcome::Other(_) => "a value of another type".into(),
        Outcome::Error {
            budget_exceeded: true,
            ..
        } => "budget exceeded".into(),
        Outcome::Error {
            code: "evaluator-panic",
            ..
        } => "an evaluator panic".into(),
        Outcome::Error { code, message, .. } if EVALUATION_ERROR_CODES.contains(code) => {
            format!("error ({message})")
        }
        Outcome::Error { code, .. } => format!("an error the judge does not accept ({code})"),
    }
}

fn show_int(i: &BigInt) -> String {
    let s = i.to_string();
    if s.len() <= SHOWN_DIGITS {
        s
    } else {
        format!("a {}-digit integer", s.trim_start_matches('-').len())
    }
}

/// `<class>[<index within the class>]` of every case, in one pass.
pub fn labels(cases: &[Case]) -> Vec<String> {
    let mut seen: Vec<(&str, usize)> = Vec::new();
    cases
        .iter()
        .map(|c| {
            let within = match seen.iter_mut().find(|(k, _)| *k == c.class) {
                Some((_, n)) => {
                    *n += 1;
                    *n - 1
                }
                None => {
                    seen.push((c.class, 1));
                    0
                }
            };
            format!("{}[{within}]", c.class)
        })
        .collect()
}

/// `<class>[<index within the class>]` of case `i`.
pub fn label(cases: &[Case], i: usize) -> String {
    let Some(case) = cases.get(i) else {
        return format!("case {i}");
    };
    let within = cases[..i].iter().filter(|c| c.class == case.class).count();
    format!("{}[{within}]", case.class)
}

/// A judge-side failure as published text: the fault's own text may quote
/// the submission, so it goes to stderr only.
fn fault_detail(what: &str, f: &Fault) -> String {
    match f {
        Fault::TooManyCases { n, max } => {
            format!("{what}: {n} cases; the judge evaluates at most {max}")
        }
        f => {
            eprintln!("judge fault while {what}: {f:?}");
            format!(
                "a failure of the judge while {what}, not of the submission (details on stderr)"
            )
        }
    }
}

/// The first case argument that breaks a node limit: the maker's bug.
fn check_arguments(cases: &[Case]) -> Result<(), String> {
    for (i, case) in cases.iter().enumerate() {
        for (j, a) in case.args.iter().enumerate() {
            if let Err(r) = check_data(a) {
                return Err(format!(
                    "case {}: argument {j} refused ({}): {}",
                    label(cases, i),
                    r.code,
                    r.detail
                ));
            }
        }
    }
    Ok(())
}

fn refused(r: &Refusal) -> String {
    format!("program refused ({}): {}", r.code, r.detail)
}

/// The cases in `cases`, evaluated in order against `program` under the
/// evaluation cap, stopping after the first that fails its `Expect`.
fn run_cases(
    program: &Checked,
    cases: &[Case],
    costs: &Costs,
    progress: Option<Arc<Progress>>,
) -> Result<Vec<Evaluation>, Fault> {
    let args: Vec<Vec<PlutusData>> = cases.iter().map(|c| c.args.clone()).collect();
    let expects: Vec<Expect> = cases.iter().map(|c| c.expect.clone()).collect();
    evaluate_cases_watched(
        program,
        None,
        &args,
        costs,
        costs.eval_cap(),
        progress,
        move |i, e| check_expect(&expects[i], &e.outcome).is_ok(),
    )
}

/// {"ok": true, "detail": "38 cases passed: edge 5, salted 32, malformed 1", "cases": 38}
/// {"ok": false, "detail": "<class>[<index within class>]: <check_expect message>", "cases": n}
/// {"ok": false, "detail": "program refused (<code>): <detail>"}
/// {"ok": false, "infra": true, "detail": "case <class>[i]: argument <j> refused (<code>): <detail>"}
/// (a case argument breaks a node limit: the maker's bug), or
/// {"ok": false, "infra": true, "detail": "…"} for any other judge-side failure.
/// `cases` (n) is the number of cases in the set.
pub fn verify(candidate_hex: &[u8], cases: &[Case], costs: &Costs) -> Value {
    verify_watched(candidate_hex, cases, costs, None)
}

/// [`verify`], reporting each case to `progress` for a watchdog.
pub fn verify_watched(
    candidate_hex: &[u8],
    cases: &[Case],
    costs: &Costs,
    progress: Option<Arc<Progress>>,
) -> Value {
    let infra = |detail: String| json!({"ok": false, "infra": true, "detail": detail});
    let program = match read_program(candidate_hex, costs) {
        Ok(p) => p,
        Err(r) if r.code == "judge-fault" => return infra(r.detail),
        Err(r) => return json!({"ok": false, "detail": refused(&r)}),
    };
    if cases.is_empty() {
        return infra("the challenge has no verify cases".into());
    }
    if let Err(e) = check_arguments(cases) {
        return infra(e);
    }
    let evaluations = match run_cases(&program, cases, costs, progress) {
        Ok(e) => e,
        Err(f) => return infra(fault_detail("evaluating the verify cases", &f)),
    };
    for (i, (case, e)) in cases.iter().zip(&evaluations).enumerate() {
        if let Err(m) = check_expect(&case.expect, &e.outcome) {
            return json!({
                "ok": false,
                "detail": format!("{}: {m}", label(cases, i)),
                "cases": cases.len(),
            });
        }
    }
    if evaluations.len() != cases.len() {
        return infra("the judge evaluated fewer cases than it was given".into());
    }
    let mut classes: Vec<(&str, usize)> = Vec::new();
    for case in cases {
        match classes.iter_mut().find(|(c, _)| *c == case.class) {
            Some((_, n)) => *n += 1,
            None => classes.push((case.class, 1)),
        }
    }
    let counts: Vec<String> = classes.iter().map(|(c, n)| format!("{c} {n}")).collect();
    json!({
        "ok": true,
        "detail": format!("{} cases passed: {}", cases.len(), counts.join(", ")),
        "cases": cases.len(),
    })
}

/// Why `bench` gave no metrics.
#[derive(Debug, Clone, PartialEq)]
pub enum Failure {
    /// The candidate's fault: refused, or wrong on a workload case.
    Candidate(String),
    /// Not the candidate's: the reference or the workload is broken, or the
    /// judge failed.
    Infra(String),
}

impl Failure {
    pub fn detail(&self) -> &str {
        match self {
            Failure::Candidate(d) | Failure::Infra(d) => d,
        }
    }
}

/// Exact sums over one program's workload run.
struct Totals {
    n: u128,
    cpu: i128,
    mem: i128,
    cpu_max: i64,
    mem_max: i64,
    exec_fee_e7: u128,
    /// The reference-script fee of one run.
    ref_fee_e7: u128,
    script_bytes: usize,
}

impl Totals {
    fn of(program: &Checked, evaluations: &[Evaluation], costs: &Costs) -> Result<Totals, String> {
        let overflow = || "the sums over the workload overflowed".to_string();
        let mut t = Totals {
            n: evaluations.len() as u128,
            cpu: 0,
            mem: 0,
            cpu_max: 0,
            mem_max: 0,
            exec_fee_e7: 0,
            ref_fee_e7: costs.ref_script_fee_e7(program.flat.len()),
            script_bytes: program.flat.len(),
        };
        if t.ref_fee_e7 == u128::MAX {
            return Err("the program is past the reference-script fee's first tier".into());
        }
        for e in evaluations {
            t.cpu = t.cpu.checked_add(e.used.cpu.into()).ok_or_else(overflow)?;
            t.mem = t.mem.checked_add(e.used.mem.into()).ok_or_else(overflow)?;
            t.exec_fee_e7 = t
                .exec_fee_e7
                .checked_add(costs.fee_e7(e.used))
                .ok_or_else(overflow)?;
            t.cpu_max = t.cpu_max.max(e.used.cpu);
            t.mem_max = t.mem_max.max(e.used.mem);
        }
        // Σ total fee = Σ execution fee + n × the reference-script fee.
        t.ref_fee_e7
            .checked_mul(t.n)
            .and_then(|r| r.checked_add(t.exec_fee_e7))
            .ok_or_else(overflow)?;
        Ok(t)
    }

    fn total_fee_e7(&self) -> u128 {
        self.exec_fee_e7 + self.ref_fee_e7 * self.n
    }
}

/// The mean of `n` values summing to `sum`, for display.
fn mean(sum: i128, n: u128) -> f64 {
    let n = n as i128;
    (sum / n) as f64 + (sum % n) as f64 / n as f64
}

/// `a / b` as an f64 (b > 0): the quotient of two exact integer sums,
/// each converted to f64 once. Below 2^53 both convert exactly and the result
/// is the correctly rounded quotient; above (sums at the cap reach about
/// 5.4e17) each conversion rounds, so the result is within about 1 ulp.
fn ratio(a: u128, b: u128) -> f64 {
    a as f64 / b as f64
}

/// {"metrics": {"fee_ratio", "exec_fee_ratio", "ref_script_fee_lovelace", "cpu_mean",
/// "mem_mean", "cpu_max", "mem_max", "script_bytes", "fits_tx"}, "n",
/// "reference": {"cpu_mean", "mem_mean", "cpu_max", "mem_max", "script_bytes", "ref_script_fee_lovelace"}}
///
/// fee_ratio = Σ total fee(reference) / Σ total fee(candidate) over the
/// workload, where a run's total fee is its execution fee plus the
/// reference-script fee of the program; exec_fee_ratio is the same with
/// execution fees only. Both come from exact integer sums in 1e-7 lovelace.
/// Err if either program is refused, or any workload case returns a wrong
/// result or exceeds the cap ("workload[i]: …").
pub fn bench(
    candidate_hex: &[u8],
    reference_hex: &[u8],
    workload: &[Case],
    costs: &Costs,
) -> Result<Value, String> {
    bench_watched(candidate_hex, reference_hex, workload, costs, None)
        .map_err(|f| f.detail().to_string())
}

/// The wall-clock limits of a `verify` run: `iface::TIME_LIMITS` for its
/// number of cases.
pub fn verify_limits(cases: &[Case]) -> Limits {
    iface::TIME_LIMITS.for_cases(cases.len())
}

/// The wall-clock limits of each of `bench`'s two phases (the reference's
/// run, then the candidate's): `iface::TIME_LIMITS` for the workload's
/// number of cases, each phase with its own total.
pub fn bench_phase_limits(workload: &[Case]) -> Limits {
    iface::TIME_LIMITS.for_cases(workload.len())
}

/// [`bench`], telling candidate failures from infrastructure ones, and
/// reporting each case to `progress`: the reference's cases are numbered
/// `0..n`, then the candidate's `n..2n`. The candidate's run is a new phase
/// of `progress` with its own limits, [`bench_phase_limits`], counted from
/// the moment it starts: a slow reference never uses up the candidate's time.
pub fn bench_watched(
    candidate_hex: &[u8],
    reference_hex: &[u8],
    workload: &[Case],
    costs: &Costs,
    progress: Option<Arc<Progress>>,
) -> Result<Value, Failure> {
    let candidate = match read_program(candidate_hex, costs) {
        Ok(p) => p,
        Err(r) if r.code == "judge-fault" => return Err(Failure::Infra(r.detail)),
        Err(r) => return Err(Failure::Candidate(refused(&r))),
    };
    let reference = read_program(reference_hex, costs)
        .map_err(|r| Failure::Infra(format!("the reference: {}", refused(&r))))?;
    if workload.is_empty() {
        return Err(Failure::Infra("the workload is empty".into()));
    }
    check_arguments(workload).map_err(Failure::Infra)?;
    let n = workload.len();

    // The reference first (its phase began when the watchdog started),
    // then the candidate in a phase of its own.
    let reference_runs = run_cases(&reference, workload, costs, progress.clone())
        .map_err(|f| Failure::Infra(fault_detail("evaluating the reference", &f)))?;
    if let Some(p) = &progress {
        let limits = watchdog::limits_for_this_build(bench_phase_limits(workload));
        p.new_phase(n, limits, Instant::now());
    }
    let candidate_runs = run_cases(&candidate, workload, costs, progress)
        .map_err(|f| Failure::Infra(fault_detail("evaluating the candidate", &f)))?;

    let first_wrong = |runs: &[Evaluation]| -> Option<String> {
        workload
            .iter()
            .zip(runs)
            .enumerate()
            .find_map(|(i, (c, e))| {
                check_expect(&c.expect, &e.outcome)
                    .err()
                    .map(|m| format!("{}: {m}", label(workload, i)))
            })
            .or_else(|| (runs.len() != n).then(|| "the judge evaluated fewer cases".into()))
    };
    if let Some(m) = first_wrong(&reference_runs) {
        return Err(Failure::Infra(format!("the reference: {m}")));
    }
    if let Some(m) = first_wrong(&candidate_runs) {
        return Err(Failure::Candidate(m));
    }

    let r = Totals::of(&reference, &reference_runs, costs).map_err(Failure::Infra)?;
    let c = Totals::of(&candidate, &candidate_runs, costs).map_err(Failure::Infra)?;
    let lovelace = Costs::e7_to_lovelace;
    Ok(json!({
        "metrics": {
            "fee_ratio": ratio(r.total_fee_e7(), c.total_fee_e7()),
            "exec_fee_ratio": ratio(r.exec_fee_e7, c.exec_fee_e7),
            "ref_script_fee_lovelace": lovelace(c.ref_fee_e7),
            "cpu_mean": mean(c.cpu, c.n),
            "mem_mean": mean(c.mem, c.n),
            "cpu_max": c.cpu_max,
            "mem_max": c.mem_max,
            "script_bytes": c.script_bytes,
            "fits_tx": costs.fits_tx(ExUnits { cpu: c.cpu_max, mem: c.mem_max }),
        },
        "n": n,
        "reference": {
            "cpu_mean": mean(r.cpu, r.n),
            "mem_mean": mean(r.mem, r.n),
            "cpu_max": r.cpu_max,
            "mem_max": r.mem_max,
            "script_bytes": r.script_bytes,
            "ref_script_fee_lovelace": lovelace(r.ref_fee_e7),
        },
    }))
}

/// CB_SEED as u64; Err when absent or not a number.
pub fn seed_from_env() -> Result<u64, String> {
    match std::env::var("CB_SEED") {
        Err(std::env::VarError::NotPresent) => Err("CB_SEED is not set".into()),
        Err(std::env::VarError::NotUnicode(_)) => Err("CB_SEED is not a number".into()),
        Ok(s) => s
            .trim()
            .parse::<u64>()
            .map_err(|_| "CB_SEED is not a number (an integer from 0 to 2^64 - 1)".into()),
    }
}

/// Why a program file could not be read.
#[derive(Debug, Clone, PartialEq)]
pub enum FileError {
    /// Missing or unreadable, with the OS error. For the candidate the
    /// binaries publish only `cannot read candidate/program.flat.hex` (the
    /// candidate's failure, exit 1); for the reference it is infra.
    Unreadable(String),
    /// Larger than `MAX_PROGRAM_FILE`: the program's fault.
    TooLarge(Refusal),
}

/// Reads a program file, at most `MAX_PROGRAM_FILE` bytes of it.
pub fn read_program_file(path: &str) -> Result<Vec<u8>, FileError> {
    use std::io::Read;
    let file = std::fs::File::open(path)
        .map_err(|e| FileError::Unreadable(format!("cannot read {path}: {e}")))?;
    let mut bytes = Vec::new();
    file.take(MAX_PROGRAM_FILE + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| FileError::Unreadable(format!("cannot read {path}: {e}")))?;
    if bytes.len() as u64 > MAX_PROGRAM_FILE {
        return Err(FileError::TooLarge(Refusal {
            code: "too-large",
            detail: format!(
                "the file is over {MAX_PROGRAM_FILE} bytes; a program is at most 16384 bytes of flat"
            ),
        }));
    }
    Ok(bytes)
}

/// A panic's message can quote a submission: stderr gets only where it was,
/// at most 20 times.
pub fn quiet_panics(name: &'static str) {
    static PANICS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    std::panic::set_hook(Box::new(move |info| {
        if PANICS.fetch_add(1, std::sync::atomic::Ordering::Relaxed) < 20 {
            match info.location() {
                Some(l) => eprintln!("{name}: panic at {}:{}", l.file(), l.line()),
                None => eprintln!("{name}: panic"),
            }
        }
    }));
}
