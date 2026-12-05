//! Wall-clock limits for a judge process, and its one print path.
//!
//! The evaluation budget does not bound evaluation time: the `uplc` crate
//! copies a list at every `mkCons`, so a loop that conses onto a list until
//! the cap stops it takes about 19 s on an M-series Mac in release, against
//! about 0.1 s for other loops to the same cap (`harness/tests/time_limits.rs`
//! measures them). A thread cannot be killed, so when a limit trips the
//! watchdog prints the process's one JSON object and exits the process.
//!
//! Exactly one JSON object reaches stdout: every output goes through
//! [`emit_and_exit`], which holds a lock while it prints and exits. Whoever
//! takes the lock first prints and ends the process; anyone else blocks on
//! the lock until the process is gone.

use serde_json::Value;
use std::io::Write;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// The longest one case may run. The slowest legitimate case measured — a
/// loop consing onto a list until the evaluation cap stops it — took 19.3 s
/// (M-series Mac, release); CI runners are slower, so the limit is over 4×
/// that. It never exceeds the run's total (`TimeLimits::for_cases`).
pub const CASE_WALL_LIMIT: Duration = Duration::from_secs(90);
/// The fixed part of a run's total: process start, reading, checking.
pub const TOTAL_WALL_BASE: Duration = Duration::from_secs(60);
/// The total grows by this much per case evaluated: 4 × 0.198 s, the
/// slowest honest case measured (the same mkCons loop stopped at the
/// per-transaction limit, the most an honest case can spend on mainnet).
pub const TOTAL_WALL_PER_CASE: Duration = Duration::from_millis(800);
/// How often the watchdog looks.
const POLL: Duration = Duration::from_millis(20);

/// The two limits a watchdog enforces.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    pub case: Duration,
    pub total: Duration,
}

/// How a run's limits are set: the per-case limit, and a total of
/// `base + n × per_case` for a run that evaluates n cases. A challenge whose
/// honest cases are heavier sets its own in its adapter (`iface::TIME_LIMITS`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimeLimits {
    pub case: Duration,
    pub base: Duration,
    pub per_case: Duration,
}

impl TimeLimits {
    /// 90 s per case; 60 s + 0.8 s per case in total.
    pub const DEFAULT: TimeLimits = TimeLimits {
        case: CASE_WALL_LIMIT,
        base: TOTAL_WALL_BASE,
        per_case: TOTAL_WALL_PER_CASE,
    };

    /// The limits for a run that evaluates `n` cases: total `base + n ×
    /// per_case` (saturating), and the per-case limit, never above the total.
    pub fn for_cases(&self, n: usize) -> Limits {
        let n = u32::try_from(n).unwrap_or(u32::MAX);
        let total = self.base.saturating_add(self.per_case.saturating_mul(n));
        Limits {
            case: self.case.min(total),
            total,
        }
    }
}

/// Which case is running, as the evaluation loop reports it.
#[derive(Debug, Default)]
pub struct Progress {
    state: Mutex<State>,
}

#[derive(Debug, Default)]
struct State {
    /// Added to every index `begin` is given (a caller running several sets
    /// of cases numbers them as one sequence).
    base: usize,
    /// When the current phase began and its limits (`None`: not watched).
    phase: Option<(Instant, Limits)>,
    /// The case running and when it began.
    running: Option<(usize, Instant)>,
    /// The last case that began in this phase.
    last: Option<usize>,
}

impl Progress {
    pub fn new() -> Arc<Progress> {
        Arc::new(Progress::default())
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        // Nothing panics while holding the lock; a poisoned one is still sound.
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// A new phase begins at `started`, with its own `limits`: its total
    /// counts from `started`, and `begin(i)` records case `base + i`. No
    /// case of the new phase has begun yet.
    pub fn new_phase(&self, base: usize, limits: Limits, started: Instant) {
        let mut s = self.state();
        s.base = base;
        s.phase = Some((started, limits));
        s.running = None;
        s.last = None;
    }

    /// Case `i` (plus the base) begins now.
    pub fn begin(&self, i: usize) {
        let mut s = self.state();
        let i = s.base.saturating_add(i);
        s.running = Some((i, Instant::now()));
        s.last = Some(i);
    }

    /// The running case has ended.
    pub fn end(&self) {
        self.state().running = None;
    }

    /// Whether a limit of the current phase has tripped at `now`. A zero
    /// limit has always tripped.
    pub fn tripped(&self, now: Instant) -> Option<Trip> {
        let s = self.state();
        let (started, limits) = s.phase?;
        let over = |since: Instant, limit: Duration| {
            limit.is_zero() || now.saturating_duration_since(since) > limit
        };
        if let Some((i, since)) = s.running {
            if over(since, limits.case) {
                return Some(Trip { case: Some(i) });
            }
        }
        over(started, limits.total).then_some(Trip { case: s.last })
    }
}

/// A limit tripped while `case` was running, or was the last to begin in
/// the phase (`None`: before any case of the phase began).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Trip {
    pub case: Option<usize>,
}

static PRINT: Mutex<()> = Mutex::new(());

/// Prints `v` on one line of stdout and exits the process with `code`.
/// The process's one print path: the first caller prints and exits; any
/// other caller blocks here until the process has exited.
pub fn emit_and_exit(code: u8, v: &Value) -> ! {
    let _only = PRINT.lock().unwrap_or_else(|e| e.into_inner());
    let mut out = std::io::stdout().lock();
    // Nothing more can be done if stdout is gone; the exit code still says it.
    let _ = writeln!(out, "{v}");
    let _ = out.flush();
    std::process::exit(code.into())
}

/// Starts the watchdog on a first phase that begins now with `limits` (a
/// caller with several phases starts the next with `Progress::new_phase`).
/// It looks at once, then every 20 ms: when the phase's total or a case's
/// limit trips, `on_trip` builds the exit code and object, and
/// `emit_and_exit` prints it. Err when its thread cannot start: the caller
/// must not run unwatched.
pub fn watch(
    progress: Arc<Progress>,
    limits: Limits,
    on_trip: impl FnOnce(Trip) -> (u8, Value) + Send + 'static,
) -> Result<(), String> {
    progress.new_phase(0, limits, Instant::now());
    std::thread::Builder::new()
        .name("watchdog".into())
        .spawn(move || loop {
            if let Some(trip) = progress.tripped(Instant::now()) {
                let (code, v) = on_trip(trip);
                emit_and_exit(code, &v);
            }
            std::thread::sleep(POLL);
        })
        .map(|_| ())
        .map_err(|e| format!("the judge could not start its watchdog: {e}"))
}

/// `limits`, or in a debug build (tests only) the limits in milliseconds
/// named by `UPLC_KIT_TEST_LIMITS_MS=<case>,<total>`. Release builds ignore
/// the variable.
pub fn limits_for_this_build(limits: Limits) -> Limits {
    if !cfg!(debug_assertions) {
        return limits;
    }
    let Ok(v) = std::env::var("UPLC_KIT_TEST_LIMITS_MS") else {
        return limits;
    };
    let ms: Vec<u64> = v.split(',').filter_map(|s| s.trim().parse().ok()).collect();
    match ms.as_slice() {
        [case, total] => Limits {
            case: Duration::from_millis(*case),
            total: Duration::from_millis(*total),
        },
        _ => limits,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const L: Limits = Limits {
        case: Duration::from_secs(10),
        total: Duration::from_secs(100),
    };

    #[test]
    fn a_case_or_the_whole_phase_over_its_limit_trips() {
        let p = Progress::new();
        let s = |n: u64| Duration::from_secs(n);
        // Not watched yet: nothing trips.
        assert_eq!(p.tripped(Instant::now() + s(1_000)), None);
        let t0 = Instant::now();
        p.new_phase(0, L, t0);
        assert_eq!(p.tripped(t0 + s(50)), None);
        // Over the total before any case: no case to name.
        assert_eq!(p.tripped(t0 + s(101)), Some(Trip { case: None }));
        // Taken just before the case begins: `since + 10 s` is within its limit.
        let since = Instant::now();
        p.begin(3);
        assert_eq!(p.tripped(since + s(10)), None);
        assert_eq!(p.tripped(since + s(11)), Some(Trip { case: Some(3) }));
        // A case that ended does not trip; the total still names the last one.
        p.end();
        assert_eq!(p.tripped(since + s(11)), None);
        assert_eq!(p.tripped(t0 + s(101)), Some(Trip { case: Some(3) }));
        // A second phase: its own total from its own start, its own numbering,
        // and no case of it has begun yet.
        let t1 = t0 + s(90);
        p.new_phase(64, L, t1);
        assert_eq!(p.tripped(t0 + s(150)), None);
        assert_eq!(p.tripped(t1 + s(101)), Some(Trip { case: None }));
        p.begin(2);
        assert_eq!(
            p.tripped(Instant::now() + s(11)),
            Some(Trip { case: Some(66) })
        );
        // A zero limit has always tripped.
        let zero = Limits {
            case: s(10),
            total: Duration::ZERO,
        };
        let t2 = Instant::now();
        p.new_phase(0, zero, t2);
        assert_eq!(p.tripped(t2), Some(Trip { case: None }));
    }

    #[test]
    fn the_total_scales_with_the_cases_and_bounds_the_case_limit() {
        // 4 × 19.3 s (the slowest loop to the cap) and 4 × 0.198 s.
        const { assert!(CASE_WALL_LIMIT.as_millis() >= 4 * 19_300) };
        const { assert!(TOTAL_WALL_PER_CASE.as_millis() >= 4 * 198) };
        let t = TimeLimits::DEFAULT;
        let secs = |n| t.for_cases(n).total.as_secs_f64();
        // The toy's verify; each of the toy's two bench phases; the largest
        // honest run.
        assert_eq!(secs(38), 90.4);
        assert_eq!(secs(64), 111.2);
        assert_eq!(secs(3_201), 2_620.8);
        // The judge's own message beats cb's one-hour timeout only while the
        // run's limits sum to at most an hour: verify up to 4,425 cases, bench
        // (two phases) up to a workload of 2,175.
        assert!(secs(4_425) <= 3_600.0 && secs(4_426) > 3_600.0);
        assert!(2.0 * secs(2_175) <= 3_600.0 && 2.0 * secs(2_176) > 3_600.0);
        assert_eq!(t.for_cases(38).case, CASE_WALL_LIMIT);
        // A small run's per-case limit is its total.
        assert_eq!(t.for_cases(1).case, Duration::from_millis(60_800));
        assert_eq!(t.for_cases(0).total, TOTAL_WALL_BASE);
        // Saturates: u32::MAX cases × 0.8 s, never a wrap to a small limit.
        assert!(t.for_cases(usize::MAX).total > Duration::from_secs(3_000_000_000));
    }
}
