//! The stateful-lock wrapper (`judge/wrapper/`) and its cases
//! (`iface::wrapper_cases`): the baseline inside the wrapper accepts every
//! signed spend, the wrapper refuses a spend that breaks any of its checks,
//! `bench` reports `fidelity_wrapper_fee`, and a wrong verifier gets the
//! reason instead of a fee.

use harness::iface::{self, lock_datum, lock_message, lock_spends, LockSpend};
use harness::lms;
use harness::{bench_then_wrapper, wrapper_metric};
use pallas_primitives::conway::PlutusData;
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;
use serde_json::Value;
use uplc_kit::context::OutDatum;
use uplc_kit::costs::mainnet;
use uplc_kit::data;
use uplc_kit::eval::{evaluate_cases, Outcome};
use uplc_kit::program::read_program;

const BASE: &[u8] = include_bytes!("../../../baseline/program.flat.hex");
const WRAPPER_HEX: &[u8] = include_bytes!("../../wrapper/wrapper.flat.hex");
const WRAPPER_TEXT: &str = include_str!("../../wrapper/wrapper.uplc");
const WRAPPER_FILE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../wrapper/wrapper.flat.hex");

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn program(src: &str) -> String {
    let p = uplc::parser::program(src).unwrap().to_debruijn().unwrap();
    hex(&p.to_flat().unwrap())
}

/// The baseline inside the wrapper on each context.
fn wrapped_data(contexts: Vec<PlutusData>) -> Vec<Outcome> {
    let c = mainnet().unwrap();
    let base = read_program(BASE, &c).unwrap();
    let wrapper = read_program(WRAPPER_HEX, &c).unwrap();
    let args: Vec<_> = contexts.into_iter().map(|d| vec![d]).collect();
    evaluate_cases(&base, Some(&wrapper), &args, &c, c.eval_cap())
        .unwrap()
        .into_iter()
        .map(|e| e.outcome)
        .collect()
}

/// The baseline inside the wrapper on each spend's context.
fn wrapped(spends: &[LockSpend]) -> Vec<Outcome> {
    wrapped_data(spends.iter().map(|s| s.context.to_data()).collect())
}

fn fields(d: &PlutusData) -> Vec<PlutusData> {
    match d {
        PlutusData::Constr(c) => c.fields.iter().cloned().collect(),
        other => panic!("not a constr: {other:?}"),
    }
}

/// The baseline alone on what the wrapper passes it: (B pk, B msg, redeemer).
fn bare(spends: &[LockSpend]) -> Vec<(Outcome, i64, i64)> {
    let c = mainnet().unwrap();
    let base = read_program(BASE, &c).unwrap();
    let args: Vec<_> = spends
        .iter()
        .map(|s| {
            let ctx = &s.context;
            let pk = match ctx.datum.as_ref().unwrap() {
                PlutusData::Constr(d) => d.fields[0].clone(),
                other => panic!("not a constr: {other:?}"),
            };
            let msg = lock_message(&ctx.own_ref, &ctx.outputs);
            vec![pk, data::bytes(&msg), ctx.redeemer.clone()]
        })
        .collect();
    evaluate_cases(&base, None, &args, &c, c.eval_cap())
        .unwrap()
        .into_iter()
        .map(|e| (e.outcome, e.used.cpu, e.used.mem))
        .collect()
}

fn refused(o: &Outcome) -> bool {
    matches!(
        o,
        Outcome::Error {
            budget_exceeded: false,
            ..
        }
    )
}

#[test]
fn the_wrapper_text_is_its_flat_hex() {
    let committed: String = String::from_utf8(WRAPPER_HEX.to_vec())
        .unwrap()
        .split_whitespace()
        .collect();
    assert_eq!(program(WRAPPER_TEXT), committed);
    assert!(!WRAPPER_TEXT.contains("KIT-TOY"));
}

#[test]
fn the_cases_are_four_spends_drawn_as_documented() {
    let (key, spends) = lock_spends(1);
    let mut rng = ChaCha20Rng::seed_from_u64(1 ^ 0x5752_4150);
    let pk = lms::Key::generate(&mut rng).pk;
    let leaves = lms::shuffled_leaves(&mut rng);
    assert_eq!(key.pk, pk);
    assert_eq!(spends.len(), iface::WRAPPER_CASES);
    for (k, s) in spends.iter().enumerate() {
        let ctx = &s.context;
        assert_eq!(s.q, leaves[k]);
        assert_eq!(s.next_index, leaves[k].saturating_sub(k as u32));
        assert_eq!(ctx.own_ref.index, 0);
        assert_eq!(ctx.fee, 300_000);
        assert!(ctx.signatories.is_empty());
        assert_eq!(ctx.datum, Some(lock_datum(&pk, s.next_index)));
        assert_eq!(ctx.inputs.len(), 1);
        assert_eq!(ctx.inputs[0].0, ctx.own_ref);
        assert_eq!(ctx.inputs[0].1.lovelace, 5_000_000);
        assert_eq!(
            ctx.inputs[0].1.datum,
            OutDatum::Inline(lock_datum(&pk, s.next_index))
        );
        assert_eq!(ctx.outputs.len(), 2);
        assert_eq!(ctx.outputs[0].address, ctx.inputs[0].1.address);
        assert_eq!(ctx.outputs[0].lovelace, 5_000_000);
        assert_eq!(
            ctx.outputs[0].datum,
            OutDatum::Inline(lock_datum(&pk, s.q + 1))
        );
        assert_eq!(ctx.outputs[1].lovelace, 1_000_000);
        assert_eq!(ctx.outputs[1].datum, OutDatum::None);
        let msg = lock_message(&ctx.own_ref, &ctx.outputs);
        assert_eq!(msg.len(), 32);
        let sig = bytes_of(&ctx.redeemer);
        hbs_lms::verify::<hbs_lms::Sha256_256>(&msg, &sig, &pk).unwrap();
        assert_eq!(u32::from_be_bytes(sig[4..8].try_into().unwrap()), s.q);
    }
    // Deterministic, and what wrapper_cases returns.
    assert_eq!(lock_spends(1).1, spends);
    assert_eq!(
        iface::wrapper_cases(1),
        spends
            .iter()
            .map(|s| harness::WrapperCase {
                context: s.context.to_data()
            })
            .collect::<Vec<_>>()
    );
}

fn bytes_of(d: &PlutusData) -> Vec<u8> {
    match d {
        PlutusData::BoundedBytes(b) => b.to_vec(),
        other => panic!("not bytes: {other:?}"),
    }
}

#[test]
fn the_wrapper_accepts_every_signed_spend() {
    let (_, spends) = lock_spends(1);
    assert_eq!(wrapped(&spends), vec![Outcome::Unit; 4]);
}

#[test]
fn the_wrapper_refuses_tampered_spends() {
    let (mut key, spends) = lock_spends(1);
    let s0 = &spends[0];
    let (q, pk) = (s0.q, key.pk.clone());
    // Case 0 spends at exactly next_index.
    assert_eq!(s0.next_index, q);
    let resign = |key: &mut lms::Key, s: &mut LockSpend, at: u32| {
        let msg = lock_message(&s.context.own_ref, &s.context.outputs);
        s.context.redeemer = data::bytes(&key.sign_at(at, &msg));
    };

    // (a) the lock's next_index is past q: an index already used (step 5).
    let mut a = s0.clone();
    a.context.datum = Some(lock_datum(&pk, q + 1));
    a.context.inputs[0].1.datum = OutDatum::Inline(lock_datum(&pk, q + 1));

    // (b) the continuing output's next_index is q + 2, signed over as it
    // stands: the signature is valid, the new state is not i + 1 (step 6).
    let mut b = s0.clone();
    b.context.outputs[0].datum = OutDatum::Inline(lock_datum(&pk, q + 2));
    resign(&mut key, &mut b, q);

    // (c) the payee's output changed after signing (steps 3-5: the
    // signature no longer covers the outputs).
    let mut c = s0.clone();
    c.context.outputs[1].lovelace += 1;

    // (d) a signature of the same message at another leaf: q - 1, below
    // next_index (a replay of a used leaf, step 5), or q + 1 when q is 0
    // (its new state would be q + 2, step 6).
    let mut d = s0.clone();
    let other = if q > 0 { q - 1 } else { q + 1 };
    resign(&mut key, &mut d, other);
    assert_ne!(d.context.redeemer, s0.context.redeemer);

    // The re-signed control is accepted: what (b) and (d) change is the
    // only reason they fail.
    let mut control = s0.clone();
    resign(&mut key, &mut control, q);

    let all = [a, b, c, d, control];
    // What the verifier alone returns on each: (a) and (b) are validly
    // signed at q, (c) is not a valid signature, (d) is signed at `other`.
    let i: Vec<Outcome> = bare(&all).into_iter().map(|(o, _, _)| o).collect();
    let int = |n: i64| Outcome::Int(n.into());
    assert_eq!(
        i,
        [
            int(q.into()),
            int(q.into()),
            int(-1),
            int(other.into()),
            int(q.into())
        ]
    );
    let got = wrapped(&all);
    for (name, o) in ["a", "b", "c", "d"].iter().zip(&got) {
        assert!(refused(o), "({name}) {o:?}");
    }
    assert_eq!(got[4], Outcome::Unit);
}

/// What the wrapper adds to the bare call on `wrapper_cases(1)`: the
/// numbers in the README's "Fidelity" section.
#[test]
fn the_wrapper_overhead_on_seed_1() {
    let c = mainnet().unwrap();
    let (_, spends) = lock_spends(1);
    let base = read_program(BASE, &c).unwrap();
    let wrapper = read_program(WRAPPER_HEX, &c).unwrap();
    let args: Vec<_> = spends.iter().map(|s| vec![s.context.to_data()]).collect();
    let wrapped: Vec<(i64, i64)> = evaluate_cases(&base, Some(&wrapper), &args, &c, c.eval_cap())
        .unwrap()
        .iter()
        .map(|e| (e.used.cpu, e.used.mem))
        .collect();
    let bare: Vec<(i64, i64)> = bare(&spends)
        .iter()
        .map(|(_, cpu, mem)| (*cpu, *mem))
        .collect();
    // Every case: the wrapper adds 43,892,718 cpu and 25,366 mem to the
    // bare call (the context's reads, serialiseData and blake2b_256 of a
    // fixed-shape list, the three checks).
    let added: Vec<(i64, i64)> = wrapped
        .iter()
        .zip(&bare)
        .map(|(w, b)| (w.0 - b.0, w.1 - b.1))
        .collect();
    assert_eq!(added, vec![(43_892_718, 25_366); 4]);
    assert_eq!(
        wrapped,
        [
            (3_437_617_060, 6_474_203),
            (3_195_713_620, 6_202_163),
            (3_619_044_640, 6_678_233),
            (3_437_617_060, 6_474_203)
        ]
    );
    assert_eq!(wrapper.flat.len(), 210);
    let m = wrapper_metric(BASE, WRAPPER_HEX, &iface::wrapper_cases(1), &c);
    let fee = m["fidelity_wrapper_fee"].as_f64().unwrap();
    let exec = m["fidelity_wrapper_exec_fee"].as_f64().unwrap();
    assert!((fee - 650_347.581_499_5).abs() < 1e-6, "{m:?}");
    assert!((exec - 619_342.581_499_5).abs() < 1e-6, "{m:?}");
    // The reference-script part: 15 lovelace per byte of each script with
    // its CBOR header, 1,852 + 3 and 210 + 2 bytes.
    assert!((fee - exec - 31_005.0).abs() < 1e-6, "{m:?}");
}

/// Step 5 (B34): a verifier's -1 never unlocks, whatever the datum says. A
/// lock whose datum has `next_index = -5`: a spend the bare verifier answers
/// -1 for, carrying the lock on with `I 0` (= -1 + 1, so steps 5's
/// `i >= next_index` and 6 alone would accept it), is refused; the same
/// lock with the valid signature at leaf q still unlocks.
#[test]
fn a_negative_index_never_unlocks() {
    let (_, spends) = lock_spends(1);
    let s0 = &spends[0];
    let pk = data::bytes(&lock_spends(1).0.pk);
    let state = |n: i64| data::constr(0, vec![pk.clone(), data::int(&n.into())]);
    let mut valid = s0.clone();
    valid.context.datum = Some(state(-5));
    valid.context.inputs[0].1.datum = OutDatum::Inline(state(-5));
    // The outputs change after signing, so the signature no longer covers
    // them, and the new state is what -1 would ask for.
    let mut forged = valid.clone();
    forged.context.outputs[0].datum = OutDatum::Inline(state(0));
    let bare: Vec<Outcome> = bare(&[forged.clone(), valid.clone()])
        .into_iter()
        .map(|(o, _, _)| o)
        .collect();
    assert_eq!(bare, [Outcome::Int((-1).into()), Outcome::Int(s0.q.into())]);
    let got = wrapped(&[forged, valid]);
    assert!(refused(&got[0]), "{:?}", got[0]);
    assert_eq!(got[1], Outcome::Unit);
}

/// (e) The spent input's reference changed after signing (`own_ref.index`
/// 1): the signature no longer covers it, so the verifier answers -1 and
/// the wrapper refuses; the same spend re-signed over the new reference
/// unlocks.
#[test]
fn the_wrapper_refuses_another_own_ref() {
    let (mut key, spends) = lock_spends(1);
    let mut moved = spends[0].clone();
    moved.context.own_ref.index = 1;
    moved.context.inputs[0].0.index = 1;
    let mut control = moved.clone();
    let msg = lock_message(&control.context.own_ref, &control.context.outputs);
    control.context.redeemer = data::bytes(&key.sign_at(control.q, &msg));
    let all = [moved, control];
    let bare: Vec<Outcome> = bare(&all).into_iter().map(|(o, _, _)| o).collect();
    assert_eq!(
        bare,
        [Outcome::Int((-1).into()), Outcome::Int(spends[0].q.into())]
    );
    let got = wrapped(&all);
    assert!(refused(&got[0]), "{:?}", got[0]);
    assert_eq!(got[1], Outcome::Unit);
}

/// Step 1: a spend without a datum (`Nothing = Constr 1 []` in the script
/// info) is an error, before the candidate is called.
#[test]
fn the_wrapper_refuses_a_spend_without_a_datum() {
    let (_, spends) = lock_spends(1);
    let mut none = spends[0].context.clone();
    none.datum = None;
    let ctx = none.to_data();
    assert_eq!(fields(&fields(&ctx)[2])[1], data::constr(1, vec![]));
    let got = wrapped_data(vec![ctx]);
    assert!(refused(&got[0]), "{:?}", got[0]);
}

/// Step 1: the script info must be `SpendingScript` (`Constr 1`); the same
/// fields under another purpose's tag are refused.
#[test]
fn the_wrapper_refuses_another_script_purpose() {
    let (_, spends) = lock_spends(1);
    let ctx = spends[0].context.to_data();
    let with_purpose = |tag: u64| {
        let mut f = fields(&ctx);
        f[2] = data::constr(tag, fields(&f[2]));
        data::constr(0, f)
    };
    let got = wrapped_data(vec![with_purpose(1), with_purpose(0), with_purpose(3)]);
    assert_eq!(got[0], Outcome::Unit);
    assert!(refused(&got[1]) && refused(&got[2]), "{got:?}");
}

#[test]
fn bench_reports_the_wrapper_fee() {
    let c = mainnet().unwrap();
    let v = bench_then_wrapper(
        BASE,
        BASE,
        &iface::workload(1000),
        &c,
        None,
        |_| {},
        WRAPPER_FILE,
        || iface::wrapper_cases(1000),
    )
    .unwrap();
    let m = &v["metrics"];
    // The score is the plain bench's (pinned in lms_iface).
    assert_eq!(m["fee_ratio"], 1.0);
    assert_eq!(m["script_bytes"], 1852);
    assert_eq!(m.get("fidelity_wrapper_error"), None, "{m}");
    let fee = m["fidelity_wrapper_fee"].as_f64().unwrap();
    let exec = m["fidelity_wrapper_exec_fee"].as_f64().unwrap();
    // First run: in (600,000, 2,000,000); pinned since.
    assert!((fee - 646_205.037_012_7).abs() < 1e-6, "{m}");
    assert!((exec - 615_200.037_012_7).abs() < 1e-6, "{m}");
}

#[test]
fn a_wrong_verifier_gets_an_error_not_a_fee() {
    let c = mainnet().unwrap();
    let zero = program("(program 1.1.0 (lam a (lam b (lam c (con integer 0)))))");
    let m = wrapper_metric(zero.as_bytes(), WRAPPER_HEX, &iface::wrapper_cases(1), &c);
    assert_eq!(m["fidelity_wrapper_fee"], Value::Null);
    assert_eq!(m["fidelity_wrapper_exec_fee"], Value::Null);
    let e = m["fidelity_wrapper_error"].as_str().unwrap();
    assert!(e.starts_with("case 0:"), "{e}");
}
