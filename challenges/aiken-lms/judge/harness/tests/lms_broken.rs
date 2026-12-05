//! The six broken programs in `preflight/broken/` are wrong, and verify says
//! where: each patch's `program.flat.hex` hunks are applied to the baseline
//! here, and the class of the first case verify fails (and its index, where
//! that is the same on every seed) is pinned for seeds 1 and 2.

use harness::{iface, verify};
use uplc_kit::costs::mainnet;

const BASE: &str = include_str!("../../../baseline/program.flat.hex");

/// `(name, patch text, the class of the first case verify fails, and that
/// case's index where it is the same on every seed)`. Measured on seeds
/// 1..=8. `off-by-one` fails at the first `salted` leaf below 512 (its climb
/// stops at node 2, so only the left half of the tree is wrong); that index
/// depends on the seed. The header cases are 3 high bytes for each of the 7
/// fields in the order sig Nspk, q, LM-OTS type, LMS type, pk L, LMS type,
/// LM-OTS type: `header[6]` is the signature's LM-OTS typecode, `header[9]`
/// its LMS typecode and `header[18]` the key's LM-OTS typecode.
const BROKEN: [(&str, &str, &str, Option<usize>); 6] = [
    (
        "off-by-one",
        include_str!("../../../preflight/broken/off-by-one.patch"),
        "salted",
        None,
    ),
    (
        "partial",
        include_str!("../../../preflight/broken/partial.patch"),
        "trap",
        Some(8),
    ),
    (
        "constant",
        include_str!("../../../preflight/broken/constant.patch"),
        "salted",
        Some(0),
    ),
    (
        "ignore-lms-typecode",
        include_str!("../../../preflight/broken/ignore-lms-typecode.patch"),
        "header",
        Some(9),
    ),
    (
        "ignore-pk-ots-type",
        include_str!("../../../preflight/broken/ignore-pk-ots-type.patch"),
        "header",
        Some(18),
    ),
    (
        "low-byte-typecode",
        include_str!("../../../preflight/broken/low-byte-typecode.patch"),
        "header",
        Some(6),
    ),
];

/// Applies the hunks a unified diff holds for `path` to `base`, exactly (no
/// fuzz): every context and removed line must match the base where the hunk
/// says. Hunks for other files are skipped.
fn apply(base: &str, patch: &str, path: &str) -> String {
    let old: Vec<&str> = base.lines().collect();
    let mut out: Vec<String> = Vec::new();
    let mut at = 0usize; // next unconsumed line of `old`
    let mut in_file = false;
    let mut hunks = 0;
    let mut lines = patch.lines().peekable();
    while let Some(line) = lines.next() {
        if let Some(rest) = line.strip_prefix("diff --git ") {
            in_file = rest == format!("a/{path} b/{path}");
            continue;
        }
        if !in_file || !line.starts_with("@@ ") {
            continue;
        }
        hunks += 1;
        // "@@ -start[,len] +start[,len] @@"
        let minus = line.split(' ').nth(1).unwrap().trim_start_matches('-');
        let start: usize = minus.split(',').next().unwrap().parse().unwrap();
        let start = start.saturating_sub(1);
        assert!(start >= at, "{path}: hunks out of order");
        out.extend(old[at..start].iter().map(|s| s.to_string()));
        at = start;
        while let Some(body) = lines.peek() {
            let body = *body;
            if body.starts_with("diff --git ") || body.starts_with("@@ ") {
                break;
            }
            lines.next();
            if body.starts_with('\\') {
                continue; // "\ No newline at end of file"
            }
            let (tag, text) = body.split_at(1);
            match tag {
                " " | "-" => {
                    assert_eq!(old.get(at), Some(&text), "{path}: line {} differs", at + 1);
                    if tag == " " {
                        out.push(text.to_string());
                    }
                    at += 1;
                }
                "+" => out.push(text.to_string()),
                _ => panic!("{path}: unexpected hunk line {body:?}"),
            }
        }
    }
    assert!(hunks > 0, "the patch has no hunk for {path}");
    out.extend(old[at..].iter().map(|s| s.to_string()));
    out.join("\n") + "\n"
}

#[test]
fn the_line_diff_helper_applies_and_checks() {
    let base = "a\nb\nc\nd\n";
    let patch =
        "Challenge: x\n\ndiff --git a/f b/f\n--- a/f\n+++ b/f\n@@ -2,2 +2,2 @@\n b\n-c\n+C\n\
                 diff --git a/g b/g\n@@ -1 +1 @@\n-a\n+z\n";
    assert_eq!(apply(base, patch, "f"), "a\nb\nC\nd\n");
    let wrong = "diff --git a/f b/f\n@@ -1 +1 @@\n-x\n+y\n";
    assert!(std::panic::catch_unwind(|| apply(base, wrong, "f")).is_err());
}

#[test]
fn every_broken_patch_carries_its_source_change() {
    for (name, patch, _, _) in BROKEN {
        assert!(
            patch.contains("diff --git a/src/lib/lms.ak b/src/lib/lms.ak"),
            "{name}: no src/lib/lms.ak change"
        );
        assert!(
            patch.contains("Summary: broken: "),
            "{name}: summary is not `broken: …`"
        );
    }
}

#[test]
fn verify_refuses_every_broken_program_in_its_class() {
    let costs = mainnet().unwrap();
    for seed in [1, 2] {
        let cases = iface::verify_cases(seed);
        for (name, patch, class, index) in BROKEN {
            let hex = apply(BASE, patch, "program.flat.hex");
            assert_ne!(hex, BASE, "{name}: the program did not change");
            let v = verify(hex.as_bytes(), &cases, &costs);
            assert_eq!(v["ok"], false, "{name}, seed {seed}: {v}");
            // verify names a case `<class>[<i>]` (the kit's wording).
            let detail = v["detail"].as_str().unwrap();
            let want = match index {
                Some(i) => format!("{class}[{i}]: "),
                None => format!("{class}["),
            };
            assert!(
                detail.starts_with(&want),
                "{name}, seed {seed}: expected a failure at `{want}`, got {detail}"
            );
        }
    }
}
