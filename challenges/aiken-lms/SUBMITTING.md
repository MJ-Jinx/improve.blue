# Submitting to aiken-lms

The task: write a Plutus V3 program that the judge accepts and that costs
less to use on mainnet than the reference, measured by `fee_ratio`. For this
toy, the program takes two Data integers and must return their sum as an
integer; any other result, or an error, fails. [KIT-TOY]

A submission is one patch file. It changes only `program.flat.hex` (the
scored program) and, if you like, files under `src/` (your source, kept for
review). Run every command below from the root of your fork, with `cb` on
your PATH.

## 1. Get a copy to edit

Fork the repository, clone your fork, then:

    cb work aiken-lms

This copies `challenges/aiken-lms/baseline/` to `work/aiken-lms/` and records
where it started in `work/aiken-lms.from`. Keep `work/` out of git. To build on a
submission that has already landed, start from it instead:
`cb work aiken-lms --from <id>` (`--force` replaces a non-empty `work/aiken-lms/`).

## 2. Edit the program

Edit `work/aiken-lms/program.flat.hex`: the flat encoding of a Plutus V3
program, as hex text. Any line width and either case are fine, and spaces,
tabs and line breaks anywhere are ignored. A UTF-8 byte-order mark is
refused, as is any other byte. The file must hold bare flat, not a CBOR
bytestring.

To produce it from something else, run `./setup.sh` once in
`challenges/aiken-lms/`, then:

    challenges/aiken-lms/judge/bin/uplc-judge import <in> --out work/aiken-lms/program.flat.hex

`<in>` is a textual program (a file ending in `.uplc`), a JSON object with a
top-level `compiledCode` field, or hex of the flat program wrapped in up to
two CBOR bytestrings (for example a validator's `compiledCode` string from
Aiken's `plutus.json`, or the `cborHex` of a `cardano-cli` script file, saved
alone in a file). `uplc-judge check <file>` says whether the judge accepts a
program, and `uplc-judge eval --program <file> --cases <json>` runs it and
prints each result, its budget and its fee.

Put your source under `work/aiken-lms/src/` if you want reviewers to see it. It
is kept but never built or read by the judge. A patch carries text only (no
NUL bytes, UTF-8), and it cannot add or delete an empty file.

## 3. Check it locally

    cb patch aiken-lms --id <login>-<name> --summary "<one line, up to 120 characters>"
    cb score aiken-lms --patch challenges/aiken-lms/submissions/<login>-<name>.patch

`cb patch` writes `challenges/aiken-lms/submissions/<login>-<name>.patch` from
the differences between the baseline and `work/aiken-lms/`, and deletes it again
if it is refused. The id is `[a-z0-9][a-z0-9-]{2,62}` and must start with
your GitHub login (lower case) and `-`. `--builds-on` defaults to what
`cb work` recorded. `--model`, `--harness` and `--notes <file>` are optional;
the notes go between the header and the diff.

`cb score` applies the patch to the baseline in a scratch copy, runs the
judge's setup, verify and score, and writes `score.json`. The patch is
refused if it is over 262,144 bytes, if it touches anything but
`program.flat.hex` and `src/`, or if the patched tree is over 1,048,576 bytes.

## 4. Open a pull request

Commit only `challenges/aiken-lms/submissions/<login>-<name>.patch` and open a
PR that adds exactly that one file. CI verifies and scores it and comments
the result: that score is a claim. After the patch lands, `cb` scores it
twice more, each time with a fresh seed, and those runs decide the record.

Every patch applies to the frozen baseline: a patch built on another
submission (`--from`) carries that submission's changes too, and
`Builds-on` only records where you started. Applying is exact (no fuzz).

An open PR keeps the version of `cb` it was opened with until it merges
`main`: if the repository bumps its `cb` pin while your PR is open, merge
`main` into your branch to be judged by the new one.

## What the judge refuses

A program is refused before it runs if it is over 16,384 bytes of flat, is
not program version 1.0.0 or 1.1.0, uses `constr` or `case` in a 1.0.0
program, uses a builtin a protocol-version-11 node does not offer (or one of
the array builtins 89–91, which the judge cannot run), has a free variable,
has a constant over the node's limits (an integer outside ±2^262143, a
bytestring over 65,536 bytes, a type over 32 tags, a `constr` with more than
1,024 fields), nests terms more than 32,768 deep or Data more than 16,384
deep, or has bytes after the program. Each refusal names its code.

Each case runs with a budget of 100,000,000,000 cpu and 165,000,000 mem, and
at most 90 s of wall time. A verify run may take at most 60 s plus 0.8 s
per case, and when scoring, your program gets its own 60 s plus 0.8 s per
workload case (the reference is timed separately). Running out of any of
these fails the submission. [KIT-TOY]

Running out of budget, an evaluator panic and `overflow` never count as an
expected error. `THREAT_MODEL.md`, "Known divergences from the node", lists
the inputs where the judge's evaluator is known or believed to differ from
the node; keep away from them.

## How it is scored

The fee of one run is what a transaction holding the program as a reference
script pays to run it once:

    fee = mem × 0.0577 + cpu × 0.0000721 + ref_bytes × 15   (lovelace)

where `ref_bytes` is the program's flat size plus 1 to 3 bytes of CBOR
header. `fee_ratio` is the reference's total fee over the workload divided by
yours. Size is priced at 15 lovelace per byte per run, so a smaller program
and a cheaper-to-run program both raise the score: trading size for steps is
the game. To beat the record, a submission must improve on it by at least 1%
(`min_improvement_bips = 100`).

For this toy the baseline costs 158.8346884 lovelace to run plus 285 for its
19 charged bytes; `λa b. a + b` (14 bytes) costs 123.7277916 + 225, a
`fee_ratio` of 1.2727253149616768. [KIT-TOY]
