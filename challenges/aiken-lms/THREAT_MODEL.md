# Threat model

Required before launch; reviewed in the PR that opens the challenge.
Answer every question. "N/A" needs a reason.

## How could a wrong answer pass the verifier?

- Finite or reusable inputs (is the input set fresh per run? how many?): Fresh. Each verify run has 38 cases: 5 fixed edge cases, 32 salted pairs drawn from `CB_SEED` (ChaCha20, a seed `cb` draws per run and records afterwards), and 1 malformed argument (a bytestring where an integer belongs, which must fail with an evaluation error). The 64 workload cases that `bench` scores are drawn from the same seed by a different stream, and the candidate must be right on every one. A constant program fails the first edge case (it returns 0 where 5 is expected); a partial one that returns `a` also fails it (2). [KIT-TOY]
- Caching or precomputation (can a table or memo pay off without knowing the seed?): No. The salted values range over [−2^62, 2^62); a table keyed on them cannot fit 16,384 bytes, and a program right only on small values fails the salted cases (`a_program_right_only_on_the_fixed_cases_fails_the_salted_ones`). [KIT-TOY]
- Reading the reference, oracle, seed or expected output: Not possible. The submission is data: the judge decodes `candidate/program.flat.hex` and evaluates it with only the case's arguments. A Plutus program has no I/O, so it cannot read files, the seed, the reference or the expected values. The judge never builds, runs or reads `src/`.
- Timing tricks (detecting the benchmark, doing less work when measured): N/A. The score is the execution budget the evaluator counts (cpu and mem units, deterministic for a program and its arguments) and the program's size, not wall time. Verify and bench evaluate the same way, and the program cannot tell which is running.
- Writing the score file directly, or editing anything outside the editable paths: Not possible. A submission is one patch that may touch only `program.flat.hex` and `src/` in the baseline tree; the gate refuses anything else, and the patched tree is scored by the trusted `judge/` built by `setup.sh`. The program runs inside the evaluator and writes nothing.

### What the judge defends against

- Hostile program bytes. The file is parsed as hex (a BOM or any foreign byte is refused with its offset); the flat bytes are capped at 16,384 before decoding; a bounds-checked reading refuses what the node's decoder refuses and terms nested past 32,768 or Data past 16,384 before the `uplc` crate decodes; reading, decoding and evaluation run on a guarded thread with a 1 GiB stack, so nothing crashes the judge: a panic while reading or decoding the program is reported as `judge-fault` (the judge's failure), and a panic in the evaluator as `evaluator-panic`, which fails the candidate's case. `judge/cost-model/NODE_LIMITS.md` lists every rule and its test.
- Time. The evaluation budget (100,000,000,000 cpu, 165,000,000 mem per case) does not bound wall time, so a watchdog stops a case after 90 s, a verify run after 60 s + 0.8 s per case, and each program in bench after 60 s + 0.8 s per workload case, printing one JSON object. A trip while the candidate runs fails the candidate; a trip while the reference runs is infrastructure. `cb` itself stops a run after 3,600 s (as infrastructure); the judge's limits stay within that for verify up to 4,425 cases and for bench workloads up to 2,175 cases (the candidate's limit starts when the reference ends, so it can trip as late as 120 s + 1.6 s per workload case). [KIT-TOY]
- A missing or unreadable `candidate/program.flat.hex` is the submission's failure (`cannot read candidate/program.flat.hex`, exit 1), not infrastructure.
- Memory: the judge sets no memory limit of its own. Results over 4,096 bytes are kept as digests, and the evaluator's memory is bounded only by the budget and the time limits.
- Text in published JSON. Refusal details and evaluator errors are fixed text and numbers per kind, never text from the program; verify and bench describe a wrong result only by a small integer (at most 100 digits), a boolean, or its kind and size.
- An expected error is matched by its fixed error code against `EVALUATION_ERROR_CODES` (`judge/kit/src/eval.rs`). An evaluator panic (`evaluator-panic`), `overflow` (raised at the pinned evaluator's own representation limits) and running out of budget never count as an expected error: the case fails. A result the judge cannot print is still a successful result, shown as fixed text, never an error.
- Declared data is not verified: a patch's `Summary`, `Model`, `Harness` and `Builds-on` are what the submitter wrote. `Builds-on` must name `baseline` or a landed id, but nothing checks that the work really started there.

## Does the benchmark interface match real use?

Partly. The program takes Data arguments, as an on-chain script does (Ruling 7), and is evaluated as Plutus V3 at protocol version 11 with the 350 mainnet cost-model parameters, the mainnet prices and the reference-script fee of 15 lovelace per byte. The toy's interface, two Data integers in and their sum out, is not a validator: a real challenge's script receives a `ScriptContext`. This kit has no wrapper that runs the candidate inside a validator. [KIT-TOY]

## What is the known bound or headroom?

For the toy, `λa b. a + b` (14 bytes) has `fee_ratio` 1.2727253149616768 against the 18-byte baseline; no lower bound is claimed. [KIT-TOY]

## What does a large outlier (+100%) trigger?

Promoted automatically (design decision 7); the verifier's case classes are the only guard.

- Who reviews: nobody before promotion; the maintainer reads the landed patch and its `src/` afterwards. [KIT-TOY]

## Known judge limits

- Run-time node bounds are checked only by the Haskell differential (`judge/differential/`, on Linux x86_64 in GitHub Actions). On mainnet, an integer outside ±2^262143 or a bytestring over 65,536 bytes passed to an arithmetic or bytestring builtin fails; the `uplc` crate has no hook for these bounds, so the judge checks them only on constants and arguments (`judge/cost-model/NODE_LIMITS.md`, "The gap"). Running the differential before a submission is promoted is the job of the challenge repository's workflows, not of this kit.
- The differential compares a result exactly only when it is an integer, bool, unit, bytestring or Data; any other result is "not compared", never agreement.
- The cost model is pinned at protocol version 11, epoch 671 (`judge/cost-model/SOURCE.md`). `check-koios.sh` detects drift; it does not re-pin.
- The judge evaluates with the `uplc` crate 1.1.24, not the node. Builtins the crate cannot run (the array builtins 89–91) and constants it cannot decode (arrays, and BLS12-381 constants of any type, even inside an empty list) are refused when the program is read, though mainnet accepts arrays.

### Known divergences from the node

Each row is what the pinned evaluator does, as `the_documented_divergences_are_what_the_evaluator_does` and `every_error_code_is_the_start_of_its_message` in `judge/kit/src/eval.rs` show. What the node does is believed, not measured: none of the rows has been checked against the node's evaluator. The first CI run of the Haskell differential (`judge/differential/`) will check them.

1. `constrData` with a tag below 0 or of 2^64 or more, e.g. `(program 1.1.0 [[(builtin constrData) (con integer -1)] (con (list data) [])])`, or the same with `18446744073709551616`: the pinned evaluator fails with `overflow`. The node is believed to succeed.
2. `expModInteger` with a base or an exponent outside [−2^8191, 2^8191 − 1] (and a modulus other than 1), e.g. `(program 1.1.0 [[[(builtin expModInteger) (con integer <2^8191>)] (con integer 1)] (con integer 7)])`, with 2^8191 written out in decimal: the pinned evaluator fails with `overflow`. The node is believed to succeed.
3. `sliceByteString` with a start or a length of 2^64 or more, e.g. `(program 1.1.0 [[[(builtin sliceByteString) (con integer 18446744073709551616)] (con integer 1)] (con bytestring #0000)])` or `(program 1.1.0 [[[(builtin sliceByteString) (con integer 0)] (con integer 18446744073709551616)] (con bytestring #0000)])`: the pinned evaluator panics, the judge reports `evaluator-panic`, and the case fails. The node is believed to return a bytestring (empty, or the whole of it). A negative start or length is not a divergence: it is taken as 0.
4. `shiftByteString` or `rotateByteString` by an amount outside the signed 64-bit range [−2^63, 2^63 − 1], e.g. `(program 1.1.0 [[(builtin shiftByteString) (con bytestring #00)] (con integer 9223372036854775808)])`: the pinned evaluator fails with `error-term`, an accepted code. The node is believed to fail too.
5. `expModInteger` with a modulus above 2^8191 − 1, e.g. `(program 1.1.0 [[[(builtin expModInteger) (con integer 2)] (con integer 1)] (con integer <2^8191>)])`, with 2^8191 written out in decimal: the pinned evaluator fails with `outside-natural-bounds`, an accepted code (the same code is raised for a modulus of 0 or less, where the node genuinely fails, so it cannot simply be refused). It is not known whether the node accepts such a modulus.

Rows 1–3 make the judge stricter than the node: their codes (`overflow`, `evaluator-panic`) are never accepted as an expected error, so a program that hits one fails its case even where mainnet would pass it. Row 4 is believed equal, and for row 5 the node's behaviour is unknown. If the node returns a value in either, a program that hits that row would satisfy an expected-error case that mainnet would not. It gives no advantage: a program that means to fail can use `error` at lower cost. Rows 4 and 5 are unchecked until the first CI differential run. A candidate avoids all five rows by keeping constructor tags, `expModInteger` arguments, slice starts and lengths, and shift or rotate amounts inside those ranges.
