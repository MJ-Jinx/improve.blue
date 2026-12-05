# Cardano post-quantum challenges

Open optimisation challenges for post-quantum signature checks on Cardano.
Each challenge fixes a task, a judge and a baseline program. You improve
the program in a fork and send the change as one patch file in a pull
request; GitHub Actions checks and scores it on fresh random inputs, and
every attempt is recorded in public, in the challenge's `results.jsonl` and
on the site, <https://ryun1.github.io/cardano-pq-challenges>. You can work
by hand or with a coding agent.

## The challenges

| Challenge | State | The task |
|---|---|---|
| [`aiken-lms`](challenges/aiken-lms/) | open ([site page](https://ryun1.github.io/cardano-pq-challenges/aiken-lms/)) | Make a Plutus V3 program that verifies one LMS signature (RFC 8554) cheaper to run on mainnet. The score is `fee_ratio`: the baseline's fee over yours. |
| `plutus-slh-dsa` | upcoming, after aiken-lms | SLH-DSA-SHA2-128s verification in Plutus V3 ([builder issue #121](https://github.com/Ryun1/auto-research-challenge-builder/issues/121)). |
| `zkposp-guest-cycles` | upcoming, later | Cheaper key-ownership proofs in OpenVM, CIP-0197 ([builder issue #123](https://github.com/Ryun1/auto-research-challenge-builder/issues/123)). |

## Enter aiken-lms

You need git, the GitHub CLI (`gh`, logged in) and Rust installed with
rustup: `cb score` builds the challenge's judge once with Rust, and later
runs reuse the build.

Your submission id is your GitHub login in lower case, a hyphen and a short
name of your own, for example `alice-prefix-once`. Put it on the first line
of each block below, in place of `yourlogin-short-name`. Run the first block
in the directory where you want the clone. It forks and clones this
repository, puts the pinned `cb` on your PATH, makes a branch named after
your id and copies the baseline to `work/aiken-lms/`:

```sh
ID=yourlogin-short-name
gh repo fork Ryun1/cardano-pq-challenges --clone
cd cardano-pq-challenges
scripts/get-cb.sh && export PATH="$PWD/.cb/bin:$PATH"
[ "$ID" != yourlogin-short-name ] && git switch -c "$ID" && cb work aiken-lms
```

Edit `work/aiken-lms/program.flat.hex` (the program, flat-encoded, as hex
text) and, if you like, `work/aiken-lms/src/` (your source, kept for
review). Then run the second block from the clone's root. It writes your
patch, scores it locally the way CI will, and only if the result is valid
commits that one file, pushes your branch and opens the pull request.
Change the summary to one line saying what you changed:

```sh
ID=yourlogin-short-name
[ "$ID" != yourlogin-short-name ] && cb patch aiken-lms --id "$ID" --summary "what changed, in one line" && cb score aiken-lms --patch "challenges/aiken-lms/submissions/$ID.patch" && grep -q '^  "status": "valid"' score.json && git add "challenges/aiken-lms/submissions/$ID.patch" && git commit -m "aiken-lms: $ID" && git push -u origin "$ID" && gh pr create --fill --base main
```

If it stops, read `score.json` (its `reason`), delete the patch file it
wrote (`rm "challenges/aiken-lms/submissions/$ID.patch"`; `cb patch` will
not overwrite it), keep the same id and paste the block again. If nothing
happens when you paste a block, its first line still says
`yourlogin-short-name`.

[`challenges/aiken-lms/SUBMITTING.md`](challenges/aiken-lms/SUBMITTING.md)
explains each step, what the judge refuses and how the fee is computed.
[`PROMPT.md`](challenges/aiken-lms/PROMPT.md) says the same to a coding
agent: hand it that file. [`README.md`](challenges/aiken-lms/README.md)
states the full contract and how the judge works.

### Where there is no prebuilt cb

`scripts/get-cb.sh` downloads the `cb` release pinned in `cb.pin` for macOS
on Apple silicon and for Linux on x86_64 with glibc 2.39 or later, and
checks its sha256 before it runs it. On macOS on Intel, Linux on arm64 or
an older glibc it exits 3 and prints the command that builds the same
version from source:

    cargo install --locked --git https://github.com/Ryun1/auto-research-challenge-builder --tag cb-v0.2.0 cb

With `~/.cargo/bin` on your PATH (rustup puts it there), the rest of the
first block works unchanged. On Windows, use WSL (Ubuntu 24.04 or later),
which gets the Linux binary.

## How judging works

Everything below runs in this repository's GitHub Actions workflows
(`.github/workflows/`, with their scripts in `scripts/ci/`). They always
run `main`'s copy of the workflows and of `cb`. Nothing from your pull
request is executed, and your patch file is the only file from it ever
written into a checkout. Your program is data that the judge evaluates.

1. **Gate.** Each push to your pull request starts the Submission
   workflow. On a checkout of `main`'s current tip, `cb gate` checks that
   the pull request adds exactly one file,
   `challenges/<slug>/submissions/<id>.patch`, to an open challenge; that
   the id starts with your login and `-` and has not been used; that the
   patch changes only the editable files, applies exactly to the baseline
   and stays within the size limits; and that the patched files differ from
   the baseline and from every landed submission's. Anything else is
   refused. Each GitHub account may start at most 10 Submission runs in
   24 hours, counting every run, cancelled and refused ones included; the
   next ones are refused. The repository owner is exempt.
2. **Score.** The same workflow builds the judge from `main` and runs
   verify and score on the patched program with a fresh seed, as an
   unprivileged user with no network. The result, `score.json`, is a claim.
3. **Comment.** The Comment workflow posts the gate's refusal or the score
   on your pull request. A scored attempt is recorded in `results.jsonl`.
4. **Land.** If the claim is valid, Comment gates the patch again against
   `main` as it is at that moment, commits the patch file to `main` with you
   as its author, and closes the pull request (it is not merged). Every
   valid patch lands, whether or not it beats the record. If two pull
   requests carry the same patched files, only the first lands. If the
   claim is not valid, the pull request stays open: push to it again to
   retry.
5. **Accept.** Each landing starts the Accept workflow, which takes the
   landed patches one at a time, oldest first. It scores the patch twice
   more against the current record, each time with a fresh seed, and runs
   the Haskell differential (the node's own evaluator, Haskell `uplc`
   1.65.0.0) on the program. If the differential does not run and agree
   with the judge, the patch cannot be promoted.
6. **Record.** `cb record` writes the verdict to `results.jsonl`:
   `promoted` when both runs beat the record by at least 1% (the patch is
   the new record); `valid_not_promoted`; `rejected`, in which case the patch file
   is deleted from `main` in the same commit; or `infra_failed`, which is
   tried again (after three, the maintainer decides). Large jumps are
   promoted automatically, with no human review first.

The site is rebuilt after each Comment and Accept run.

## More

- [`CONTRIBUTING.md`](CONTRIBUTING.md): the rules for a submission, and
  for other changes.
- [`SECURITY.md`](SECURITY.md): how to report a vulnerability privately,
  and the trust model.
- The status site: <https://ryun1.github.io/cardano-pq-challenges>.
- The builder, where `cb`, the judge kits and the pipeline's design come
  from: <https://github.com/Ryun1/auto-research-challenge-builder>, and its
  [`docs/pipeline.md`](https://github.com/Ryun1/auto-research-challenge-builder/blob/main/docs/pipeline.md).

Licensed under Apache-2.0 ([`LICENSE`](LICENSE)); a submission is
contributed under the same licence.
