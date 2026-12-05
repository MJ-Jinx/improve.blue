# Security

## Reporting a vulnerability

Report it privately, through GitHub's private vulnerability reporting:
the repository's **Security** tab, then **Report a vulnerability**
(<https://github.com/Ryun1/cardano-pq-challenges/security/advisories/new>).
Do not open a public issue or pull request for it: a pull request is
public as soon as it is opened, and the workflows run on it.

Report privately anything that could:

- give a pull request a token with write access, a secret, or a way to run
  its own code in a workflow job;
- write to `main` other than through the pipeline described below, or
  forge or change an entry in a challenge's `results.jsonl`;
- make a judge accept a wrong program (one that does not do what the
  challenge's contract says) or score a program higher than it should,
  including an input on which the judge's evaluator accepts what a Cardano
  node would reject;
- make `scripts/get-cb.sh` run a `cb` other than the pinned one.

A problem in `cb` itself can be reported here too; it comes from the
builder, <https://github.com/Ryun1/auto-research-challenge-builder>, and
will be followed up there.

## The trust model, in short

The workflows are in `.github/workflows/` and their scripts in
`scripts/ci/`. All of them run `main`'s copy.

- **The untrusted side has no secrets.** The Submission workflow
  (`pull_request_target`) gates and scores a pull request with a read-only
  token (`contents: read`, and `actions: read` in the gate job for the
  daily cap), no secrets and no environment. It fetches the pull request's
  head as git objects and never checks it out; nothing from the pull
  request is executed. The patched program is data: the judge, built from
  `main` by the challenge's `setup.sh`, evaluates it, and on Linux the
  scoring runs as `nobody` with no network.
- **Only two jobs push to `main`:** the Comment workflow's `comment` job,
  which records each scored attempt and lands a valid patch, and the Accept
  workflow's `record` job, which records verdicts. Both run in the
  `results` environment, and push with a deploy key that is a secret of
  that environment only (`RESULTS_DEPLOY_KEY`), not of the repository; the
  environment is restricted to `main`. Both take the pull request's number
  and author from the event or the API, never from an artifact; commit
  messages carry only checked ids, logins and numbers; and the only file
  either writes from a pull request is its patch file.
- **Landing re-gates.** Comment gates the patch again against `main` as
  just fetched, immediately before each push attempt, so of two pull
  requests with the same patched files only one lands. Nothing gates a
  landed patch again.
- **The differential runs before recording.** Accept scores each landed
  patch twice with fresh seeds and runs the Haskell differential (the
  node's own evaluator) on its program before `cb record`. A differential
  that did not run and agree turns every valid claim into `infra_failed`,
  so the patch cannot be promoted.
- **Pinned tools.** Every action is pinned by commit SHA. `cb` comes only
  from `scripts/get-cb.sh`, which checks the sha256 in `main`'s `cb.pin`
  before it makes the download executable. Any other change to `main`
  needs a pull request approved by the code owner; repository admins and
  deploy keys can bypass that rule
  ([`.github/rulesets/main.json`](.github/rulesets/main.json)).

What this does not cover: no human reviews a submission before it lands or
is promoted; a score comment on a pull request is a claim, and only
Accept's verdict sets the record; and anyone can copy an open pull
request's public patch and land it first under their own id.

Each challenge's threat model says what its judge defends against and
what it does not:

- aiken-lms: [`challenges/aiken-lms/THREAT_MODEL.md`](challenges/aiken-lms/THREAT_MODEL.md)
