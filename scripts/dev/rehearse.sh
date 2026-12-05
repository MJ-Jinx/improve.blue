#!/usr/bin/env bash
# The whole pipeline, locally: Submission, Comment and Accept as the workflows run them, with
# the real cb and judge, a bare clone of this repository as origin, and the stub gh.
#
#   CB_BIN=<cb> scripts/dev/rehearse.sh [--good HEXFILE] [--keep]
#
#   --good HEXFILE  a program that beats the baseline by 12% or more: adds R05 (a promotion)
#   --keep          keep the scratch directory (printed at the end)
#   --setup-only    build origin and open aiken-lms on it, print the origin line, stop (no cb,
#                   no judge; scripts/test/ci-scripts.test.sh runs it from a detached checkout)
#
# Env: CB_BIN (default: the cb on PATH, else what scripts/get-cb.sh fetches), CB_UPLC_CACHE (default
# $HOME/.cache/cb-uplc-judge; setup.sh builds the judge there once per source hash).
# CB_REHEARSAL=1 is set for every job: on macOS the Haskell differential cannot run, and
# accept-record.sh accepts "ran": false only then.
#
# What is rehearsed, and what is not:
# - origin is `git clone --bare` of this repository, its main set to the committed HEAD
#   (whether HEAD is main, another branch or detached, as actions/checkout leaves a pull
#   request's merge commit); a maintainer clone opens aiken-lms (status = "open") on it.
#   Uncommitted changes are not in it. The first line names the commit.
# - The scripts under test are this working tree's scripts/ci/, run in each job's clone the
#   way the workflow steps run them (working directory, environment, outputs file).
# - Each job is a fresh clone of origin at main (or at the commit the workflow checks out).
#   Artifacts are copied between jobs with their file modes dropped, as Actions does.
# - gh is scripts/dev/stub-gh/gh: comments, closes and dispatches are files in $STUB_DIR.
# - Not rehearsed: the workflows' YAML (scripts/test/workflows.test.sh checks it), the deploy
#   key and the environment, the sandbox (--sandbox is Linux only), the daily cap, and the
#   Haskell executable on macOS.
#
# Each step prints PASS <id>: <detail> or FAIL <id>: <what was wrong>; the last line is
# "rehearsal: <n> passed, <m> failed". Exit 1 on any FAIL.
set -euo pipefail

ROOT=$(CDPATH='' cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
CI=$ROOT/scripts/ci
SLUG=aiken-lms
CH=challenges/$SLUG

usage() {
  echo "usage: scripts/dev/rehearse.sh [--good HEXFILE] [--keep]" >&2
  exit 2
}
good=''
keep=false
setup_only=false
while [ $# -gt 0 ]; do
  case $1 in
    --good)
      [ $# -ge 2 ] || usage
      good=$2
      shift 2
      ;;
    --keep)
      keep=true
      shift
      ;;
    --setup-only)
      setup_only=true
      shift
      ;;
    *) usage ;;
  esac
done
if [ -n "$good" ]; then
  [ -f "$good" ] || {
    echo "rehearse.sh: no such file: $good" >&2
    exit 2
  }
  good=$(CDPATH='' cd -- "$(dirname -- "$good")" && pwd)/$(basename -- "$good")
fi

REV=$(git -C "$ROOT" rev-parse --verify "HEAD^{commit}")
if $setup_only; then
  CB_BIN=/nonexistent/cb-not-used-by-setup-only
elif [ -z "${CB_BIN:-}" ]; then
  # As in CI after `get-cb.sh --github-path`: the cb on PATH; else get-cb.sh fetches the pin.
  CB_BIN=$(command -v cb || "$ROOT/scripts/get-cb.sh")
fi
export CB_BIN
export CB_REHEARSAL=1
export CB_UPLC_CACHE=${CB_UPLC_CACHE:-$HOME/.cache/cb-uplc-judge}
# Each job writes its own outputs file (./outputs.env).
unset GITHUB_OUTPUT GITHUB_PATH GITHUB_STEP_SUMMARY
cb() { "$CB_BIN" "$@"; }

T=$(mktemp -d "${TMPDIR:-/tmp}/rehearse.XXXXXX")
mkdir "$T/cb-path"
ln -s "$CB_BIN" "$T/cb-path/cb"
finished=false
on_exit() {
  $finished || echo "rehearsal: stopped before the end (see the output above)"
  if $keep; then
    echo "rehearsal: kept $T"
  else
    rm -rf "$T"
  fi
}
trap on_exit EXIT

export STUB_DIR=$T/stub
mkdir -p "$STUB_DIR" "$T/jobs" "$T/art" "$T/drains" "$T/participants"
export PATH="$ROOT/scripts/dev/stub-gh:$PATH"
[ "$(command -v gh)" = "$ROOT/scripts/dev/stub-gh/gh" ] || {
  echo "rehearse.sh: the stub gh is not first on PATH" >&2
  exit 1
}
# No global or system git configuration (signing, hooks, identity): every commit the scripts
# make must carry the identity they set themselves.
export GIT_CONFIG_NOSYSTEM=1
export GIT_CONFIG_GLOBAL=$T/gitconfig
printf '[init]\n\tdefaultBranch = main\n[advice]\n\tdetachedHead = false\n[commit]\n\tgpgsign = false\n' >"$GIT_CONFIG_GLOBAL"
as() { # as <login> git ...: a commit by a person, not by the scripts
  local who=$1
  shift
  git -c user.name="$who" -c user.email="$who@example.invalid" "$@"
}

if $setup_only; then
  echo "rehearsal: commit $REV ($(git -C "$ROOT" log -1 --format=%s "$REV")); setup only; scratch $T"
else
  echo "rehearsal: commit $REV ($(git -C "$ROOT" log -1 --format=%s "$REV")); cb is $CB_BIN ($(cb --version)); scratch $T; $(uname -s) $(uname -m)"
fi

# ------------------------------------------------------------------ bookkeeping

PASSED=0
FAILED=0
STEP=''
BAD=''
begin() {
  STEP=$1
  BAD=''
  echo "== $1: $2"
}
# want <what> <command...>: one expectation of the current step.
want() {
  local what=$1
  shift
  if ! "$@" >/dev/null 2>&1; then
    BAD="$BAD${BAD:+; }$what"
  fi
}
finish() { # finish <detail on success>
  if [ -z "$BAD" ]; then
    printf 'PASS %s: %s\n' "$STEP" "$1"
    PASSED=$((PASSED + 1))
  else
    printf 'FAIL %s: %s\n' "$STEP" "$BAD"
    FAILED=$((FAILED + 1))
  fi
}

# ------------------------------------------------------------------ jobs

NJOB=0
JOB=''
JOB_RC=0
# runner <name> [rev]: JOB = a fresh clone of origin, at main or at rev.
runner() {
  NJOB=$((NJOB + 1))
  JOB=$T/jobs/$NJOB-$1
  git clone -q "$T/origin.git" "$JOB"
  if [ -n "${2:-}" ]; then
    git -C "$JOB" checkout -q "$2"
  fi
}
# run_job <log> <command...>: runs it in $JOB as the runner would, CB_BIN unset and
# cb found on PATH (get-cb.sh's way); JOB_RC is its status. The log keeps its output.
run_job() {
  local log=$1 t0=$SECONDS
  shift
  set +e
  (cd "$JOB" && unset CB_BIN && PATH=$T/cb-path:$PATH && "$@") >"$log" 2>&1
  JOB_RC=$?
  set -e
  sed 's/^/    /' "$log" | tail -n 25
  echo "    [job $(basename "$JOB"): exit $JOB_RC, $((SECONDS - t0)) s wall]"
}
# done_job: the clone is not needed any more (kept with --keep).
done_job() {
  $keep || rm -rf "$JOB"
}
# get <outputs-file> <key>: the last value written for key.
get() { sed -n "s/^$2=//p" "$1" 2>/dev/null | tail -n 1; }
# artifact <dest> <path...>: an upload/download, which drops file modes.
artifact() {
  local dest=$1
  shift
  mkdir -p "$dest"
  cp -R "$@" "$dest/"
  find "$dest" -type f -exec chmod 644 {} +
}

# On origin's main.
om() { git --git-dir="$T/origin.git" "$@"; }
om_subject() { om log -1 --format=%s main; }
om_has() { om cat-file -e "main:$1" 2>/dev/null; }
# om_entry <stage> <submission>: the last results line with that stage and submission.
om_entry() {
  om show "main:$CH/results.jsonl" | jq -c --arg s "$1" --arg id "$2" \
    'select(.stage == $s and .submission == $id)' | tail -n 1
}
entry_is() { # entry_is <stage> <submission> <jq condition>
  [ "$(om_entry "$1" "$2" | jq -r "$3")" = true ]
}
om_lacks() { ! om_has "$1"; }
ends_with() { case $1 in *"$2") return 0 ;; esac; return 1; }
# gate_error_has <gate.json> <text>: one of its errors contains text.
gate_error_has() { jq -r '.errors[]? | tostring' "$1" | grep -F -- "$2" >/dev/null; }

# ------------------------------------------------------------------ participants

# Bash 3.2 has no associative arrays: per-PR facts in indexed arrays.
PR_SHA=()
PR_AUTHOR=()
login_id() {
  case $1 in
    ryun1) echo 1 ;;
    alice) echo 2 ;;
    bob) echo 3 ;;
    carol) echo 4 ;;
  esac
}

# open_pr N AUTHOR ID BUILD_FN [FROM_REV]: a participant's clone cut from FROM_REV (main),
# cb work, BUILD_FN edits work/aiken-lms/, cb patch, one commit pushed to refs/pull/N/head.
open_pr() {
  local n=$1 author=$2 id=$3 fn=$4 from=${5:-main} d=$T/participants/$1
  git clone -q "$T/origin.git" "$d"
  (
    cd "$d"
    git checkout -q -b "pr-$n" "$from"
    cb work "$SLUG" --force >/dev/null
    "$fn" "$d/work/$SLUG" "$d"
    cb patch "$SLUG" --id "$id" --summary "rehearsal PR $n" >/dev/null
    git add "$CH/submissions/$id.patch"
    as "$author" commit -q -m "$id"
    git push -q origin "HEAD:refs/pull/$n/head"
  )
  PR_SHA[n]=$(git -C "$d" rev-parse HEAD)
  PR_AUTHOR[n]=$author
  printf '{"state":"OPEN","headRefOid":"%s","baseRefName":"main"}\n' "${PR_SHA[n]}" >"$STUB_DIR/pr-$n.json"
  echo "  PR $n: $id by $author at ${PR_SHA[n]}"
}
# BUILD_FNs: <work dir> <participant clone>.
build_src_note() { printf '\nRehearsal: a note that changes no program.\n' >>"$1/src/README.md"; }
build_dup() { printf '\nRehearsal: the same line in two PRs.\n' >>"$1/src/README.md"; }
build_good() { cp "$good" "$1/program.flat.hex"; }
build_constant() {
  sed -n '/^diff --git /,$p' "$2/$CH/preflight/broken/constant.patch" | patch -s -p1 -d "$1"
}

# ------------------------------------------------------------------ the workflows

# submission N: Submission's gate job, then (if ok) its score job. Artifacts in $T/art/N.
SUB_OK=''
SUB_GATE_RC=0
submission() {
  local n=$1 a=$T/art/$1 slug base
  mkdir -p "$a"
  runner "gate-$n"
  run_job "$a/gate.log" env BASE_REF=main PR="$n" HEAD_SHA="${PR_SHA[n]}" AUTHOR="${PR_AUTHOR[n]}" \
    "$CI/gate.sh"
  SUB_GATE_RC=$JOB_RC
  SUB_OK=$(get "$JOB/outputs.env" ok)
  slug=$(get "$JOB/outputs.env" slug)
  base=$(get "$JOB/outputs.env" base)
  if [ -f "$JOB/gate.json" ]; then
    cp "$JOB/gate.json" "$a/gate.json"
    if [ -d "$JOB/submission" ]; then
      artifact "$a/gate" "$JOB/gate.json" "$JOB/submission"
    else
      artifact "$a/gate" "$JOB/gate.json"
    fi
  fi
  done_job
  if [ "$SUB_OK" = true ]; then
    runner "score-$n" "$base"
    artifact "$JOB/gate" "$a/gate/gate.json" "$a/gate/submission"
    run_job "$a/score.log" "$CI/score.sh" pr "$slug" gate/submission
    [ ! -f "$JOB/score.json" ] || artifact "$a/score" "$JOB/score.json"
    done_job
  fi
}

# comment N: Comment's resolve job (against the stub's pulls.json), then its comment job.
LAND_RC=0
comment() {
  local n=$1 a=$T/art/$1 pr login lid sha
  printf '[{"number":%s,"head":{"sha":"%s"},"base":{"ref":"main"},"user":{"login":"%s","id":%s}}]\n' \
    "$n" "${PR_SHA[n]}" "${PR_AUTHOR[n]}" "$(login_id "${PR_AUTHOR[n]}")" >"$STUB_DIR/pulls.json"
  runner "resolve-$n"
  run_job "$a/resolve.log" env REPO=rehearsal/cardano-pq-challenges HEAD_OWNER="${PR_AUTHOR[n]}" \
    HEAD_BRANCH="pr-$n" HEAD_SHA="${PR_SHA[n]}" "$CI/resolve-pr.sh"
  pr=$(get "$JOB/outputs.env" pr)
  login=$(get "$JOB/outputs.env" login)
  lid=$(get "$JOB/outputs.env" login_id)
  sha=$(get "$JOB/outputs.env" sha)
  done_job
  runner "comment-$n"
  run_job "$a/land.log" env PR="$pr" HEAD_SHA="$sha" LOGIN="$login" LOGIN_ID="$lid" \
    ARTIFACTS="$a" CONCLUSION=success "$CI/land.sh"
  LAND_RC=$JOB_RC
  done_job
}

# drain <variant> [baseline-slug]: one Accept run. Variants:
#   full          both score jobs and the differential job
#   only-run-1    score job 2 leaves nothing (as if it timed out)
#   disagree      the differential job's file says the Haskell evaluator disagreed
# PLAN_ID and PLAN_STAGE say what the plan chose; DRAIN is the run's directory.
NDRAIN=0
DRAIN=''
PLAN_ID=''
PLAN_STAGE=''
DRAIN_RC=0
drain() {
  local variant=$1 baseline=${2:-} slug landing by by_id pr sha m
  NDRAIN=$((NDRAIN + 1))
  DRAIN=$T/drains/$NDRAIN
  mkdir -p "$DRAIN/runs" "$DRAIN/differential"
  runner "plan-$NDRAIN"
  run_job "$DRAIN/plan.log" env BASELINE="$baseline" "$CI/accept-plan.sh"
  slug=$(get "$JOB/outputs.env" slug)
  PLAN_ID=$(get "$JOB/outputs.env" id)
  PLAN_STAGE=$(get "$JOB/outputs.env" stage)
  landing=$(get "$JOB/outputs.env" landing)
  by=$(get "$JOB/outputs.env" by)
  by_id=$(get "$JOB/outputs.env" by_id)
  pr=$(get "$JOB/outputs.env" pr)
  sha=$(get "$JOB/outputs.env" sha)
  done_job
  if [ -z "$slug" ]; then
    DRAIN_RC=0
    return 0
  fi
  for m in 1 2; do
    if [ "$variant" = only-run-1 ] && [ "$m" = 2 ]; then
      continue
    fi
    runner "accept-score-$NDRAIN-$m" "$sha"
    run_job "$DRAIN/score-$m.log" "$CI/score.sh" "$PLAN_STAGE" "$slug" "$PLAN_ID"
    [ ! -f "$JOB/score.json" ] || artifact "$DRAIN/runs/score-$m" "$JOB/score.json"
    done_job
  done
  if [ "$PLAN_STAGE" = promotion ]; then
    if [ "$variant" = disagree ]; then
      echo '{"ran":true,"ok":false,"detail":"cpu 1 vs 2"}' >"$DRAIN/differential/differential.json"
    else
      runner "differential-$NDRAIN" "$sha"
      run_job "$DRAIN/differential.log" env SLUG="$slug" ID="$PLAN_ID" "$CI/accept-differential.sh"
      [ ! -f "$JOB/differential.json" ] || artifact "$DRAIN/differential" "$JOB/differential.json"
      done_job
    fi
  fi
  runner "record-$NDRAIN"
  run_job "$DRAIN/record.log" env SLUG="$slug" ID="$PLAN_ID" STAGE="$PLAN_STAGE" LANDING="$landing" \
    BY="$by" BY_ID="$by_id" PR="$pr" SHA="$sha" RUNS="$DRAIN/runs" \
    DIFFERENTIAL="$DRAIN/differential/differential.json" SCORE_RESULT=success \
    DIFFERENTIAL_RESULT=success "$CI/accept-record.sh"
  DRAIN_RC=$JOB_RC
  done_job
}

# next <log>: Accept's next job.
next() {
  runner next
  run_job "$1" env REPO=rehearsal/cardano-pq-challenges "$CI/accept-next.sh"
  done_job
}
dispatches() { grep -c '^gh workflow run accept.yml ' "$STUB_DIR/gh.log" 2>/dev/null || true; }

# ------------------------------------------------------------------ setup

# origin: main is $REV, and origin's HEAD names main, so every clone checks out main. A clone of
# a detached checkout (a pull request's merge commit) has no branch at all, and a clone of
# another branch would check that out.
git clone -q --bare --no-local "$ROOT" "$T/origin.git"
om update-ref refs/heads/main "$REV"
om symbolic-ref HEAD refs/heads/main
git clone -q "$T/origin.git" "$T/maintainer"
(
  cd "$T/maintainer"
  sed 's/^status\( *\)= *"draft"/status\1= "open"/' "$CH/challenge.toml" >"$T/challenge.toml"
  cp "$T/challenge.toml" "$CH/challenge.toml"
  grep -q '^status *= *"open"' "$CH/challenge.toml"
  as maintainer commit -q -am "rehearsal: open $SLUG"
  git push -q origin HEAD:main
)
echo "rehearsal: origin is $(om rev-parse --short main) ($(om log -1 --format=%s main))"
if $setup_only; then
  [ "$(om rev-parse main^)" = "$REV" ] && [ "$(om symbolic-ref HEAD)" = refs/heads/main ] || {
    echo "rehearse.sh: origin's main is not $REV plus the open commit, or origin's HEAD is not main" >&2
    exit 1
  }
  finished=true
  exit 0
fi

# ------------------------------------------------------------------ R01

begin R01 "cb preflight $SLUG in a runner clone"
runner preflight
run_job "$T/preflight.log" "$CB_BIN" preflight "$SLUG" --out "$T/preflight"
pf=$T/preflight/$SLUG.json
want "cb preflight exit 0 (got $JOB_RC)" test "$JOB_RC" = 0
want "blocked false" test "$(jq -r '.blocked' "$pf")" = false
want "6 broken variants pass (got $(jq '[.checks[] | select((.name | startswith("broken: ")) and .status == "pass")] | length' "$pf" 2>/dev/null))" \
  test "$(jq '[.checks[] | select((.name | startswith("broken: ")) and .status == "pass")] | length' "$pf")" = 6
done_job
finish "blocked false; 6 broken variants pass"

# ------------------------------------------------------------------ R02

begin R02 "baseline: accept-plan.sh (BASELINE=$SLUG), score.sh baseline twice, accept-record.sh"
drain full "$SLUG"
want "plan chose the baseline" test "$PLAN_STAGE" = baseline
want "accept-record.sh exit 0 (got $DRAIN_RC)" test "$DRAIN_RC" = 0
want "subject is 'results: $SLUG baseline [skip actions]' (got '$(om_subject)')" \
  test "$(om_subject)" = "results: $SLUG baseline [skip actions]"
want "last entry: stage baseline, status baseline, value 1.0" \
  test "$(om show "main:$CH/results.jsonl" | tail -n 1 | jq -r '.stage == "baseline" and .status == "baseline" and .value == 1')" = true
finish "baseline recorded at value 1.0; $(om_subject)"

# ------------------------------------------------------------------ R03

begin R03 "PR 1 ryun1-src-note (src/README.md gains a line): gate.sh, score.sh pr, land.sh"
open_pr 1 ryun1 ryun1-src-note build_src_note
submission 1
want "gate ok" test "$SUB_OK" = true
want "claim status valid, value 1.0" test "$(jq -r '.status == "valid" and .value == 1' "$T/art/1/score/score.json")" = true
comment 1
want "land.sh exit 0 (got $LAND_RC)" test "$LAND_RC" = 0
want "entry valid_not_promoted" entry_is pr ryun1-src-note '.status == "valid_not_promoted"'
want "the patch is on main" om_has "$CH/submissions/ryun1-src-note.patch"
want "authored ryun1 <1+ryun1@users.noreply.github.com>" \
  test "$(om log -1 --format='%an <%ae>' main -- "$CH/submissions/ryun1-src-note.patch")" = "ryun1 <1+ryun1@users.noreply.github.com>"
want "committed by cb-bot" \
  test "$(om log -1 --format='%cn <%ce>' main -- "$CH/submissions/ryun1-src-note.patch")" = "cb-bot <cb-bot@users.noreply.github.com>"
want "the three trailers" \
  test "$(om log -1 --format='%(trailers:key=Submitted-by,valueonly)|%(trailers:key=Submitted-by-id,valueonly)|%(trailers:key=PR,valueonly)' main -- "$CH/submissions/ryun1-src-note.patch" | tr -d '\n')" = "ryun1|1|1"
want "a comment on PR 1" test -n "$(find "$STUB_DIR" -name 'comment-1-*.md')"
want "PR 1 closed" test -e "$STUB_DIR/closed-1"
finish "landed as $(om log -1 --format=%h main -- "$CH/submissions/ryun1-src-note.patch"), entry valid_not_promoted, PR 1 commented and closed"

# R09, first half: a patch is pending.
next "$T/next-1.log"
R09_FIRST=$(dispatches)

# ------------------------------------------------------------------ R04

begin R04 "drain ryun1-src-note three times: (a) one run, (b) the differential disagrees, (c) both runs and the differential"
drain only-run-1
want "(a) plan chose ryun1-src-note" test "$PLAN_ID/$PLAN_STAGE" = ryun1-src-note/promotion
# cb record keeps no claim's reason (its entry's reason for infra_failed is fixed text, and
# its runs carry none): the reason is in the record job's log, and the runs show which failed.
want "(a) entry infra_failed, run 1 valid, run 2 infra_failed with no value (got $(om_entry promotion ryun1-src-note | jq -c '{status, runs: [.runs[] | {status, value}]}'))" \
  entry_is promotion ryun1-src-note '.status == "infra_failed" and ([.runs[] | [.status, .value]] == [["valid", .runs[0].value], ["infra_failed", null]])'
want "(a) the record log says score job 2 failed" grep -q '^::warning::score job 2 failed or timed out' "$DRAIN/record.log"
drain disagree
want "(b) plan chose ryun1-src-note" test "$PLAN_ID/$PLAN_STAGE" = ryun1-src-note/promotion
want "(b) entry infra_failed, both runs infra_failed (got $(om_entry promotion ryun1-src-note | jq -c '{status, runs: [.runs[] | .status]}'))" \
  entry_is promotion ryun1-src-note '.status == "infra_failed" and ([.runs[] | .status] == ["infra_failed", "infra_failed"])'
want "(b) the record log says the differential did not run and agree" grep -q '^::warning::the differential did not run and agree' "$DRAIN/record.log"
drain full
want "(c) plan chose ryun1-src-note" test "$PLAN_ID/$PLAN_STAGE" = ryun1-src-note/promotion
want "(c) entry valid_not_promoted (got $(om_entry promotion ryun1-src-note | jq -c '{status, reason}'))" \
  entry_is promotion ryun1-src-note '.status == "valid_not_promoted"'
if [ "$(uname -s)" = Darwin ]; then
  want "(c) the differential did not run on macOS" test "$(jq -r '.ran' "$DRAIN/differential/differential.json")" = false
else
  want "(c) the differential ran and agreed" test "$(jq -r '.ran == true and .ok == true' "$DRAIN/differential/differential.json")" = true
fi
want "(c) subject ends ' [skip actions]' (got '$(om_subject)')" ends_with "$(om_subject)" " [skip actions]"
runner pending
want "cb pending: nothing left" test "$(cd "$JOB" && cb pending "$SLUG" | jq -c '.pending')" = '[]'
done_job
finish "infra_failed (score job 2), infra_failed (differential), then valid_not_promoted; nothing pending"

# ------------------------------------------------------------------ R05

if [ -z "$good" ]; then
  echo "SKIP R05: no --good program"
else
  begin R05 "PR 2 ryun1-prefix-once with $(basename "$good"): land, then drain"
  open_pr 2 ryun1 ryun1-prefix-once build_good
  submission 2
  want "gate ok" test "$SUB_OK" = true
  comment 2
  want "land.sh exit 0 (got $LAND_RC)" test "$LAND_RC" = 0
  want "pr entry valid_claim_better" entry_is pr ryun1-prefix-once '.status == "valid_claim_better"'
  drain full
  want "plan chose ryun1-prefix-once" test "$PLAN_ID" = ryun1-prefix-once
  want "promotion entry promoted (got $(om_entry promotion ryun1-prefix-once | jq -c '{status, reason}'))" \
    entry_is promotion ryun1-prefix-once '.status == "promoted"'
  ratios=$(cat "$DRAIN"/runs/score-*/score.json | jq -r '.paired.ratio // 0' | tr '\n' ' ')
  want "both runs' ratio vs the record >= 1.12 (got $ratios)" \
    test "$(cat "$DRAIN"/runs/score-*/score.json | jq -s 'length == 2 and all(.paired.ratio >= 1.12)')" = true
  runner feed-r05
  run_job "$T/feed-r05.log" "$CB_BIN" feed --out "$T/site-r05" --base-url http://localhost/ --at 2026-12-05T00:00:00Z
  # cb 0.2.0's feed record is {at, by, unit, value}; the board names the submission.
  want "the feed's board leads with ryun1-prefix-once (got $(jq -c '.board[0] | {submission, rank}' "$T/site-r05/feeds/$SLUG.json" 2>/dev/null))" \
    test "$(jq -r '.board[0] | "\(.submission) \(.rank)"' "$T/site-r05/feeds/$SLUG.json")" = "ryun1-prefix-once 1"
  want "the feed's record is the promoted value, by ryun1 (got $(jq -c '.record' "$T/site-r05/feeds/$SLUG.json" 2>/dev/null))" \
    test "$(jq -r --argjson v "$(om_entry promotion ryun1-prefix-once | jq '.value')" '.record.value == $v and .record.by == "ryun1"' "$T/site-r05/feeds/$SLUG.json")" = true
  done_job
  finish "valid_claim_better, then promoted at ratio $ratios against the baseline; the feed names it"
fi

# R09, second half: nothing pending.
next "$T/next-2.log"
R09_SECOND=$(dispatches)

# ------------------------------------------------------------------ R06

begin R06 "race: PRs 3 alice-dup and 4 bob-dup carry one tree; gate and score both, land 3, then 4"
open_pr 3 alice alice-dup build_dup
open_pr 4 bob bob-dup build_dup
submission 3
want "PR 3 gate ok" test "$SUB_OK" = true
submission 4
want "PR 4 gate ok (before 3 lands)" test "$SUB_OK" = true
comment 3
want "PR 3 land.sh exit 0 (got $LAND_RC)" test "$LAND_RC" = 0
want "alice-dup is on main" om_has "$CH/submissions/alice-dup.patch"
comment 4
want "PR 4 land.sh exit 0 (got $LAND_RC)" test "$LAND_RC" = 0
c4=$(find "$STUB_DIR" -name 'comment-4-*.md' | head -n 1)
want "PR 4 has exactly one comment" test "$(find "$STUB_DIR" -name 'comment-4-*.md' | wc -l | tr -d ' ')" = 1
want "it says 'Refused by the gate'" grep -q 'Refused by the gate' "$c4"
want "it says identical to landed submission \"alice-dup\"" grep -q 'identical to landed submission "alice-dup"' "$c4"
want "no results line for bob-dup" test -z "$(om show "main:$CH/results.jsonl" | jq -c 'select(.submission == "bob-dup")')"
want "no bob-dup.patch on main" om_lacks "$CH/submissions/bob-dup.patch"
want "PR 4 not closed" test ! -e "$STUB_DIR/closed-4"
finish "alice-dup landed; bob-dup refused at landing (identical to landed submission \"alice-dup\"), nothing recorded"

# ------------------------------------------------------------------ R07

begin R07 "stale fork: PR 5 carol-dup, cut before alice-dup landed, with alice-dup's tree"
alice_landing=$(om log --diff-filter=A --format=%H main -- "$CH/submissions/alice-dup.patch" | tail -n 1)
open_pr 5 carol carol-dup build_dup "$alice_landing~1"
submission 5
want "gate.sh exit 0 (got $SUB_GATE_RC)" test "$SUB_GATE_RC" = 0
want "gate refuses (ok=$SUB_OK)" test "$SUB_OK" = false
want "identical to landed submission \"alice-dup\"" gate_error_has "$T/art/5/gate.json" 'identical to landed submission "alice-dup"'
want "no score job" test ! -e "$T/art/5/score"
finish "refused at the Submission gate: identical to landed submission \"alice-dup\""

# ------------------------------------------------------------------ R08

begin R08 "failed verify: PR 6 ryun1-constant (the constant broken patch's program)"
open_pr 6 ryun1 ryun1-constant build_constant
submission 6
want "gate ok" test "$SUB_OK" = true
want "claim rejected" test "$(jq -r '.status' "$T/art/6/score/score.json")" = rejected
comment 6
want "land.sh exit 0 (got $LAND_RC)" test "$LAND_RC" = 0
want "entry rejected" entry_is pr ryun1-constant '.status == "rejected"'
want "not landed" om_lacks "$CH/submissions/ryun1-constant.patch"
want "results commit ends ' [skip actions]' (got '$(om_subject)')" \
  test "$(om_subject)" = "results: PR #6 $SLUG/ryun1-constant rejected [skip actions]"
want "a comment on PR 6" test -n "$(find "$STUB_DIR" -name 'comment-6-*.md')"
want "PR 6 not closed" test ! -e "$STUB_DIR/closed-6"
finish "rejected at stage pr, recorded with [skip actions], not landed, PR left open"

# ------------------------------------------------------------------ R09

begin R09 "accept-next.sh once with a pending patch (after R03), once with nothing pending (after R04/R05)"
want "the first call dispatched (count after it: $R09_FIRST)" test "$R09_FIRST" = 1
want "the second did not (count after it: $R09_SECOND)" test "$R09_SECOND" = 1
want "gh.log has exactly one 'workflow run accept.yml' line" test "$(dispatches)" = 1
finish "one dispatch, from the first call"

# ------------------------------------------------------------------ R10

begin R10 "cb feed --out \$T/site --base-url http://localhost/ --at 2026-12-05T00:00:00Z"
runner feed
run_job "$T/feed.log" "$CB_BIN" feed --out "$T/site" --base-url http://localhost/ --at 2026-12-05T00:00:00Z
want "cb feed exit 0 (got $JOB_RC; see the output above)" test "$JOB_RC" = 0
want "site/index.html" test -f "$T/site/index.html"
want "site/feeds/$SLUG.json" test -f "$T/site/feeds/$SLUG.json"
want "the site names context.toml's metrics" grep -q 'Execution fee inside the example validator (mean)' "$T/site/challenges.json"
done_job
finish "index.html and feeds/$SLUG.json written"

finished=true
printf 'rehearsal: %d passed, %d failed\n' "$PASSED" "$FAILED"
[ "$FAILED" = 0 ]
