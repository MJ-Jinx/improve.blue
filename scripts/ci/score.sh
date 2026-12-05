#!/usr/bin/env bash
# Scores one claim into ./score.json.
#
#   score.sh pr SLUG DIR          the gate's export (Submission's score job)
#   score.sh baseline SLUG ['']   the baseline (Accept, baseline run)
#   score.sh promotion SLUG ID    a landed patch against the record (Accept)
#
# Sandboxed (--sandbox: as nobody, no network) on Linux. In baseline and promotion mode an
# infra_failed claim is scored once more from scratch (one infrastructure failure should not
# decide a drain); a PR's claim is not. Prints {status, value, reason}. Exits non-zero only
# when there is no score.json: a rejection is a claim like any other (cb score exits 0 for it).
set -euo pipefail
here=$(CDPATH='' cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=scripts/ci/lib.sh
. "$here/lib.sh"
runner_hygiene

[ $# -ge 2 ] && [ $# -le 3 ] || die "usage: score.sh pr|baseline|promotion SLUG [DIR|ID]"
mode=$1
slug=$2
arg=${3-}
valid "$slug" "$RE_SLUG" || die "score.sh: malformed slug"
case $mode in
  pr)
    case $arg in '' | -*) die "score.sh pr: no submission directory" ;; esac
    [ -d "$arg" ] || die "score.sh pr: $arg is not a directory"
    args=(--submission "$arg")
    ;;
  baseline)
    [ -z "$arg" ] || die "score.sh baseline takes no third argument"
    args=(--baseline)
    ;;
  promotion)
    valid "$arg" "$RE_ID" || die "score.sh promotion: malformed id"
    args=(--id "$arg" --against-record)
    ;;
  *) die "usage: score.sh pr|baseline|promotion SLUG [DIR|ID]" ;;
esac
if [ "$(uname -s)" = Linux ]; then
  args+=(--sandbox)
fi

score() {
  rm -f score.json
  cb score "$slug" "${args[@]}" --out score.json || true
}
score
if [ "$mode" != pr ] && [ -f score.json ] && [ "$(jq -r '.status' score.json)" = infra_failed ]; then
  warn "infra_failed; scoring once more from scratch"
  jq -c '{status, value, reason}' score.json || true
  mv score.json score-infra.json
  # The sandbox leaves files that only root may delete.
  if [ "$(uname -s)" = Linux ]; then
    sudo rm -rf "${TMPDIR:-/tmp}"/cb-score-*
  fi
  score
fi
[ -f score.json ] || die "cb score wrote no score.json"
jq -c '{status, value, reason}' score.json
