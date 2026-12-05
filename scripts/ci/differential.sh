#!/usr/bin/env bash
# differential.sh SLUG PROGRAM SEED UPLC_EXE OUT
#
# The Haskell differential for one landed submission, at Accept: the program run by the judge
# and by the pinned Haskell uplc on fresh cases (SEED), compared budget for budget and result
# for result by the kit's `uplc-judge differential`. Three runs: the verify cases, the
# workload cases, and the wrapper cases with the program inside judge/wrapper/wrapper.flat.hex.
#
# The judge's own differential check on fixed inputs (toy programs, probes, divergence probes)
# is judge/differential/run-ci.sh, which CI runs on judge changes. This script calls
# uplc-judge the same way, without --raw, on this submission's program only.
#
# Paths resolve from the working directory: challenges/SLUG/judge/bin/ must hold the judge
# (setup.sh). Writes OUT:
#   {"ran": bool, "ok": bool|null, "seed": SEED, "verify": <report>, "workload": <report>,
#    "wrapper": <report>, "detail": "<first disagreement, or N cases agree>"}
# "ran" is true when all three ran; "ok" is null when none failed but one did not run.
# Exit (the most serious wins, 1 > 2 > 3 > 0): 0 every case agrees; 1 a case disagrees or the
# program was refused; 2 an error (I/O, judge, a case not compared, the executable is not the
# pinned one); 3 not run (no pinned executable for this platform).
set -euo pipefail
here=$(CDPATH='' cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=scripts/ci/lib.sh
. "$here/lib.sh"
runner_hygiene

[ $# -eq 5 ] || die "usage: differential.sh SLUG PROGRAM SEED UPLC_EXE OUT"
slug=$1 program=$2 seed=$3 exe=$4 result=$5
valid "$slug" "$RE_SLUG" || die "differential.sh: malformed slug"
valid "$seed" '^[0-9]{1,19}$' || die "differential.sh: the seed is not a number"
j=challenges/$slug/judge
wrapper=$j/wrapper/wrapper.flat.hex

tmp=$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/differential.XXXXXX")
trap 'rm -rf "$tmp"' EXIT

# early <detail>: could not even start; OUT says why, exit 2.
early() {
  jq -n --arg seed "$seed" --arg d "$1" \
    '{ran: false, ok: false, seed: ($seed | tonumber), verify: null, workload: null, wrapper: null, detail: $d}' \
    >"$result"
  jq -c '{ran, ok, seed, detail}' "$result"
  exit 2
}
[ -f "$program" ] || early "no program file at $program"
for b in cases wrapper-cases uplc-judge; do
  [ -x "$j/bin/$b" ] || early "$j/bin/$b is missing: run challenges/$slug/setup.sh first"
done
[ -f "$wrapper" ] || early "no $wrapper"
"$j/bin/cases" --seed "$seed" --set verify >"$tmp/verify-cases.json" || early "cases --set verify failed"
"$j/bin/cases" --seed "$seed" --set workload >"$tmp/workload-cases.json" || early "cases --set workload failed"
"$j/bin/wrapper-cases" --seed "$seed" >"$tmp/wrapper-cases.json" || early "wrapper-cases failed"

# compare <name> [--wrapper FILE]: one uplc-judge run on <name>'s cases; its report in
# $tmp/<name>.json, its exit status (0-3) in $tmp/<name>.rc.
compare() {
  local name=$1 rc=0
  shift
  "$j/bin/uplc-judge" differential --program "$program" --cases "$tmp/$name-cases.json" \
    --uplc "$exe" "$@" >"$tmp/$name.json" 2>"$tmp/$name.err" || rc=$?
  if ! jq -e 'type == "object"' "$tmp/$name.json" >/dev/null 2>&1; then
    jq -n --arg rc "$rc" '{ran: false, ok: false, error: ("uplc-judge printed no JSON report (exit " + $rc + ")")}' \
      >"$tmp/$name.json"
    rc=2
  fi
  case $rc in
    0)
      # Exit 0 always means it ran and agreed; checked anyway, so success cannot be faked.
      [ "$(jq -r '.ran == true and .ok == true' "$tmp/$name.json")" = true ] || rc=2
      ;;
    1 | 2 | 3) ;;
    *) rc=2 ;;
  esac
  echo "$rc" >"$tmp/$name.rc"
  echo "-- $name: exit $rc"
  # The judge's stderr may quote the program: indented, so no line can start a workflow command.
  if [ -s "$tmp/$name.err" ]; then
    head -c 4000 "$tmp/$name.err" | sed 's/^/   | /'
    echo
  fi
}
compare verify
compare workload
compare wrapper --wrapper "$wrapper"

worst=0
first=''
for name in verify workload wrapper; do
  rc=$(cat "$tmp/$name.rc")
  case $rc in
    1) worst=1 ;;
    2) [ "$worst" = 1 ] || worst=2 ;;
    3) [ "$worst" != 0 ] || worst=3 ;;
  esac
done
if [ "$worst" != 0 ]; then
  for name in verify workload wrapper; do
    if [ "$(cat "$tmp/$name.rc")" = "$worst" ]; then
      first=$name
      break
    fi
  done
fi

jq -n --arg seed "$seed" --arg worst "$worst" --arg first "$first" \
  --slurpfile v "$tmp/verify.json" --slurpfile w "$tmp/workload.json" --slurpfile x "$tmp/wrapper.json" '
  ($v[0]) as $v | ($w[0]) as $w | ($x[0]) as $x
  | {verify: $v, workload: $w, wrapper: $x} as $r
  | {
      ran: ([$v, $w, $x] | all(.ran == true)),
      ok: (if $worst == "0" then true elif $worst == "3" then null else false end),
      seed: ($seed | tonumber),
      verify: $v, workload: $w, wrapper: $x,
      detail: (if $worst == "0"
        then "\([$v, $w, $x] | map(.cases | length) | add) cases agree"
        else "\($first): \($r[$first] | .detail // .error // "no detail" | tostring)" end)
    }' >"$result"
jq -c '{ran, ok, seed, detail}' "$result"
exit "$worst"
