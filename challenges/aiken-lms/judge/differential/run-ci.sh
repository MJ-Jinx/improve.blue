#!/usr/bin/env bash
# run-ci.sh <uplc-exe> <uplc-judge>: the Haskell differential, as CI runs it.
#
# Runs `uplc-judge differential --raw` on every programs/*.flat.hex with
# toy-cases.json, and on every probes/*.uplc (imported first) with no
# arguments. Prints every JSON report, one per line, then a summary line.
#
# Exit (the most serious outcome wins):
#   0 every run ran and every case agrees;
#   1 a case disagrees, or a program was refused;
#   2 usage, I/O, import or infra failure, or the executable is not the pinned one;
#   3 not run (no pinned executable for this platform), or nothing was compared.
# Success needs at least one program run and every run to exit 0 with "ran": true.
# The first run that exits 2 (a timeout, a crash, the wrong executable) ends
# the script: the rest would most likely pay the same cost again. At worst a
# run takes 120 s per case: 6 programs x 5 cases + 6 probes = 36 cases, 72 min,
# which needs every case to finish just under its timeout; the first timeout
# ends its differential run, and that run's exit 2 ends this script.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)

if [ $# -ne 2 ]; then
  echo '{"ok": false, "detail": "usage: run-ci.sh <uplc-exe> <uplc-judge>"}'
  exit 2
fi
uplc=$1
judge=$2

tmp=$(mktemp -d "${TMPDIR:-/tmp}/uplc-run-ci.XXXXXX")
trap 'rm -rf "$tmp"' EXIT

runs=0
agreed=0
worst=0
stopped=0

# record <status>: keeps the most serious exit status (1 > 2 > 3 > 0).
record() {
  runs=$((runs + 1))
  case $1 in
    0) agreed=$((agreed + 1)) ;;
    1) worst=1 ;;
    2)
      [ "$worst" = 1 ] || worst=2
      stopped=1
      ;;
    *) [ "$worst" = 1 ] || [ "$worst" = 2 ] || worst=3 ;;
  esac
}

# compare <program-hex> <cases-json>: one differential run, printed and recorded.
compare() {
  local out status
  if out=$("$judge" differential --raw --program "$1" --cases "$2" --uplc "$uplc"); then
    status=0
    # Exit 0 always means it ran; checked anyway so success cannot be faked.
    case $out in
      *'"ran":true'*) ;;
      *) status=2 ;;
    esac
  else
    status=$?
  fi
  printf '%s\n' "$out"
  record "$status"
}

programs=0
for program in "$here"/programs/*.flat.hex; do
  [ -f "$program" ] || continue
  [ "$stopped" = 0 ] || break
  programs=$((programs + 1))
  compare "$program" "$here/toy-cases.json"
done

printf '%s\n' '{"cases": [{"id": "probe", "args": []}]}' > "$tmp/probe-cases.json"
for probe in "$here"/probes/*.uplc; do
  [ -f "$probe" ] || continue
  [ "$stopped" = 0 ] || break
  name=$(basename "$probe" .uplc)
  if out=$("$judge" import "$probe" --out "$tmp/$name.hex"); then
    compare "$tmp/$name.hex" "$tmp/probe-cases.json"
  else
    status=$?
    printf '%s\n' "$out"
    record "$status"
  fi
done

if [ "$programs" = 0 ] || [ "$runs" = 0 ]; then
  echo '{"ok": false, "detail": "nothing was compared: no programs/*.flat.hex"}'
  exit 3
fi

if [ "$worst" = 0 ] && [ "$agreed" = "$runs" ]; then
  ok=true
else
  ok=false
  [ "$worst" != 0 ] || worst=2
fi
printf '{"ok": %s, "runs": %d, "agreed": %d, "stopped_early": %s, "exit": %d}\n' \
  "$ok" "$runs" "$agreed" "$([ "$stopped" = 1 ] && echo true || echo false)" "$worst"
exit "$worst"
