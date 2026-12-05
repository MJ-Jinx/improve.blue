#!/usr/bin/env bash
# Submission's gate job: gates a PR against main's current tip.
#
# Env: BASE_REF PR HEAD_SHA AUTHOR (from the pull_request_target event).
# Working directory: a checkout of main (the tip is the base: pull_request.base.sha goes stale).
# Outputs: base (main's tip, which the score job checks out), ok, and slug when ok is true.
# Files: gate.json, and submission/ (the patched tree, as data) when the gate passes.
#
# The PR head is fetched as objects into refs/cb/head and never checked out; cb gate reads it
# with git and runs nothing from it.
set -euo pipefail
here=$(CDPATH='' cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=scripts/ci/lib.sh
. "$here/lib.sh"

# Expressions compare strings ignoring case (the job's `if:` would let `Main` through); this does not.
[ "${BASE_REF:-}" = main ] || die "the PR's base branch is not main"
need PR "$RE_NUM"
need HEAD_SHA "$RE_SHA"
need AUTHOR "$RE_LOGIN"

git fetch -q --no-tags origin "+refs/pull/$PR/head:refs/cb/head"
got=$(git rev-parse refs/cb/head)
[ "$got" = "$HEAD_SHA" ] ||
  die "refs/pull/$PR/head is $got, not the event's head $HEAD_SHA: the PR moved; its newer run decides"

base=$(git rev-parse HEAD)
valid "$base" "$RE_SHA" || die "cannot read main's tip"

rm -rf submission gate.json
# A refusal exits non-zero; gate.json says why, and Comment posts it.
cb gate --base "$base" --head "$HEAD_SHA" --actor "$AUTHOR" --out submission --json gate.json || true
[ -f gate.json ] || die "cb gate wrote no gate.json"
jq -c '{ok, slug, submission, tree, errors}' gate.json

ok=$(jq -r '.ok == true' gate.json)
slug=''
if [ "$ok" = true ]; then
  slug=$(jq -r '.slug // ""' gate.json)
  valid "$slug" "$RE_SLUG" || die "gate.json: the slug is malformed"
fi
# Every value is checked before the first output is written.
out base "$RE_SHA" "$base"
out ok "$RE_FLAG" "$ok"
if [ "$ok" = true ]; then
  out slug "$RE_SLUG" "$slug"
fi
