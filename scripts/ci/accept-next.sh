#!/usr/bin/env bash
# Accept's next job: after a verdict, dispatches Accept again if any landed patch is still
# pending. Each run decides one id, so the drain continues one run at a time.
#
# Env: REPO (owner/name), GH_TOKEN (actions: write); SLUG ID (what this run decided; logged).
# Working directory: a full-history checkout of main.
set -euo pipefail
here=$(CDPATH='' cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=scripts/ci/lib.sh
. "$here/lib.sh"

need REPO "$RE_REPO"
if valid "${SLUG:-}" "$RE_SLUG" && valid "${ID:-}" "$RE_ID"; then
  note "this run decided $SLUG/$ID"
fi

# The verdict was pushed after this job's checkout was made.
git fetch -q origin +refs/heads/main:refs/remotes/origin/main
git reset -q --hard origin/main

left=0
for toml in challenges/*/challenge.toml; do
  [ -f "$toml" ] || continue
  slug=${toml#challenges/}
  slug=${slug%/challenge.toml}
  valid "$slug" "$RE_SLUG" || continue
  is_patch_mode "$toml" || continue
  n=$(cb pending "$slug" | jq '.pending | length')
  valid "$n" "$RE_NUM" || die "cb pending $slug: unexpected output"
  [ "$n" = 0 ] || note "$slug: $n pending"
  left=$((left + n))
done
if [ "$left" -gt 0 ]; then
  gh workflow run accept.yml --ref main -R "$REPO"
  note "dispatched Accept for the next pending patch"
else
  note "nothing pending"
fi
