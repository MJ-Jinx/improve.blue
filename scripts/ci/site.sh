#!/usr/bin/env bash
# Site's build job: the public status site in ./site, which the workflow then deploys with
# GitHub Pages. Trusted: it runs on a checkout of main and never builds or runs submission code.
#
# Env: SITE_URL (where site/ is served), REPO (owner/name), GH_TOKEN (read-only: pull requests).
# Working directory: anywhere in a checkout of main; it runs from the repository root.
#
#   1. cb feed --out site --base-url SITE_URL --at <now>: the feeds and the pages. Every text a
#      submission wrote reaches the pages only through cb feed, which escapes it (docs/site.md).
#   2. site/state.json: {"generated_at", "pulls": [{number, title, author, created_at, draft,
#      challenges}]}, the repository's open pull requests and the challenges whose files each
#      touches. Nothing else: no workflow runs, no URL and no repository name (the page builds
#      each link from the number and site.toml's repo). Titles, logins and file names are written
#      by strangers: they go from the API into JSON through jq only, and are never part of a
#      command line, a workflow command or a file name here. A failed API call fails the script,
#      so the state is never silently partial.
set -euo pipefail
here=$(CDPATH='' cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=scripts/ci/lib.sh
. "$here/lib.sh"

need SITE_URL '^https?://[A-Za-z0-9._~:/-]{1,200}$'
need REPO "$RE_REPO"
[ -n "${GH_TOKEN:-}" ] || die "GH_TOKEN is not set"

root=$(CDPATH='' cd -- "$here/../.." && pwd)
cd "$root"

cb feed --out site --base-url "$SITE_URL" --at "$(date -u +%FT%TZ)"
[ -f site/index.html ] || die "cb feed wrote no site/index.html"

tmp=$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/site.XXXXXX")
trap 'rm -rf "$tmp"' EXIT

# Every open pull request, all pages: the oldest waiting ones must not drop off the list.
gh api --paginate "repos/$REPO/pulls?state=open&per_page=100" --jq '.[].number' >"$tmp/numbers.txt"
echo '[]' >"$tmp/pulls.json"
while IFS= read -r n; do
  valid "$n" "$RE_NUM" || die "the pulls API returned a number that is not one"
  # The file names stay JSON strings end to end (a name may hold a newline): each page is a JSON
  # array, and only the second path segment of a challenges/ file that is shaped like a slug is kept
  # (\A and \z: in jq's regexes `$` also matches before a final newline).
  gh api --paginate "repos/$REPO/pulls/$n/files?per_page=100" |
    jq -s '[.[][] | .filename | strings | select(startswith("challenges/")) | split("/")[1]
            | select(test("\\A[a-z0-9][a-z0-9-]*\\z"))] | unique' >"$tmp/touched.json"
  gh api "repos/$REPO/pulls/$n" --jq '{number, title, author: .user.login, created_at, draft}' |
    jq --slurpfile t "$tmp/touched.json" '. + {challenges: $t[0]}' >"$tmp/pull.json"
  jq --slurpfile p "$tmp/pull.json" '. + $p' "$tmp/pulls.json" >"$tmp/pulls.next"
  mv "$tmp/pulls.next" "$tmp/pulls.json"
done <"$tmp/numbers.txt"

jq -n --arg at "$(date -u +%FT%TZ)" --slurpfile pulls "$tmp/pulls.json" \
  '{generated_at: $at, pulls: $pulls[0]}' >site/state.json
jq -c '{generated_at, pulls: (.pulls | length)}' site/state.json
