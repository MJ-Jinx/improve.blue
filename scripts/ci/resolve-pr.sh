#!/usr/bin/env bash
# Comment's resolve job: the PR a Submission run was for. GitHub leaves
# workflow_run.pull_requests empty for a PR from a fork, so it is looked up through the API:
# the open PRs into main from HEAD_OWNER:HEAD_BRANCH whose head is HEAD_SHA. Never from an
# artifact.
#
# Env: REPO HEAD_OWNER HEAD_BRANCH HEAD_SHA (from the workflow_run event), GH_TOKEN.
# Outputs, with exactly one match: pr, login (the PR author), login_id (their numeric id),
# sha (HEAD_SHA). No match: a notice and no outputs (the comment job is skipped). Two or more:
# it fails.
set -euo pipefail
here=$(CDPATH='' cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=scripts/ci/lib.sh
. "$here/lib.sh"

need REPO "$RE_REPO"
need HEAD_OWNER "$RE_LOGIN"
need HEAD_SHA "$RE_SHA"
# A branch name is the PR author's text: passed to the API as a form field, never printed.
[ -n "${HEAD_BRANCH:-}" ] || die "HEAD_BRANCH is empty"
case $HEAD_BRANCH in *$'\n'* | *$'\r'*) die "HEAD_BRANCH is malformed" ;; esac

pulls=$(gh api -X GET "repos/$REPO/pulls" -f state=open -f base=main -f head="$HEAD_OWNER:$HEAD_BRANCH" --paginate)
# --paginate prints one array per page: jq reads them in turn.
matches=$(printf '%s\n' "$pulls" | jq -c --arg sha "$HEAD_SHA" \
  '.[] | select(.head.sha == $sha and .base.ref == "main") | [.number, .user.login, .user.id]')
n=$(grep -c . <<<"$matches" || true)
case $n in
  0)
    note "no open PR into main has head $HEAD_SHA (closed, or pushed again since); nothing to comment on"
    exit 0
    ;;
  1) ;;
  *) die "$n open PRs into main have head $HEAD_SHA; not guessing which one this run was for" ;;
esac

pr=$(jq -r '.[0] | tostring' <<<"$matches")
login=$(jq -r '.[1] | tostring' <<<"$matches")
login_id=$(jq -r '.[2] | tostring' <<<"$matches")
valid "$pr" "$RE_NUM" || die "the API's PR number is malformed"
valid "$login" "$RE_LOGIN" || die "the API's PR author login is malformed"
valid "$login_id" "$RE_NUM" || die "the API's PR author id is malformed"
out pr "$RE_NUM" "$pr"
out login "$RE_LOGIN" "$login"
out login_id "$RE_NUM" "$login_id"
out sha "$RE_SHA" "$HEAD_SHA"
note "PR #$pr by $login ($login_id) at $HEAD_SHA"
