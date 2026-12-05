#!/usr/bin/env bash
# Point cb.pin at another cb release.
#
#   scripts/dev/bump-cb.sh <version>      e.g. scripts/dev/bump-cb.sh 0.2.0
#
# Reads each asset's sha256 from two independent places, the GitHub release
# API (`gh api`, digests computed by GitHub) and the release's SHA256SUMS
# file, and rewrites cb.pin only if both agree on both assets. Otherwise it
# exits 1 and writes nothing. Review `git diff cb.pin` before committing.
# Override for tests: CB_PIN (default <repo>/cb.pin).
set -euo pipefail

REPO=Ryun1/auto-research-challenge-builder
TARGETS="x86_64-unknown-linux-gnu aarch64-apple-darwin"

die() {
  printf 'bump-cb.sh: %s\n' "$1" >&2
  exit 1
}

[ $# = 1 ] || die "usage: scripts/dev/bump-cb.sh <version>"
version=$1
re_version='^[0-9]+\.[0-9]+\.[0-9]+$'
[[ $version =~ $re_version ]] || die "version must match $re_version"
root=$(CDPATH='' cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
pin=${CB_PIN:-$root/cb.pin}
tag="cb-v$version"

tmp=$(mktemp -d "${TMPDIR:-/tmp}/bump-cb.XXXXXX")
new="$pin.new.$$"
trap 'rm -rf "$tmp"; rm -f "$new"' EXIT

gh api "repos/$REPO/releases/tags/$tag" --jq '.assets[] | "\(.name) \(.digest)"' >"$tmp/api" ||
  die "gh api could not read release $tag"
curl -fsSL --proto '=https' --proto-redir '=https' --retry 3 --max-time 60 --max-filesize 65536 \
  -o "$tmp/sums" "https://github.com/$REPO/releases/download/$tag/SHA256SUMS" ||
  die "could not download SHA256SUMS of $tag"

# one <file> <regex>: the single line of <file> matching <regex>, or die.
one() {
  local lines
  lines=$(grep -E -- "$2" "$1" || true)
  [ -n "$lines" ] || return 1
  [ "$(printf '%s\n' "$lines" | wc -l | tr -d ' ')" = 1 ] || return 1
  printf '%s\n' "$lines"
}

hashes=''
for t in $TARGETS; do
  name="cb-$t"
  a=$(one "$tmp/api" "^$name sha256:[0-9a-f]{64}\$") ||
    die "the release API does not list exactly one $name with a sha256 digest"
  a=${a##*sha256:}
  s=$(one "$tmp/sums" "^[0-9a-f]{64}  \*?$name\$") ||
    die "SHA256SUMS does not list exactly one $name"
  s=${s%% *}
  [ "$a" = "$s" ] || die "$name: the release API says $a, SHA256SUMS says $s"
  hashes="$hashes$t=$a
"
done

{
  echo '# cb release pinned by this repository: scripts/get-cb.sh checks these before running anything.'
  echo '# Bump with scripts/dev/bump-cb.sh <version>; review the diff.'
  echo "version=$version"
  printf '%s' "$hashes"
} >"$new"
mv -f -- "$new" "$pin"
echo "cb.pin -> $version"
