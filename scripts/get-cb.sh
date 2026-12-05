#!/usr/bin/env bash
# Fetch the cb release pinned in cb.pin, check its sha256, and only then make
# it executable and run it. Prints the absolute path of the binary.
#
#   scripts/get-cb.sh [--github-path]
#
# --github-path also appends the binary's directory to $GITHUB_PATH.
#
# Trust: cb.pin is trusted only as it is on `main` (the workflows check out
# `main` to run this; a participant runs their own copy). The download is not
# trusted: anything but the pinned bytes is refused and leaves nothing behind.
#
# Exit codes: 0 ok; 1 sha256 or `cb --version` mismatch; 2 download failed;
# 3 cannot run here: no prebuilt binary for this platform (build from source,
# as printed), or no working sha256 tool (shasum or sha256sum);
# 4 bad cb.pin; 5 bad usage.
#
# Overrides, for tests only: CB_PIN, CB_DEST, CB_URL_BASE, CB_UNAME_S,
# CB_UNAME_M, CB_GLIBC.
set -euo pipefail

REPO_URL=https://github.com/Ryun1/auto-research-challenge-builder
MIN_GLIBC_MAJOR=2
MIN_GLIBC_MINOR=39
MAX_BYTES=67108864 # 64 MiB; the 0.1.0 binaries are under 5 MB

die() { # code, message
  printf 'get-cb.sh: %s\n' "$2" >&2
  exit "$1"
}

github_path=false
for arg in "$@"; do
  case "$arg" in
    --github-path) github_path=true ;;
    *) die 5 "usage: scripts/get-cb.sh [--github-path]" ;;
  esac
done
if $github_path && [ -z "${GITHUB_PATH:-}" ]; then
  die 5 "--github-path needs GITHUB_PATH to be set"
fi

repo=$(CDPATH='' cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
pin=${CB_PIN:-$repo/cb.pin}

# 1. The pin, before anything else (and before any network access).
bad_pin() { die 4 "bad cb.pin: $1 ($pin)"; }
[ -f "$pin" ] && [ -r "$pin" ] || bad_pin "cannot read it"
[ "$(wc -c <"$pin" | tr -d ' ')" -le 4096 ] || bad_pin "larger than 4096 bytes"
if LC_ALL=C grep -q "$(printf '\r')" "$pin"; then
  bad_pin "carriage return found: use LF line endings"
fi
# Counted, not captured: $(...) would drop NUL bytes and hide them.
if [ "$(LC_ALL=C tr -d '\n -~' <"$pin" | wc -c | tr -d ' ')" != 0 ]; then
  bad_pin "only printable ASCII, spaces and LF line endings are allowed (no NUL, tab or other control bytes)"
fi
re_version='^[0-9]+\.[0-9]+\.[0-9]+$'
re_hash='^[0-9a-f]{64}$'
version='' hash_linux='' hash_mac=''
n=0
while IFS= read -r line || [ -n "$line" ]; do
  n=$((n + 1))
  case "$line" in
    '' | '#'*) continue ;;
    *=*) ;;
    *) bad_pin "line $n is not key=value" ;;
  esac
  key=${line%%=*}
  value=${line#*=}
  case "$key" in
    version)
      [ -z "$version" ] || bad_pin "line $n: version given twice"
      [[ $value =~ $re_version ]] || bad_pin "line $n: version must match $re_version"
      version=$value
      ;;
    x86_64-unknown-linux-gnu | aarch64-apple-darwin)
      if [ "$key" = x86_64-unknown-linux-gnu ]; then seen=$hash_linux; else seen=$hash_mac; fi
      [ -z "$seen" ] || bad_pin "line $n: $key given twice"
      [[ $value =~ $re_hash ]] || bad_pin "line $n: $key must match $re_hash"
      if [ "$key" = x86_64-unknown-linux-gnu ]; then hash_linux=$value; else hash_mac=$value; fi
      ;;
    *) bad_pin "line $n: unknown key (expected version, x86_64-unknown-linux-gnu or aarch64-apple-darwin, with no spaces)" ;;
  esac
done <"$pin"
[ -n "$version" ] || bad_pin "no version= line"
[ -n "$hash_linux" ] || bad_pin "no x86_64-unknown-linux-gnu= line"
[ -n "$hash_mac" ] || bad_pin "no aarch64-apple-darwin= line"

# The platform, also before any network access.
build="cargo install --locked --git $REPO_URL --tag cb-v$version cb  (Rust 1.97.1), then export CB_BIN=\"\$HOME/.cargo/bin/cb\""
uname_s=${CB_UNAME_S:-$(uname -s)}
uname_m=${CB_UNAME_M:-$(uname -m)}
case "$uname_s $uname_m" in
  "Linux x86_64") target=x86_64-unknown-linux-gnu expected=$hash_linux ;;
  "Darwin arm64") target=aarch64-apple-darwin expected=$hash_mac ;;
  *)
    case "$uname_s" in
      MINGW* | MSYS* | CYGWIN*)
        printf 'get-cb.sh: on Windows, run the scripts in WSL (Ubuntu 24.04 or later), which gets the Linux binary; or:\n' >&2
        ;;
    esac
    die 3 "no cb binary for $uname_s $uname_m. Build it: $build"
    ;;
esac
if [ "$target" = x86_64-unknown-linux-gnu ]; then
  glibc=${CB_GLIBC:-}
  if [ -z "$glibc" ]; then
    glibc=$(getconf GNU_LIBC_VERSION 2>/dev/null || true)
    glibc=${glibc#glibc }
  fi
  re_glibc='^([0-9]+)\.([0-9]+)'
  if ! [[ $glibc =~ $re_glibc ]]; then
    die 3 "no glibc found (the Linux cb needs glibc >= $MIN_GLIBC_MAJOR.$MIN_GLIBC_MINOR): $build"
  fi
  major=$((10#${BASH_REMATCH[1]}))
  minor=$((10#${BASH_REMATCH[2]}))
  if [ "$major" -lt "$MIN_GLIBC_MAJOR" ] ||
    { [ "$major" -eq "$MIN_GLIBC_MAJOR" ] && [ "$minor" -lt "$MIN_GLIBC_MINOR" ]; }; then
    die 3 "glibc $glibc < $MIN_GLIBC_MAJOR.$MIN_GLIBC_MINOR: $build"
  fi
fi

# The sha256 tool, also before any network access. shasum comes with perl,
# which minimal Linux images (containers, some WSL images) lack.
if command -v shasum >/dev/null 2>&1; then
  hasher=(shasum -a 256)
elif command -v sha256sum >/dev/null 2>&1; then
  hasher=(sha256sum)
else
  die 3 "no sha256 tool: install shasum (perl) or sha256sum (coreutils)"
fi
# sha256_of <file>: sets HASH to the file's sha256, or exits 3 if the tool
# fails or prints anything but 64 lower-case hex digits.
sha256_of() {
  local out
  out=$("${hasher[@]}" <"$1" 2>/dev/null) || out=''
  HASH=${out%% *}
  [[ $HASH =~ $re_hash ]] || die 3 "${hasher[0]} gave no sha256 for $1"
}

# The destination.
dest_in=${CB_DEST:-$repo/.cb/bin}
case "$dest_in" in
  *$'\n'* | *$'\r'*) die 5 "CB_DEST must not contain a line break" ;;
esac
mkdir -p -- "$dest_in"
dest=$(CDPATH='' cd -- "$dest_in" && pwd)
cb="$dest/cb"

part=''
vpart=''
# A refused or failed download is deleted on exit, whatever the reason.
cleanup() {
  if [ -n "$part" ]; then rm -f -- "$part"; fi
  if [ -n "$vpart" ]; then rm -f -- "$vpart"; fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# 2. Reuse a verified binary.
reuse=false
if [ -f "$cb" ] && [ -r "$cb" ] &&
  [ "$(cat -- "$dest/cb.version" 2>/dev/null || true)" = "$version" ]; then
  sha256_of "$cb"
  if [ "$HASH" = "$expected" ]; then
    reuse=true
    chmod 755 "$cb" # verified above; artifacts and copies can drop the mode
  fi
fi

if ! $reuse; then
  # 3. Download into a fresh file in the same directory (so the rename is atomic).
  url="${CB_URL_BASE:-$REPO_URL/releases/download/cb-v$version}/cb-$target"
  part=$(mktemp "$dest/.cb.part.XXXXXXXX")
  if ! curl -fsSL --proto '=https,file' --proto-redir '=https' --retry 3 --max-time 300 \
    --max-filesize "$MAX_BYTES" -o "$part" "$url"; then
    die 2 "download failed: $url"
  fi
  # 4. Verify before anything else touches it.
  sha256_of "$part"
  if [ "$HASH" != "$expected" ]; then
    die 1 "sha256 mismatch for cb-$target: expected $expected, got $HASH"
  fi
  # 5. Only now: executable, in place, recorded.
  chmod 755 "$part"
  mv -f -- "$part" "$cb"
  part=''
  vpart=$(mktemp "$dest/.cb.version.XXXXXXXX")
  printf '%s\n' "$version" >"$vpart"
  chmod 644 "$vpart"
  mv -f -- "$vpart" "$dest/cb.version"
  vpart=''
fi

# 6. The binary must say it is the pinned version.
if ! got=$("$cb" --version 2>&1); then
  die 1 "$cb --version failed: $(printf '%s' "$got" | head -n 3)"
fi
if [ "$got" != "cb $version" ]; then
  die 1 "$cb --version printed '$(printf '%s' "$got" | head -n 1 | cut -c 1-100)', expected 'cb $version'"
fi

if $github_path; then
  printf '%s\n' "$dest" >>"$GITHUB_PATH"
fi
printf '%s\n' "$cb"
