#!/usr/bin/env bash
# Tests for scripts/get-cb.sh and scripts/dev/bump-cb.sh.
# No network and no downloaded binary: the "release" is a local shell script
# served over file://, and curl/gh are replaced by stubs where a case needs it.
# CB_TEST_NETWORK=1 adds `real_release`, which fetches the pinned cb for this
# machine from GitHub and runs `cb --version`.
set -euo pipefail

HERE=$(CDPATH='' cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
REPO=$(CDPATH='' cd -- "$HERE/../.." && pwd)
GET="$REPO/scripts/get-cb.sh"
BUMP="$REPO/scripts/dev/bump-cb.sh"

BASE=$(mktemp -d "${TMPDIR:-/tmp}/get-cb-test.XXXXXX")
trap 'rm -rf "$BASE"' EXIT
T="$BASE/t"
mkdir -p "$T/srv" "$T/stub" "$T/pins"

FAILS=0
ok() { printf 'ok %s\n' "$1"; }
fail() {
  printf 'FAIL %s: %s\n' "$1" "$2"
  FAILS=$((FAILS + 1))
}
sha() {
  local h
  h=$(shasum -a 256 <"$1")
  printf '%s\n' "${h%% *}"
}

# The fake release asset: proves whether it was ever executed.
ASSET="$T/asset"
cat >"$ASSET" <<EOF
#!/bin/sh
touch '$T/executed'
echo 'cb 9.9.9'
EOF
H=$(sha "$ASSET")
A64=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
serve() { cp "$ASSET" "$T/srv/cb-x86_64-unknown-linux-gnu" && cp "$ASSET" "$T/srv/cb-aarch64-apple-darwin"; }
serve

# pin <file> <version> <linux-hash> <mac-hash>
pin() {
  printf '# test pin\nversion=%s\nx86_64-unknown-linux-gnu=%s\naarch64-apple-darwin=%s\n' "$2" "$3" "$4" >"$1"
}
pin "$T/pins/good" 9.9.9 "$H" "$H"
pin "$T/pins/badhash" 9.9.9 "$A64" "$A64"

export CB_PIN="$T/pins/good"
export CB_URL_BASE="file://$T/srv"
export CB_UNAME_S=Linux CB_UNAME_M=x86_64 CB_GLIBC=2.39
export CB_DEST="$T/dest"
unset GITHUB_PATH

# A curl that records that it was called and fails: proves "no network access".
cat >"$T/stub/curl" <<EOF
#!/bin/sh
touch '$T/curl-called'
exit 7
EOF
chmod 755 "$T/stub/curl"

# run [NAME=VALUE ...] command [args]: sets RC, OUT and ERR.
run() {
  set +e
  OUT=$(env "$@" 2>"$T/stderr")
  RC=$?
  set -e
  ERR=$(cat "$T/stderr")
}
has() { # dir, glob: whether <dir> holds a file matching <glob>
  [ -n "$(find "$1" -maxdepth 1 -name "$2" 2>/dev/null)" ]
}
no_leftovers() { # dir: no cb and no part files
  [ ! -e "$1/cb" ] && ! has "$1" '.cb.part.*'
}
fresh() { rm -rf "$T/dest" "$T/executed" "$T/curl-called"; }

# 1
fresh
run "$GET"
if [ "$RC" = 0 ] && [ "$OUT" = "$T/dest/cb" ] && [ -x "$T/dest/cb" ] &&
  [ "$("$T/dest/cb" --version)" = "cb 9.9.9" ] && [ "$(cat "$T/dest/cb.version")" = 9.9.9 ]; then
  ok good_hash_installs_and_prints_path
else fail good_hash_installs_and_prints_path "rc=$RC out=$OUT err=$ERR"; fi

# 2
rm -f "$T"/srv/*
run "$GET"
if [ "$RC" = 0 ] && [ "$OUT" = "$T/dest/cb" ]; then ok second_run_reuses_without_network
else fail second_run_reuses_without_network "rc=$RC out=$OUT err=$ERR"; fi
serve

# 3, 4
fresh
run CB_PIN="$T/pins/badhash" "$GET"
if [ "$RC" = 1 ] && [[ $ERR == *"sha256 mismatch for cb-x86_64-unknown-linux-gnu: expected $A64, got $H"* ]] &&
  no_leftovers "$T/dest"; then ok bad_hash_refuses_and_leaves_nothing
else fail bad_hash_refuses_and_leaves_nothing "rc=$RC err=$ERR $(find "$T/dest" 2>&1 | tr '\n' ' ')"; fi
if [ ! -e "$T/executed" ]; then ok never_executes_before_the_hash_check
else fail never_executes_before_the_hash_check "the asset ran"; fi

# 5
fresh
want="cargo install --locked --git https://github.com/Ryun1/auto-research-challenge-builder --tag cb-v9.9.9 cb"
for p in "Darwin x86_64" "Linux aarch64"; do
  run CB_UNAME_S="${p% *}" CB_UNAME_M="${p#* }" "$GET"
  last=$(printf '%s\n' "$ERR" | tail -n 1)
  if [ "$RC" = 3 ] && [ "$(printf '%s\n' "$ERR" | wc -l | tr -d ' ')" = 1 ] &&
    [[ $last == *"no cb binary for $p. Build it: $want  (Rust 1.97.1), then export CB_BIN=\"\$HOME/.cargo/bin/cb\"" ]] &&
    [ -z "$OUT" ] && no_leftovers "$T/dest"; then ok "unsupported_platform_says_how_to_build ($p)"
  else fail "unsupported_platform_says_how_to_build ($p)" "rc=$RC err=$ERR"; fi
done

# Windows (Git Bash / MSYS2 / Cygwin): the same refusal, preceded by a pointer to WSL.
run CB_UNAME_S=MINGW64_NT-10.0-22631 CB_UNAME_M=x86_64 "$GET"
if [ "$RC" = 3 ] && [[ $ERR == *WSL* ]] && [[ $ERR == *"$want"* ]]; then ok windows_points_to_wsl_or_cargo
else fail windows_points_to_wsl_or_cargo "rc=$RC err=$ERR"; fi

# 6
run CB_GLIBC=2.35 "$GET"
if [ "$RC" = 3 ] && [[ $ERR == *"glibc 2.35 < 2.39: $want"* ]] && no_leftovers "$T/dest"; then ok old_glibc_is_refused
else fail old_glibc_is_refused "rc=$RC err=$ERR"; fi
run CB_GLIBC=none "$GET"
if [ "$RC" = 3 ] && [[ $ERR == *"$want"* ]]; then ok unknown_libc_is_refused
else fail unknown_libc_is_refused "rc=$RC err=$ERR"; fi
run CB_GLIBC=2.40 "$GET"
if [ "$RC" = 0 ]; then ok newer_glibc_is_accepted; else fail newer_glibc_is_accepted "rc=$RC err=$ERR"; fi
run CB_GLIBC=3.1 "$GET"
if [ "$RC" = 0 ]; then ok glibc_3_is_accepted; else fail glibc_3_is_accepted "rc=$RC err=$ERR"; fi
run CB_UNAME_S=Darwin CB_UNAME_M=arm64 CB_GLIBC=2.35 CB_DEST="$T/mac" "$GET"
if [ "$RC" = 0 ] && [ "$OUT" = "$T/mac/cb" ]; then ok darwin_arm64_ignores_glibc
else fail darwin_arm64_ignores_glibc "rc=$RC err=$ERR"; fi

# 7
fresh
run CB_URL_BASE=http://127.0.0.1:9 "$GET"
if [ "$RC" = 2 ] && [[ $ERR == *"download failed: http://127.0.0.1:9/cb-x86_64-unknown-linux-gnu"* ]] &&
  no_leftovers "$T/dest"; then ok no_network_fails_cleanly
else fail no_network_fails_cleanly "rc=$RC err=$ERR"; fi

# 8 and the other malformed pins: exit 4 before any network access.
badpin() { # name, then the pin's content
  local name=$1
  printf '%s' "$2" >"$T/pins/$name"
  fresh
  run PATH="$T/stub:$PATH" CB_PIN="$T/pins/$name" "$GET"
  if [ "$RC" = 4 ] && [[ $ERR == *"bad cb.pin"* ]] && [ ! -e "$T/curl-called" ] && no_leftovers "$T/dest"; then
    ok "bad_pin ($name)"
  else fail "bad_pin ($name)" "rc=$RC err=$ERR curl-called=$([ -e "$T/curl-called" ] && echo yes || echo no)"; fi
}
L="x86_64-unknown-linux-gnu=$H"
M="aarch64-apple-darwin=$H"
badpin no_version "$L"$'\n'"$M"$'\n'
badpin malformed_line "version=9.9.9"$'\n'"$L"$'\n'"$M"$'\n'"garbage"$'\n'
badpin missing_platform "version=9.9.9"$'\n'"$L"$'\n'
badpin uppercase_hash "version=9.9.9"$'\n'"x86_64-unknown-linux-gnu=$(printf '%s' "$H" | tr a-f A-F)"$'\n'"$M"$'\n'
badpin short_hash "version=9.9.9"$'\n'"x86_64-unknown-linux-gnu=${H%?}"$'\n'"$M"$'\n'
badpin trailing_space "version=9.9.9 "$'\n'"$L"$'\n'"$M"$'\n'
badpin leading_space " version=9.9.9"$'\n'"$L"$'\n'"$M"$'\n'
badpin space_around_equals "version = 9.9.9"$'\n'"$L"$'\n'"$M"$'\n'
badpin tab "version=9.9.9"$'\t'$'\n'"$L"$'\n'"$M"$'\n'
badpin crlf "version=9.9.9"$'\r\n'"$L"$'\r\n'"$M"$'\r\n'
badpin crlf_on_a_comment "# c"$'\r\n'"version=9.9.9"$'\n'"$L"$'\n'"$M"$'\n'
badpin non_ascii_comment "# caf"$'\xc3\xa9'$'\n'"version=9.9.9"$'\n'"$L"$'\n'"$M"$'\n'
# shellcheck disable=SC2016 # the $( ) is meant literally
badpin metachar_version 'version=9.9.9$(touch x)'$'\n'"$L"$'\n'"$M"$'\n'
badpin semicolon_version "version=9.9.9;id"$'\n'"$L"$'\n'"$M"$'\n'
badpin two_part_version "version=9.9"$'\n'"$L"$'\n'"$M"$'\n'
badpin duplicate_key "version=9.9.9"$'\n'"version=9.9.9"$'\n'"$L"$'\n'"$M"$'\n'
badpin unknown_key "version=9.9.9"$'\n'"url=https://example.com"$'\n'"$L"$'\n'"$M"$'\n'
badpin empty ""
fresh
run PATH="$T/stub:$PATH" CB_PIN="$T/pins/does-not-exist" "$GET"
if [ "$RC" = 4 ] && [ ! -e "$T/curl-called" ]; then ok "bad_pin (missing_file)"
else fail "bad_pin (missing_file)" "rc=$RC err=$ERR"; fi
printf 'version=9.9.9\n%s\n%s' "$L" "$M" >"$T/pins/no_final_newline"
run CB_PIN="$T/pins/no_final_newline" "$GET"
if [ "$RC" = 0 ]; then ok pin_without_final_newline_is_read
else fail pin_without_final_newline_is_read "rc=$RC err=$ERR"; fi

# 9
fresh
run GITHUB_PATH="$T/gp" "$GET" --github-path
if [ "$RC" = 0 ] && [ "$OUT" = "$T/dest/cb" ] && [ "$(cat "$T/gp")" = "$T/dest" ]; then ok github_path
else fail github_path "rc=$RC out=$OUT err=$ERR gp=$(cat "$T/gp" 2>&1)"; fi
run "$GET" --github-path
if [ "$RC" = 5 ]; then ok github_path_without_GITHUB_PATH_is_refused
else fail github_path_without_GITHUB_PATH_is_refused "rc=$RC err=$ERR"; fi
run "$GET" --bogus
if [ "$RC" = 5 ]; then ok unknown_argument_is_refused; else fail unknown_argument_is_refused "rc=$RC err=$ERR"; fi

# Hostile downloads: each ends in a refusal with nothing left at the destination.
fresh
head -c 20 "$ASSET" >"$T/srv/cb-x86_64-unknown-linux-gnu"
run "$GET"
if [ "$RC" = 1 ] && [[ $ERR == *"sha256 mismatch"* ]] && no_leftovers "$T/dest" && [ ! -e "$T/executed" ]; then
  ok truncated_download_is_refused
else fail truncated_download_is_refused "rc=$RC err=$ERR"; fi
fresh
{ cat "$ASSET" && dd if=/dev/zero bs=1048576 count=65 2>/dev/null; } >"$T/srv/cb-x86_64-unknown-linux-gnu"
run "$GET"
if [ "$RC" = 2 ] && [[ $ERR == *"download failed"* ]] && no_leftovers "$T/dest"; then ok oversized_download_is_refused
else fail oversized_download_is_refused "rc=$RC err=$ERR"; fi
serve

# A curl that "succeeds" with an HTML error page (as a captive portal or a
# redirect to the wrong place would), and records its arguments.
mkdir -p "$T/stub-html"
cat >"$T/stub-html/curl" <<EOF
#!/bin/sh
printf '%s\n' "\$@" >'$T/curl-args'
while [ \$# -gt 0 ]; do [ "\$1" = -o ] && out=\$2; shift; done
printf '<!DOCTYPE html><html><body>404</body></html>\n' >"\$out"
EOF
chmod 755 "$T/stub-html/curl"
fresh
run PATH="$T/stub-html:$PATH" "$GET"
if [ "$RC" = 1 ] && [[ $ERR == *"sha256 mismatch"* ]] && no_leftovers "$T/dest" && [ ! -e "$T/executed" ]; then
  ok html_error_page_is_refused
else fail html_error_page_is_refused "rc=$RC err=$ERR"; fi
args=$(cat "$T/curl-args" 2>/dev/null | tr '\n' ' ' || true)
if [[ $args == *"--proto =https,file "* ]] && [[ $args == *"--proto-redir =https "* ]] &&
  [[ $args == *"--max-filesize "* ]] && [[ $args == *"-f"* ]]; then ok curl_refuses_non_https_redirects
else fail curl_refuses_non_https_redirects "args: $args"; fi

# A curl that writes part of the file, then fails.
mkdir -p "$T/stub-cut"
cat >"$T/stub-cut/curl" <<EOF
#!/bin/sh
while [ \$# -gt 0 ]; do [ "\$1" = -o ] && out=\$2; shift; done
head -c 20 '$ASSET' >"\$out"
exit 18
EOF
chmod 755 "$T/stub-cut/curl"
fresh
run PATH="$T/stub-cut:$PATH" "$GET"
if [ "$RC" = 2 ] && no_leftovers "$T/dest"; then ok failed_transfer_leaves_nothing
else fail failed_transfer_leaves_nothing "rc=$RC err=$ERR"; fi

# An existing cb with the wrong hash is replaced only after the new download verifies.
fresh
mkdir -p "$T/dest"
printf '#!/bin/sh\necho old\n' >"$T/dest/cb"
chmod 755 "$T/dest/cb"
run CB_PIN="$T/pins/badhash" "$GET"
if [ "$RC" = 1 ] && [ "$(cat "$T/dest/cb")" = "$(printf '#!/bin/sh\necho old')" ]; then
  ok wrong_existing_kept_until_a_download_verifies
else fail wrong_existing_kept_until_a_download_verifies "rc=$RC err=$ERR"; fi
run "$GET"
if [ "$RC" = 0 ] && [ "$(sha "$T/dest/cb")" = "$H" ]; then ok wrong_existing_is_replaced
else fail wrong_existing_is_replaced "rc=$RC err=$ERR"; fi

# A tampered cb next to a matching cb.version is never run: it is downloaded again.
printf '#!/bin/sh\ntouch %s\necho cb 9.9.9\n' "'$T/tampered-ran'" >"$T/dest/cb"
chmod 755 "$T/dest/cb"
run "$GET"
if [ "$RC" = 0 ] && [ "$(sha "$T/dest/cb")" = "$H" ] && [ ! -e "$T/tampered-ran" ]; then ok tampered_existing_is_not_reused
else fail tampered_existing_is_not_reused "rc=$RC err=$ERR"; fi

# A right hash with the wrong cb.version is downloaded again; a lost exec bit is restored.
echo 0.0.1 >"$T/dest/cb.version"
chmod 644 "$T/dest/cb"
run "$GET"
if [ "$RC" = 0 ] && [ -x "$T/dest/cb" ] && [ "$(cat "$T/dest/cb.version")" = 9.9.9 ]; then ok stale_version_file_redownloads
else fail stale_version_file_redownloads "rc=$RC err=$ERR"; fi
chmod 644 "$T/dest/cb"
rm -f "$T"/srv/*
run "$GET"
if [ "$RC" = 0 ] && [ -x "$T/dest/cb" ]; then ok reuse_restores_exec_bit
else fail reuse_restores_exec_bit "rc=$RC err=$ERR"; fi
serve

# The hash matches but the binary reports another version: refused.
pin "$T/pins/otherversion" 9.9.8 "$H" "$H"
fresh
run CB_PIN="$T/pins/otherversion" "$GET"
if [ "$RC" = 1 ] && [[ $ERR == *"cb 9.9.8"* ]] && [ -z "$OUT" ]; then ok version_mismatch_is_refused
else fail version_mismatch_is_refused "rc=$RC err=$ERR"; fi

# Spaces in the destination and pin paths.
mkdir -p "$T/a pin dir"
cp "$T/pins/good" "$T/a pin dir/cb.pin"
run CB_PIN="$T/a pin dir/cb.pin" CB_DEST="$T/dest with space/bin" "$GET"
if [ "$RC" = 0 ] && [ "$OUT" = "$T/dest with space/bin/cb" ] && [ "$("$OUT" --version)" = "cb 9.9.9" ]; then
  ok destination_with_spaces
else fail destination_with_spaces "rc=$RC out=$OUT err=$ERR"; fi

# A relative destination is printed as an absolute path.
mkdir -p "$T/cwd"
# shellcheck disable=SC2016 # $1 and $2 are the inner shell's
run CB_DEST=rel/bin bash -c 'cd "$1" && "$2"' _ "$T/cwd" "$GET"
if [ "$RC" = 0 ] && [ "$OUT" = "$T/cwd/rel/bin/cb" ]; then ok relative_destination_is_made_absolute
else fail relative_destination_is_made_absolute "rc=$RC out=$OUT err=$ERR"; fi

# Two runs at once both succeed and leave one complete binary and no part files.
fresh
pids=""
for i in 1 2 3 4; do
  env "$GET" >"$T/par.$i.out" 2>"$T/par.$i.err" &
  pids="$pids $!"
done
prc=0
for p in $pids; do wait "$p" || prc=$?; done
if [ "$prc" = 0 ] && [ "$(sha "$T/dest/cb")" = "$H" ] && ! has "$T/dest" '.cb.part.*' &&
  ! has "$T/dest" '.cb.version.*'; then ok concurrent_runs_are_safe
else fail concurrent_runs_are_safe "rc=$prc $(cat "$T"/par.*.err)"; fi

# bump-cb.sh, with gh and curl stubbed: both sources must agree.
H2=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
mkdir -p "$T/stub-bump"
cat >"$T/stub-bump/gh" <<EOF
#!/bin/sh
printf '%s\n' "\$@" >'$T/gh-args'
cat '$T/gh-out'
EOF
cat >"$T/stub-bump/curl" <<EOF
#!/bin/sh
printf '%s\n' "\$@" >'$T/bump-curl-args'
while [ \$# -gt 0 ]; do [ "\$1" = -o ] && out=\$2; shift; done
cat '$T/sums' >"\$out"
EOF
chmod 755 "$T/stub-bump/gh" "$T/stub-bump/curl"
bump() { # gh-output, sums, version
  printf '%s' "$1" >"$T/gh-out"
  printf '%s' "$2" >"$T/sums"
  cp "$T/pins/good" "$T/bump.pin"
  run PATH="$T/stub-bump:$PATH" CB_PIN="$T/bump.pin" "$BUMP" "$3"
}
GHOUT="cb-aarch64-apple-darwin sha256:$H2
cb-x86_64-unknown-linux-gnu sha256:$A64
SHA256SUMS sha256:$H
"
SUMS="$A64  cb-x86_64-unknown-linux-gnu
$H2  cb-aarch64-apple-darwin
"
bump "$GHOUT" "$SUMS" 1.2.3
expect="# cb release pinned by this repository: scripts/get-cb.sh checks these before running anything.
# Bump with scripts/dev/bump-cb.sh <version>; review the diff.
version=1.2.3
x86_64-unknown-linux-gnu=$A64
aarch64-apple-darwin=$H2"
if [ "$RC" = 0 ] && [ "$(cat "$T/bump.pin")" = "$expect" ] &&
  [ "$(sed -n 2p "$T/gh-args")" = repos/Ryun1/auto-research-challenge-builder/releases/tags/cb-v1.2.3 ] &&
  grep -qx 'https://github.com/Ryun1/auto-research-challenge-builder/releases/download/cb-v1.2.3/SHA256SUMS' "$T/bump-curl-args"; then
  ok bump_writes_the_pin_when_sources_agree
else fail bump_writes_the_pin_when_sources_agree "rc=$RC err=$ERR pin=$(cat "$T/bump.pin")"; fi
bump "$GHOUT" "$H  cb-x86_64-unknown-linux-gnu
$H2  cb-aarch64-apple-darwin
" 1.2.3
if [ "$RC" = 1 ] && cmp -s "$T/bump.pin" "$T/pins/good"; then ok bump_disagreement_writes_nothing
else fail bump_disagreement_writes_nothing "rc=$RC err=$ERR"; fi
bump "cb-x86_64-unknown-linux-gnu sha256:$A64
" "$SUMS" 1.2.3
if [ "$RC" = 1 ] && cmp -s "$T/bump.pin" "$T/pins/good"; then ok bump_missing_asset_writes_nothing
else fail bump_missing_asset_writes_nothing "rc=$RC err=$ERR"; fi
bump "$GHOUT" "$SUMS$A64  cb-aarch64-apple-darwin
" 1.2.3
if [ "$RC" = 1 ] && cmp -s "$T/bump.pin" "$T/pins/good"; then ok bump_duplicate_sums_line_writes_nothing
else fail bump_duplicate_sums_line_writes_nothing "rc=$RC err=$ERR"; fi
rm -f "$T/gh-args"
bump "$GHOUT" "$SUMS" '1.2;id'
if [ "$RC" != 0 ] && [ ! -e "$T/gh-args" ] && cmp -s "$T/bump.pin" "$T/pins/good"; then ok bump_bad_version_is_refused
else fail bump_bad_version_is_refused "rc=$RC err=$ERR"; fi

# 10
if [ "${CB_TEST_NETWORK:-}" = 1 ]; then
  pinned=$(sed -n 's/^version=//p' "$REPO/cb.pin")
  run -u CB_PIN -u CB_URL_BASE -u CB_UNAME_S -u CB_UNAME_M -u CB_GLIBC CB_DEST="$T/real dest" "$GET"
  if [ "$RC" = 0 ] && [ "$OUT" = "$T/real dest/cb" ] && v=$("$OUT" --version) && [ "$v" = "cb $pinned" ]; then
    ok "real_release ($v)"
  else fail real_release "rc=$RC out=$OUT err=$ERR"; fi
fi

if [ "$FAILS" != 0 ]; then
  printf '%s failed\n' "$FAILS"
  exit 1
fi
echo "all passed"
