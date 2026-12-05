#!/usr/bin/env bash
# Builds the frozen judge (judge/) once per source hash into a shared cache
# and copies its binaries to judge/bin/. Nothing is built inside the challenge.
#
# stdout: exactly one JSON object,
#   {"ok": true, "judge": "<key>", "cached": true|false, "secs": <n>}
# or {"ok": false, "detail": "..."} with a non-zero exit. Everything else
# (rustup, cargo) goes to stderr.
#
# Runs on macOS bash 3.2 / BSD tools and on ubuntu bash 5 / GNU tools.
set -uo pipefail

exec 3>&1 1>&2 # fd 3 is the only way to stdout
start=$(date +%s)
BINS="uplc-judge verify bench cases"
tmp=""

json_str() { # a shell string as a JSON string literal
    printf '"%s"' "$(printf '%s' "$1" | tr '\n\r\t' '   ' | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g')"
}
fail() {
    printf '{"ok": false, "detail": %s}\n' "$(json_str "setup.sh: $1")" >&3
    exit 1
}
lock=""
cleanup() {
    if [ -n "$tmp" ]; then rm -rf "$tmp"; fi
    if [ -n "$lock" ]; then rmdir "$lock" 2>/dev/null; fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

has_bins() { # $1/bin holds every binary
    for b in $BINS; do [ -f "$1/bin/$b" ] && [ -x "$1/bin/$b" ] || return 1; done
}

here=$(cd "$(dirname "$0")" && pwd) || fail "cannot find the script's directory"
cd "$here/judge" || fail "no judge/ directory next to setup.sh"

# A calling `cargo test` (or a developer's shell) must not change the build.
unset RUSTUP_TOOLCHAIN CARGO_TARGET_DIR CARGO_BUILD_TARGET RUSTFLAGS \
    CARGO_ENCODED_RUSTFLAGS CARGO_BUILD_RUSTFLAGS CARGO_BUILD_TARGET_DIR

# Toolchain: rustup installs what rust-toolchain.toml names. Without rustup,
# the cargo and rustc on PATH must already be exactly that version.
channel=$(sed -n 's/^channel *= *"\([^"]*\)".*/\1/p' rust-toolchain.toml)
[ -n "$channel" ] || fail "no channel in judge/rust-toolchain.toml"
if command -v rustup >/dev/null 2>&1; then
    rustup toolchain install || fail "rustup toolchain install failed (see stderr)"
else
    for tool in cargo rustc; do
        got=$("$tool" --version 2>/dev/null) || fail "rustup is absent and $tool is not on PATH"
        case "$got" in
        "$tool $channel "*) ;;
        *) fail "rustup is absent and $tool on PATH is '$got', not $channel" ;;
        esac
    done
fi

# Key: every judge source file (relative path + content), never target/ or
# bin/, in a fixed order; independent of location, file modes and listing order.
key=$(find . \( -path ./target -o -path ./bin \) -prune -o -type f -print |
    LC_ALL=C sort | tr '\n' '\0' | xargs -0 shasum -a 256 |
    shasum -a 256 | cut -c1-16) || fail "cannot hash judge/ sources"
case "$key" in
[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]) ;;
*) fail "bad judge key '$key'" ;;
esac

if [ -n "${CB_UPLC_CACHE:-}" ]; then
    cache=$CB_UPLC_CACHE
elif [ -n "${XDG_CACHE_HOME:-}" ]; then
    cache=$XDG_CACHE_HOME/cb-uplc-judge
elif [ -n "${HOME:-}" ]; then
    cache=$HOME/.cache/cb-uplc-judge
else
    fail "no cache directory: set CB_UPLC_CACHE, XDG_CACHE_HOME or HOME"
fi
mkdir -p "$cache" || fail "cannot create cache directory $cache"
final=$cache/$key

# Cache protocol. Runs may race on one key (preflight runs workspaces
# concurrently), so:
# - <key>/ is published only by an atomic rename(2) of a complete directory,
#   and a complete <key>/ is never deleted, moved or replaced by any run;
#   a run that finds one (before or after building) installs from it.
# - rename(2) refuses to replace a non-empty directory, so the first run to
#   publish wins and later ones use its entry.
# - A non-empty <key>/ without the binaries can only come from outside
#   interference (never from this script). One run at a time, holding the
#   <key>.repair lock, moves it aside and publishes over it; a run that
#   cannot take the lock installs from its own build instead.
rename() { perl -e 'rename($ARGV[0], $ARGV[1]) or exit 1' "$1" "$2" 2>/dev/null; }

cached=true
src=$final
if ! has_bins "$final"; then
    cached=false
    tmp=$cache/$key.tmp.$$.$RANDOM
    mkdir "$tmp" && mkdir "$tmp/bin" || fail "cannot create $tmp"
    cargo fetch --locked || fail "cargo fetch --locked failed (see stderr)"
fi
if [ "$cached" = false ] && has_bins "$final"; then
    echo "setup.sh: $key was published by another run while fetching; using it"
    cached=true
fi
if [ "$cached" = false ]; then
    cargo build --locked --offline --release --target-dir "$tmp/target" ||
        fail "cargo build --locked --offline --release failed (see stderr)"
    for b in $BINS; do
        cp "$tmp/target/release/$b" "$tmp/bin/$b" && chmod 755 "$tmp/bin/$b" ||
            fail "cannot copy $b into the cache"
    done
    rm -rf "$tmp/target" # only the binaries are kept
    if rename "$tmp" "$final"; then
        echo "setup.sh: published $key"
        tmp=""
    elif has_bins "$final"; then
        echo "setup.sh: $key was published by another run; using it"
    elif mkdir "$final.repair" 2>/dev/null; then
        lock=$final.repair
        # Under the lock an incomplete <key>/ stays incomplete (no plain
        # rename can replace a non-empty directory), so what is moved aside
        # here is never a published entry.
        trash=$cache/$key.trash.$$.$RANDOM
        if ! has_bins "$final" && rename "$final" "$trash"; then
            if rename "$tmp" "$final"; then
                echo "setup.sh: replaced an incomplete $key"
                tmp=""
            fi
            rm -rf "$trash"
        fi
        rmdir "$lock"
        lock=""
    fi
    if [ -n "$tmp" ] && ! has_bins "$final"; then
        echo "setup.sh: $key is incomplete and being repaired elsewhere; using this run's build"
        src=$tmp
    fi
fi

mkdir -p bin && chmod 755 bin || fail "cannot create judge/bin"
for b in $BINS; do
    cp "$src/bin/$b" "bin/$b.tmp.$$" && chmod 755 "bin/$b.tmp.$$" &&
        mv -f "bin/$b.tmp.$$" "bin/$b" || fail "cannot install $b into judge/bin"
done

secs=$(($(date +%s) - start))
printf '{"ok": true, "judge": "%s", "cached": %s, "secs": %s}\n' "$key" "$cached" "$secs" >&3
