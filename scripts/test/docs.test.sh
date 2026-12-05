#!/usr/bin/env bash
# Keeps the participant and repository docs true to the tree and to the pinned cb.
#
#   scripts/test/docs.test.sh [TRANSCRIPT]
#
# TRANSCRIPT is optional: a rehearsal transcript (kept outside this repository). A cb flag the
# docs use passes if `cb <sub> --help` lists it or a transcript line runs `cb <sub>` with it.
# cb is CB_BIN, else the cb on PATH; it must print the version cb.pin names. With neither cb nor
# a transcript, the flag check prints SKIP. zsh is optional unless CB_REQUIRE_ZSH=1.
#
# Checks:
#   files     README.md, CONTRIBUTING.md, SECURITY.md, the PR template and the issue templates exist.
#   commands  every command in those docs and in challenges/aiken-lms/{SUBMITTING,PROMPT}.md
#             (fenced and indented code, and inline code) that starts with `cb ` or `scripts/`:
#             each cb subcommand and flag exists (cb --help, cb <sub> --help) or was exercised
#             (TRANSCRIPT); each scripts/ path is an executable file whose text names each flag
#             (or, ending in /, a directory).
#   blocks    README.md's ```sh blocks are SUBMITTING.md's, byte for byte; no ```sh block in
#             README.md, CONTRIBUTING.md, SUBMITTING.md or PROMPT.md contains '#', '<' or '>'
#             (pasted into interactive zsh, '#' is no comment and '<'/'>' redirect); each block
#             parses with `bash -n` and `zsh -n`.
#   facts     README.md names the build-from-source command get-cb.sh prints for the pinned
#             version, the site URL site.yml deploys to, every challenge and every [[upcoming]]
#             slug in site.toml; README.md and CONTRIBUTING.md state the daily cap submission.yml
#             sets; CONTRIBUTING.md gives the id regex scripts/ci/lib.sh checks.
#   links     every relative Markdown link in the repository docs resolves to a path in the tree.
#   private   no local path (/Users/, /home/, /private/tmp) in any checked doc.
#
# Prints `ok <what>`, `FAIL <what>` or `SKIP <what> (<why>)`, one per line; exits 1 if any failed.
set -euo pipefail

ROOT=$(CDPATH='' cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
cd "$ROOT"

TRANSCRIPT=${1-}
if [ -n "$TRANSCRIPT" ] && [ ! -f "$TRANSCRIPT" ]; then
  echo "docs.test.sh: no transcript at $TRANSCRIPT" >&2
  exit 2
fi

REPO_DOCS="README.md CONTRIBUTING.md SECURITY.md .github/pull_request_template.md .github/ISSUE_TEMPLATE/judge-bug.md .github/ISSUE_TEMPLATE/question.md .github/ISSUE_TEMPLATE/config.yml"
CHALLENGE_DOCS="challenges/aiken-lms/SUBMITTING.md challenges/aiken-lms/PROMPT.md"
BLOCK_DOCS="README.md CONTRIBUTING.md challenges/aiken-lms/SUBMITTING.md challenges/aiken-lms/PROMPT.md"

N_OK=0 N_SKIP=0 FAILED=''
ok() {
  printf 'ok %s\n' "$1"
  N_OK=$((N_OK + 1))
}
fail() {
  printf 'FAIL %s\n' "$1"
  FAILED="$FAILED|$1"
}
skip() {
  printf 'SKIP %s (%s)\n' "$1" "$2"
  N_SKIP=$((N_SKIP + 1))
}

T=$(mktemp -d "${TMPDIR:-/tmp}/docs-test.XXXXXX")
trap 'rm -rf "$T"' EXIT

# --- files -------------------------------------------------------------------------------------
present=''
for f in $REPO_DOCS $CHALLENGE_DOCS; do
  if [ -f "$f" ]; then
    present="$present $f"
  else
    fail "files: $f is missing"
  fi
done
[ -n "$present" ] || { echo "docs.test.sh: no docs at all" >&2; exit 1; }
ok "files: checked$present"

# --- commands ----------------------------------------------------------------------------------
# One line per command: <file>:<line><TAB><command>. Code lines (fenced, or indented by 4) are
# split on && || ; | ( ); prose lines give their inline code spans, split the same way.
extract_commands() {
  awk '
    function emit(s,   n, parts, k, seg) {
      gsub(/&&|\|\||;|\||\(|\)/, "\n", s)
      n = split(s, parts, "\n")
      for (k = 1; k <= n; k++) {
        seg = parts[k]
        sub(/^[ \t]+/, "", seg)
        sub(/[ \t]+$/, "", seg)
        if (seg ~ /^cb / || seg ~ /^scripts\//) printf "%s:%d\t%s\n", FILENAME, FNR, seg
      }
    }
    FNR == 1 { fence = 0 }
    /^```/ { fence = !fence; next }
    {
      if (fence || $0 ~ /^    /) { emit($0); next }
      rest = $0
      while ((i = index(rest, "`")) > 0) {
        rest = substr(rest, i + 1)
        j = index(rest, "`")
        if (j == 0) break
        emit(substr(rest, 1, j - 1))
        rest = substr(rest, j + 1)
      }
    }
  ' "$@"
}
md_present=''
for f in $present; do
  case $f in *.md) md_present="$md_present $f" ;; esac
done
: >"$T/commands.tsv"
if [ -n "$md_present" ]; then
  # shellcheck disable=SC2086 # word splitting of the file list is intended
  extract_commands $md_present >"$T/commands.tsv"
fi

pin_version=$(sed -n 's/^version=//p' cb.pin)
cb_exe=${CB_BIN:-$(command -v cb 2>/dev/null || true)}
have_help=false
help_why=''
if [ -z "$cb_exe" ]; then
  help_why='no cb: set CB_BIN or put cb on PATH'
elif ! got=$("$cb_exe" --version 2>&1); then
  fail "commands: $cb_exe --version failed"
  help_why='cb --version failed'
elif [ "$got" != "cb $pin_version" ]; then
  fail "commands: $cb_exe is '$got', but cb.pin pins $pin_version"
  help_why='wrong cb version'
else
  "$cb_exe" --help >"$T/help-cb.txt" 2>&1
  have_help=true
fi

# help_has <sub> <flag>: `cb <sub> --help` lists the flag.
help_has() {
  $have_help || return 1
  if [ ! -f "$T/help-$1.txt" ]; then
    "$cb_exe" "$1" --help >"$T/help-$1.txt" 2>&1 || : >"$T/help-$1.txt"
  fi
  grep -Eq -- "(^|[[:space:],])$2([[:space:],=]|$)" "$T/help-$1.txt"
}
# transcript_has <sub> <flag>: a transcript line runs `cb <sub>` with the flag.
transcript_has() {
  [ -n "$TRANSCRIPT" ] || return 1
  grep -F -- "cb $1 " "$TRANSCRIPT" | grep -Eq -- "(^|[[:space:]])$2([[:space:]=]|$)"
}

cmd_checks=0
: >"$T/pairs.txt"
while IFS="$(printf '\t')" read -r where cmd; do
  set -f
  # shellcheck disable=SC2086 # split the command into words; globbing is off
  set -- $cmd
  set +f
  first=$1
  shift
  if [ "$first" = cb ]; then
    sub=${1-}
    shift || true
    case $sub in
      -*) printf '%s\t%s\t%s\n' '-' "${sub%%=*}" "$where" >>"$T/pairs.txt" ;;
      *)
        if ! [[ $sub =~ ^[a-z][a-z-]*$ ]]; then
          fail "commands: $where: '$cmd' has no plain subcommand"
          continue
        fi
        printf '%s\t%s\t%s\n' "$sub" . "$where" >>"$T/pairs.txt"
        for w in "$@"; do
          case $w in
            --*) printf '%s\t%s\t%s\n' "$sub" "${w%%=*}" "$where" >>"$T/pairs.txt" ;;
          esac
        done
        ;;
    esac
  else
    path=$first
    case $path in
      */)
        # A directory named in prose, such as scripts/ci/.
        if [ -d "$path" ]; then
          cmd_checks=$((cmd_checks + 1))
        else
          fail "commands: $where: $path is not a directory in the tree"
        fi
        continue
        ;;
    esac
    if [ ! -f "$path" ] || [ ! -x "$path" ]; then
      fail "commands: $where: $path is not an executable file in the tree"
      continue
    fi
    for w in "$@"; do
      case $w in
        --*)
          w=${w%%=*}
          if grep -Fq -- "$w" "$path"; then
            cmd_checks=$((cmd_checks + 1))
          else
            fail "commands: $where: $path does not know $w"
          fi
          ;;
      esac
    done
    cmd_checks=$((cmd_checks + 1))
  fi
done <"$T/commands.tsv"
ok "commands: $(wc -l <"$T/commands.tsv" | tr -d ' ') commands found; $cmd_checks scripts/ paths and flags exist"

if ! $have_help && [ -z "$TRANSCRIPT" ]; then
  skip "commands: cb subcommands and flags" "$help_why, and no transcript"
else
  # One verdict per subcommand and flag (`.`: the subcommand itself), naming the first place
  # each is used. (Tab is whitespace to `read`: an empty field would vanish.)
  sort -t "$(printf '\t')" -k1,1 -k2,2 -u "$T/pairs.txt" >"$T/pairs.u"
  while IFS="$(printf '\t')" read -r sub flag where; do
    if [ "$sub" = - ]; then
      if $have_help && grep -Eq -- "(^|[[:space:],])$flag([[:space:],=]|$)" "$T/help-cb.txt"; then
        ok "commands: cb $flag (cb --help)"
      else
        fail "commands: $where: cb $flag is not in cb --help"
      fi
      continue
    fi
    if [ "$flag" = . ]; then
      if $have_help; then
        if grep -Eq "^  $sub( |$)" "$T/help-cb.txt"; then
          ok "commands: cb $sub (cb --help)"
        else
          fail "commands: $where: cb $sub is not a subcommand of cb $pin_version"
        fi
      elif grep -Fq -- "cb $sub" "$TRANSCRIPT"; then
        ok "commands: cb $sub (transcript)"
      else
        fail "commands: $where: cb $sub is not in the transcript ($help_why)"
      fi
      continue
    fi
    src=''
    if help_has "$sub" "$flag"; then src='--help'; fi
    if transcript_has "$sub" "$flag"; then src="${src:+$src, }transcript"; fi
    if [ -n "$src" ]; then
      ok "commands: cb $sub $flag ($src)"
    else
      fail "commands: $where: cb $sub $flag is neither in cb $sub --help nor in the transcript${help_why:+ ($help_why)}"
    fi
  done <"$T/pairs.u"
fi

# --- blocks ------------------------------------------------------------------------------------
# extract_sh <file> <prefix>: writes each ```sh block of the file to <prefix>.1, .2, ...; prints
# how many.
extract_sh() {
  awk -v p="$2" '
    /^```sh$/ && !inb { inb = 1; n++; f = p "." n; printf "" > f; next }
    /^```$/ && inb { inb = 0; close(f); next }
    inb { print > f }
    END { print n + 0 }
  ' "$1"
}
have_zsh=false
if command -v zsh >/dev/null 2>&1; then have_zsh=true; fi
for f in $BLOCK_DOCS; do
  [ -f "$f" ] || continue
  key=$(printf '%s' "$f" | tr '/.' '__')
  n=$(extract_sh "$f" "$T/sh-$key")
  printf '%s\n' "$n" >"$T/count-$key"
  i=1
  while [ "$i" -le "$n" ]; do
    b=$T/sh-$key.$i
    if grep -q '[#<>]' "$b"; then
      fail "blocks: $f, sh block $i contains '#', '<' or '>': $(grep '[#<>]' "$b" | head -n 1)"
    else
      ok "blocks: $f, sh block $i has no '#', '<' or '>'"
    fi
    if bash -n "$b" 2>"$T/err"; then
      ok "blocks: $f, sh block $i parses with bash -n"
    else
      fail "blocks: $f, sh block $i: bash -n: $(head -n 1 "$T/err")"
    fi
    if $have_zsh; then
      if zsh -n "$b" 2>"$T/err"; then
        ok "blocks: $f, sh block $i parses with zsh -n"
      else
        fail "blocks: $f, sh block $i: zsh -n: $(head -n 1 "$T/err")"
      fi
    elif [ "${CB_REQUIRE_ZSH:-}" = 1 ]; then
      fail "blocks: $f, sh block $i: zsh is not installed and CB_REQUIRE_ZSH=1"
    else
      skip "blocks: $f, sh block $i: zsh -n" "zsh is not installed"
    fi
    i=$((i + 1))
  done
done
rk=README_md sk=challenges_aiken-lms_SUBMITTING_md
if [ -f "$T/count-$rk" ] && [ -f "$T/count-$sk" ]; then
  rn=$(cat "$T/count-$rk")
  sn=$(cat "$T/count-$sk")
  same=true
  if [ "$rn" != "$sn" ] || [ "$sn" = 0 ]; then
    same=false
  else
    i=1
    while [ "$i" -le "$sn" ]; do
      cmp -s "$T/sh-$rk.$i" "$T/sh-$sk.$i" || same=false
      i=$((i + 1))
    done
  fi
  if $same; then
    ok "blocks: README.md's $rn sh blocks are SUBMITTING.md's, byte for byte"
  else
    fail "blocks: README.md has $rn sh blocks, SUBMITTING.md $sn; they must be the same blocks, byte for byte"
  fi
fi

# --- facts -------------------------------------------------------------------------------------
if [ -f README.md ]; then
  repo_url=$(sed -n 's/^REPO_URL=//p' scripts/get-cb.sh)
  want="cargo install --locked --git $repo_url --tag cb-v$pin_version cb"
  if grep -Fq -- "$want" README.md; then
    ok "facts: README.md gives get-cb.sh's build-from-source command for cb $pin_version"
  else
    fail "facts: README.md lacks '$want'"
  fi

  cap=$(sed -n 's/^ *CAP: "\([0-9]*\)"$/\1/p' .github/workflows/submission.yml)
  for f in README.md CONTRIBUTING.md; do
    [ -f "$f" ] || continue
    if [ -z "$cap" ]; then
      fail "facts: no CAP in .github/workflows/submission.yml"
    elif grep -Fq -- "$cap Submission runs" "$f"; then
      ok "facts: $f states the daily cap of $cap Submission runs"
    else
      fail "facts: $f does not say '$cap Submission runs' (the cap in submission.yml)"
    fi
  done

  site=$(sed -n 's/^ *SITE_URL: *//p' .github/workflows/site.yml)
  if [ -n "$site" ] && grep -Fq -- "$site" README.md; then
    ok "facts: README.md links the site, $site"
  else
    fail "facts: README.md does not link the site URL site.yml deploys to ('$site')"
  fi

  slugs=$(
    for d in challenges/*/challenge.toml; do
      [ -f "$d" ] || continue
      d=${d#challenges/}
      printf '%s\n' "${d%/challenge.toml}"
    done
    awk '/^\[\[upcoming\]\]/ { u = 1; next } /^\[/ { u = 0 } u && /^slug *=/ { gsub(/.*= *"|".*/, ""); print }' site.toml
  )
  for s in $slugs; do
    if grep -Fq -- "\`$s\`" README.md; then
      ok "facts: README.md names $s"
    else
      fail "facts: README.md does not name \`$s\` (challenges/ or site.toml [[upcoming]])"
    fi
  done
fi
if [ -f CONTRIBUTING.md ]; then
  re_id=$(sed -n "s/^RE_ID='^\(.*\)\\\$'\$/\1/p" scripts/ci/lib.sh)
  if [ -n "$re_id" ] && grep -Fq -- "$re_id" CONTRIBUTING.md; then
    ok "facts: CONTRIBUTING.md gives the id regex $re_id"
  else
    fail "facts: CONTRIBUTING.md does not give the id regex of scripts/ci/lib.sh ('$re_id')"
  fi
fi

# --- links -------------------------------------------------------------------------------------
nlinks=0
for f in $present; do
  case $f in *.md) ;; *) continue ;; esac
  dir=$(dirname -- "$f")
  for target in $(grep -o '\](\([^)]*\))' "$f" | sed 's/^](\(.*\))$/\1/'); do
    case $target in http://* | https://* | mailto:* | '#'*) continue ;; esac
    path=${target%%#*}
    nlinks=$((nlinks + 1))
    if [ ! -e "$dir/$path" ]; then
      fail "links: $f links to $target, which does not exist"
    fi
  done
done
ok "links: $nlinks relative links checked"

# --- private -----------------------------------------------------------------------------------
# shellcheck disable=SC2086 # word splitting of the file list is intended
if hits=$(grep -nE '/Users/|/home/|/private/tmp' $present /dev/null); then
  fail "private: a local path in the docs: $(printf '%s' "$hits" | head -n 1)"
else
  ok "private: no local paths"
fi

if [ -n "$FAILED" ]; then
  echo "docs.test.sh: FAILED ($N_OK ok, $N_SKIP skipped)" >&2
  exit 1
fi
echo "docs.test.sh: all passed ($N_OK ok, $N_SKIP skipped)"
