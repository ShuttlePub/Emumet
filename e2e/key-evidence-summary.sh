#!/usr/bin/env bash
# Evidence of the key lifecycle tests (E1-V 6.1).
#
# The raw output of a test run (cargo, the server, a script) can carry values that must never be
# published: confirmation codes, tokens, passwords, the text of a failure. It is therefore written
# only to a private directory and never printed. What is published is rebuilt from facts this script
# checks itself:
#   * the names are the ones the job intends to run (a list file), matched as whole strings;
#   * a name counts only when its `test <name> ... <result>` line and its `test result:` line each
#     appear exactly once, in the exact libtest form, and the counts are 0 or 1 and add up to 1;
#   * anything else (missing, repeated, an out-of-range number) is `missing`, and no number from the
#     log is copied.
# The output is one fixed-form line per test and a JSON document built only from validated values.
#
# Subcommands:
#   run <list-file> <out-json>        run every listed test alone and summarise (needs DATABASE_URL)
#   summarize <raw-dir> <list-file> <out-json>
#   self-test                         the redaction and range checks above, on synthetic logs
#
# List file: lines `<package> <target> <mode> <name>`; target `lib`, `bin:<binary>` or `test:<binary>`; mode `run`
# or `ignored` (the test is `#[ignore]` and is run with `--ignored`); a `+test-mode` suffix builds the
# package with its `test-mode` feature (the test starts the server binary). `#` starts a comment.
set -euo pipefail

NAME_RE='^[A-Za-z0-9_:]+$'
PKG_RE='^[A-Za-z0-9_-]+$'
RESULT_RE='^test result: (ok|FAILED)\. ([0-9]+) passed; ([0-9]+) failed; ([0-9]+) ignored; ([0-9]+) measured; ([0-9]+) filtered out; finished in [0-9.]+s$'

die() { printf 'key-evidence-summary: %s\n' "$1" >&2; exit 2; }

# Reads the list into the arrays PKGS TARGETS MODES NAMES, refusing anything unexpected.
read_list() {
  PKGS=(); TARGETS=(); MODES=(); NAMES=()
  local line pkg target mode name rest
  while IFS= read -r line || [ -n "$line" ]; do
    case "$line" in ''|'#'*) continue ;; esac
    read -r pkg target mode name rest <<<"$line"
    [ -z "${rest:-}" ] || die "unexpected fields in the list"
    [[ $pkg =~ $PKG_RE ]] || die "bad package in the list"
    [[ $target == lib || $target =~ ^test:[A-Za-z0-9_]+$ || $target =~ ^bin:[A-Za-z0-9_]+$ ]] || die "bad target in the list"
    [[ $mode == run || $mode == ignored || $mode == run+test-mode || $mode == ignored+test-mode ]] \
      || die "bad mode in the list"
    [[ $name =~ $NAME_RE ]] || die "bad test name in the list"
    PKGS+=("$pkg"); TARGETS+=("$target"); MODES+=("$mode"); NAMES+=("$name")
  done <"$1"
  [ "${#NAMES[@]}" -gt 0 ] || die "the list is empty"
}

# Judges one run. Prints `<status> <passed> <failed> <ignored>` with only validated values.
# $1 = log file, $2 = name, $3 = exit code
judge() {
  local log=$1 name=$2 exit_code=$3
  local test_lines=0 result_lines=0 line_result="" passed=0 failed=0 ignored=0 line
  if [ -f "$log" ]; then
    while IFS= read -r line || [ -n "$line" ]; do
      if [[ $line == "test $name ... ok" ]]; then test_lines=$((test_lines + 1)); line_result=ok
      elif [[ $line == "test $name ... FAILED" ]]; then test_lines=$((test_lines + 1)); line_result=FAILED
      elif [[ $line == "test $name ... ignored" ]]; then test_lines=$((test_lines + 1)); line_result=ignored
      elif [[ $line =~ $RESULT_RE ]]; then
        result_lines=$((result_lines + 1))
        passed=${BASH_REMATCH[2]}; failed=${BASH_REMATCH[3]}; ignored=${BASH_REMATCH[4]}
      fi
    done <"$log"
  fi
  if [ "$test_lines" -ne 1 ] || [ "$result_lines" -ne 1 ]; then echo "missing 0 0 0"; return; fi
  if [ "${#passed}" -gt 1 ] || [ "${#failed}" -gt 1 ] || [ "${#ignored}" -gt 1 ]; then echo "missing 0 0 0"; return; fi
  if [ $((passed + failed + ignored)) -ne 1 ]; then echo "missing 0 0 0"; return; fi
  case "$line_result" in
    ok) [ "$passed" -eq 1 ] || { echo "missing 0 0 0"; return; } ;;
    FAILED) [ "$failed" -eq 1 ] || { echo "missing 0 0 0"; return; } ;;
    ignored) [ "$ignored" -eq 1 ] || { echo "missing 0 0 0"; return; } ;;
  esac
  [[ $exit_code =~ ^[0-9]{1,3}$ ]] || { echo "missing 0 0 0"; return; }
  echo "$line_result $passed $failed $ignored"
}

summarize() {
  local raw=$1 list=$2 out=$3
  read_list "$list"
  local total=${#NAMES[@]} ok=0 i name exit_code verdict status passed failed ignored json=""
  for ((i = 0; i < total; i++)); do
    name=${NAMES[$i]}
    exit_code=999
    if [ -f "$raw/$i.exit" ]; then
      exit_code=$(head -c 8 "$raw/$i.exit" | tr -cd '0-9')
      [[ $exit_code =~ ^[0-9]{1,3}$ ]] || exit_code=999
    fi
    verdict=$(judge "$raw/$i.log" "$name" "$exit_code")
    read -r status passed failed ignored <<<"$verdict"
    if [ "$status" = missing ]; then
      printf '%s exit=%s status=missing\n' "$name" "$exit_code"
      json+="{\"name\":\"$name\",\"exit\":$exit_code,\"status\":\"missing\"},"
    else
      printf '%s exit=%s status=%s passed=%s failed=%s ignored=%s\n' \
        "$name" "$exit_code" "$status" "$passed" "$failed" "$ignored"
      json+="{\"name\":\"$name\",\"exit\":$exit_code,\"status\":\"$status\",\"passed\":$passed,\"failed\":$failed,\"ignored\":$ignored},"
    fi
    if [ "$exit_code" = 0 ] && [ "$status" = ok ] && [ "$passed" = 1 ] && [ "$failed" = 0 ] && [ "$ignored" = 0 ]; then
      ok=$((ok + 1))
    fi
  done
  printf 'total=%s ok=%s not_ok=%s\n' "$total" "$ok" "$((total - ok))"
  printf '{"version":1,"total":%s,"ok":%s,"not_ok":%s,"tests":[%s]}\n' \
    "$total" "$ok" "$((total - ok))" "${json%,}" >"$out"
  [ "$ok" -eq "$total" ]
}

feature_key() {
  if [[ $1 == *+test-mode ]]; then echo test-mode; else echo default; fi
}

target_flags() {
  local features=""
  [[ ${2:-} == *+test-mode ]] && features=" --features test-mode"
  case "$1" in
    lib) echo "--lib$features" ;;
    test:*) echo "--test ${1#test:}$features" ;;
    bin:*) echo "--bin ${1#bin:}$features" ;;
  esac
}

run_all() {
  local list=$1 out=$2
  [ -n "${RUNNER_TEMP:-}" ] || RUNNER_TEMP=${TMPDIR:-/tmp}
  local private
  private=$(mktemp -d "$RUNNER_TEMP/key-evidence.XXXXXX")
  chmod 700 "$private"
  export TMPDIR="$private/tmp"
  mkdir -p "$TMPDIR"
  mkdir -p "$private/raw"
  read_list "$list"
  local i name flags exit_code listing
  declare -A LISTED=()
  for ((i = 0; i < ${#NAMES[@]}; i++)); do
    local group="${PKGS[$i]} ${TARGETS[$i]} $(feature_key "${MODES[$i]}")"
    if [ -z "${LISTED[$group]+x}" ]; then
      flags=$(target_flags "${TARGETS[$i]}" "${MODES[$i]}")
      listing="$private/list-$(printf '%s' "$group" | tr -c 'A-Za-z0-9' '_').txt"
      # shellcheck disable=SC2086
      cargo test --locked -p "${PKGS[$i]}" $flags -- --list >"$listing" 2>/dev/null || true
      LISTED[$group]=$listing
    fi
  done
  for ((i = 0; i < ${#NAMES[@]}; i++)); do
    name=${NAMES[$i]}
    listing=${LISTED["${PKGS[$i]} ${TARGETS[$i]} $(feature_key "${MODES[$i]}")"]}
    # The name must be in the target's list (a test that was renamed away is `missing`, not skipped).
    if ! grep -Fxq "$name: test" "$listing"; then
      : >"$private/raw/$i.log"
      echo 1 >"$private/raw/$i.exit"
      continue
    fi
    flags=$(target_flags "${TARGETS[$i]}" "${MODES[$i]}")
    local extra=""
    [[ ${MODES[$i]} == ignored* ]] && extra="--ignored"
    set +e
    # shellcheck disable=SC2086
    cargo test --locked -p "${PKGS[$i]}" $flags -- $extra --exact "$name" --test-threads=1 \
      >"$private/raw/$i.log" 2>&1
    exit_code=$?
    set -e
    echo "$exit_code" >"$private/raw/$i.exit"
  done
  local status=0
  summarize "$private/raw" "$list" "$out" || status=$?
  return "$status"
}

self_test() {
  local dir list raw out
  dir=$(mktemp -d "${TMPDIR:-/tmp}/key-evidence-self.XXXXXX")
  list="$dir/list.txt"; raw="$dir/raw"; out="$dir/out.json"
  mkdir -p "$raw"
  # A made-up confirmation code and token. Nothing below may ever be printed.
  local code=482915 token=tok_Zk3JrQ9vN2mWx7
  cat >"$list" <<'EOF'
application lib run good::passes
application lib run good::fails
application lib run good::huge_count
application lib run good::wrong_name
application lib run good::is_ignored
application lib run good::repeated
EOF
  # 0: a clean pass.
  printf 'running 1 test\ntest good::passes ... ok\n\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 3 filtered out; finished in 0.10s\n' >"$raw/0.log"; echo 0 >"$raw/0.exit"
  # 1: a failure whose output and result line carry the values; the line only starts like a result.
  printf 'test good::fails ... FAILED\nfailures:\n  code=%s token=%s\ntest result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.10s\n  test result: FAILED but the code was %s and the token %s\n' "$code" "$token" "$code" "$token" >"$raw/1.log"; echo 101 >"$raw/1.exit"
  # 2: a result line of the right form whose count is a confirmation-code-sized number.
  printf 'test good::huge_count ... ok\ntest result: ok. %s passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.10s\n' "$code" >"$raw/2.log"; echo 0 >"$raw/2.exit"
  # 3: a different test's line only (the intended name never appears).
  printf 'test good::other_name_%s ... ok\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.10s\n' "$token" >"$raw/3.log"; echo 0 >"$raw/3.exit"
  # 4: an ignored test.
  printf 'test good::is_ignored ... ignored\ntest result: ok. 0 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 0.00s\n' >"$raw/4.log"; echo 0 >"$raw/4.exit"
  # 5: a repeated result.
  printf 'test good::repeated ... ok\ntest good::repeated ... ok\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.10s\n' >"$raw/5.log"; echo 0 >"$raw/5.exit"

  local printed status=0
  printed=$(summarize "$raw" "$list" "$out") || status=$?
  [ "$status" -ne 0 ] || die "self-test: a run with failures was reported as passing"
  local published="$printed
$(cat "$out")"
  if grep -Fq -e "$code" -e "$token" <<<"$published"; then die "self-test: a secret reached the published output"; fi
  grep -Fxq 'good::passes exit=0 status=ok passed=1 failed=0 ignored=0' <<<"$printed" || die "self-test: the pass was not reported"
  grep -Fxq 'good::fails exit=101 status=FAILED passed=0 failed=1 ignored=0' <<<"$printed" || die "self-test: the failure was not reported"
  grep -Fxq 'good::huge_count exit=0 status=missing' <<<"$printed" || die "self-test: an out-of-range count was accepted"
  grep -Fxq 'good::wrong_name exit=0 status=missing' <<<"$printed" || die "self-test: a name that did not run was accepted"
  grep -Fxq 'good::is_ignored exit=0 status=ignored passed=0 failed=0 ignored=1' <<<"$printed" || die "self-test: an ignored test was not reported as ignored"
  grep -Fxq 'good::repeated exit=0 status=missing' <<<"$printed" || die "self-test: a repeated line was accepted"
  grep -Fxq 'total=6 ok=1 not_ok=5' <<<"$printed" || die "self-test: the totals are wrong"
  [ "$(grep -c . <<<"$printed")" -eq 7 ] || die "self-test: unexpected lines were published"
  rm -rf "$dir"
  echo "self-test ok"
}

main() {
  case "${1:-}" in
    run) [ $# -eq 3 ] || die "usage: run <list-file> <out-json>"; run_all "$2" "$3" ;;
    summarize) [ $# -eq 4 ] || die "usage: summarize <raw-dir> <list-file> <out-json>"; summarize "$2" "$3" "$4" ;;
    self-test) self_test ;;
    *) die "usage: run|summarize|self-test" ;;
  esac
}

main "$@"
