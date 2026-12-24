#!/usr/bin/env bash
# T1 post-relay E2E: real PostgreSQL + real Kratos/Hydra/Keto (upstream images, compose project
# emumet-post-relay-e2e), the Emumet server built from THIS source tree, and the release Dockerfile
# built locally for the operator checks. Nothing is published: no registry push, no tag, no release.
#
#   bash e2e/post-relay/run.sh                 # whole suite (about 15 minutes after the image build)
#   T1_KEEP_STACK=1 bash e2e/post-relay/run.sh # leave the stack up for debugging
#   T1_RELEASE_IMAGE=my:image ...              # reuse an already built local image
#   T1_FILTER=case01 ...                       # run a subset (the image is still required for case29)
#
# Private run (E1-V 6.6, the `key-relay-conformance` job): with T1_PRIVATE_DIR=<an existing 0700
# directory> and T1_FILTER=<one test name>, that one test is run alone (`--exact`) and nothing it
# prints is shown or teed: the result log, the stack log and every temporary file of the run (the
# server of T1 writes its log under `tempfile::tempdir()`, which follows TMPDIR) stay under
# T1_PRIVATE_DIR. What the job publishes is rebuilt from the exit status and the `test` and
# `test result:` lines by e2e/key-evidence-summary.sh. Without T1_PRIVATE_DIR the whole suite runs as
# before, except for the case that only the private run executes.
set -euo pipefail
cd "$(dirname "$0")/../.."
compose=(docker compose -p emumet-post-relay-e2e -f e2e/post-relay/compose.yml)
private_only_case=k2_13_5b_instance_key_conformance
private="${T1_PRIVATE_DIR:-}"
if [[ -n "$private" ]]; then
  [[ "$private" == /* && -d "$private" ]] || { echo "T1_PRIVATE_DIR must be an existing absolute directory" >&2; exit 2; }
  [[ -n "${T1_FILTER:-}" ]] || { echo "T1_PRIVATE_DIR needs T1_FILTER (one test name)" >&2; exit 2; }
  chmod 700 "$private"
  mkdir -p "$private/tmp"
  chmod 700 "$private/tmp"
  result="$private/result.log"
  stack_log="$private/stack.log"
else
  result=e2e/post-relay/result.log
  stack_log=e2e/post-relay/stack.log
fi

cleanup() {
  "${compose[@]}" logs --no-color > "$stack_log" 2>&1 || true
  if [[ "${T1_KEEP_STACK:-0}" != "1" ]]; then
    # Only this dedicated project (and its own volume) is removed.
    "${compose[@]}" down -v --remove-orphans >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

# The containers run as non-root users and read these bind-mounted configs.
chmod 644 e2e/post-relay/hydra.yml e2e/post-relay/kratos.yml

if [[ -z "${T1_RELEASE_IMAGE:-}" ]]; then
  T1_RELEASE_IMAGE=emumet-t1-release:local
  docker build --build-arg EMUMET_REVISION=t1-local -t "$T1_RELEASE_IMAGE" .
fi
export T1_RELEASE_IMAGE

"${compose[@]}" up -d
export DATABASE_URL=postgres://postgres:develop@127.0.0.1:15450/postgres

if [[ -n "$private" ]]; then
  TMPDIR="$private/tmp" cargo test -p server --features test-mode --test e2e_post_relay -- --ignored --test-threads=1 --exact "$T1_FILTER" >"$result" 2>&1
else
  # Keep successful tests' captured supplier diagnostics as well as failures: otherwise a retried
  # capacity sample can hide its refusal reason from the CI artifact.
  cargo test -p server --features test-mode --test e2e_post_relay -- --ignored --test-threads=1 --show-output --skip "$private_only_case" ${T1_FILTER:-} 2>&1 | tee "$result"
fi
grep -Eq 'test result: ok\. [0-9]+ passed; 0 failed; 0 ignored;' "$result"
