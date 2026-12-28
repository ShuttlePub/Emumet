#!/usr/bin/env python3
"""Run one E2E suite and prove that exactly the expected tests ran.

    python3 e2e/suite_runner.py <suite> [--check-list] [--only ID ...] [--match TEXT] [-- <flags>]

`e2e/expected-tests.json` names, per suite, the package, the single test target, its features, the
name prefix and the test IDs. The runner builds the target (exactly one test executable), compares
`--list --ignored` with the expected IDs, then runs every ID alone (`--exact`) once and streams its
output unchanged. A test passes only with exit status 0 and a single libtest summary that says
`1 passed; 0 failed; 0 ignored`. `--only` / `--match` run a part of the suite: the last line then
says `scope=partial` and is no evidence for the whole suite.

`elsewhere` lists IDs that the same executable contains but another run is responsible for; they
must still be listed. `--check-list` stops after the comparison.
"""
import argparse
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import threading

ROOT = Path(__file__).resolve().parents[1]
EXPECTED = ROOT / "e2e/expected-tests.json"
PASSED = re.compile(rb"^test result: ok\. 1 passed; 0 failed; 0 ignored;")
SUMMARY = re.compile(rb"^test result:")
# The real-Kratos tests are unit tests of the server binary (`server` has no lib target).
PINNED_TARGETS = {"registration-enforcement": ("server", {"bin": "server"})}


class SuiteError(Exception):
    def __init__(self, category, detail):
        super().__init__(f"{category}: {detail}")
        self.category = category


def unique_object(pairs):
    keys = [key for key, _ in pairs]
    if len(keys) != len(set(keys)):
        raise SuiteError("test-duplicate", "duplicate key in the expected list")
    return dict(pairs)


def reject_duplicates(ids, where):
    """Duplicates must be seen before the IDs become a set."""
    seen, repeated = set(), []
    for name in ids:
        if name in seen:
            repeated.append(name)
        seen.add(name)
    if repeated:
        raise SuiteError("test-duplicate", f"{where}: {', '.join(sorted(set(repeated)))}")
    return seen


def load_suite(path, name):
    suites = json.loads(Path(path).read_text(), object_pairs_hook=unique_object)
    if name not in suites:
        raise SuiteError("test-missing", f"unknown suite {name}")
    suite = suites[name]
    pinned = PINNED_TARGETS.get(name)
    if pinned and (suite["package"], suite["target"]) != pinned:
        raise SuiteError("test-binary", f"{name} must be package {pinned[0]}, target {pinned[1]}")
    reject_duplicates(suite["ids"] + suite.get("elsewhere", []), "expected list")
    if not suite["ids"]:
        raise SuiteError("test-missing", "the expected list is empty")
    return suite


def target_of(suite):
    ((kind, name),) = suite["target"].items()
    if kind not in ("bin", "test"):
        raise SuiteError("test-binary", "the target must be one bin or one test")
    return kind, name


def build(suite, cargo, root):
    """The one test executable of the suite's single target."""
    kind, name = target_of(suite)
    command = [*cargo, "test", "-p", suite["package"], f"--{kind}", name]
    if suite.get("features"):
        command += ["--features", ",".join(suite["features"])]
    command += ["--no-run", "--message-format=json-render-diagnostics"]
    done = subprocess.run(command, cwd=root, stdout=subprocess.PIPE, check=False)
    if done.returncode != 0:
        raise SuiteError("test-failure", "the test executable could not be built")
    executables = []
    for line in done.stdout.decode(errors="replace").splitlines():
        try:
            message = json.loads(line)
        except ValueError:
            continue
        # A normal binary built for integration tests has `profile.test == false`: not counted.
        if (
            message.get("reason") == "compiler-artifact"
            and message.get("executable")
            and message.get("profile", {}).get("test")
        ):
            executables.append(message["executable"])
    if len(executables) != 1:
        raise SuiteError("test-binary", f"expected 1 test executable, got {len(executables)}")
    return executables[0]


def check_list(suite, executable, cwd):
    done = subprocess.run(
        [executable, "--list", "--ignored"], cwd=cwd, stdout=subprocess.PIPE, check=False
    )
    if done.returncode != 0:
        raise SuiteError("test-failure", "the test executable could not list its tests")
    prefix = suite.get("prefix", "")
    listed = [
        line[: -len(": test")]
        for line in done.stdout.decode(errors="replace").splitlines()
        if line.endswith(": test") and line.startswith(prefix)
    ]
    found = reject_duplicates(listed, "--list --ignored")
    expected = set(suite["ids"]) | set(suite.get("elsewhere", []))
    problems = []
    if expected - found:
        problems.append(("test-missing", sorted(expected - found)))
    if found - expected:
        problems.append(("test-unexpected", sorted(found - expected)))
    return problems


def judge(status, summaries):
    """None when the test passed, else the failure category."""
    if status != 0:
        return "test-failure"
    if len(summaries) > 1:
        return "result-mismatch"
    if not summaries or not PASSED.match(summaries[0]):
        return "test-failure"
    return None


def kill_group(process):
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass


def run_one(executable, test, flags, cwd, timeout, out):
    command = [executable, "--exact", test, "--ignored", "--test-threads=1", *flags]
    process = subprocess.Popen(
        command,
        cwd=cwd,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        start_new_session=True,
    )
    summaries = []

    def forward():
        for line in iter(process.stdout.readline, b""):
            out.write(line)
            out.flush()
            if SUMMARY.match(line):
                summaries.append(line)

    reader = threading.Thread(target=forward, daemon=True)
    reader.start()
    try:
        status = process.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        kill_group(process)
        process.wait()
        reader.join(5)
        if not reader.is_alive():
            process.stdout.close()
        return "timeout"
    except BaseException:
        kill_group(process)
        raise
    reader.join(30)
    if reader.is_alive():
        # A process left behind still holds the output: stop it, the run is not clean.
        kill_group(process)
        reader.join(5)
        return "test-failure"
    process.stdout.close()
    return judge(status, summaries)


def run(name, *, expected=EXPECTED, root=ROOT, cargo=None, only=None, match=None,
        flags=(), list_only=False, out=None):
    """Returns the exit status. Output goes to `out` (a binary stream)."""
    out = out or sys.stdout.buffer
    cargo = cargo or [os.environ.get("CARGO_BIN", "cargo")]

    def say(text):
        out.write((text + "\n").encode())
        out.flush()

    passed = failed = unexpected = 0
    total = 0
    partial = bool(only or match)
    status = 1
    try:
        suite = load_suite(expected, name)
        ids = suite["ids"]
        total = len(ids)
        selected = ids
        if only:
            unknown = sorted(set(only) - set(ids))
            if unknown:
                raise SuiteError("test-missing", f"--only: {', '.join(unknown)}")
            selected = [test for test in selected if test in only]
        if match:
            selected = [test for test in selected if match in test]
        if not selected:
            raise SuiteError("test-missing", "the filter selects no test")
        executable = build(suite, cargo, root)
        cwd = Path(root) / suite["package"]
        problems = check_list(suite, executable, cwd)
        for category, names in problems:
            for test in names:
                say(f"e2e {category}: {test}")
        unexpected = sum(len(n) for c, n in problems if c == "test-unexpected")
        if problems:
            return 1
        if list_only:
            say(f"e2e suite={name} list=ok expected={total}")
            return 0
        for test in selected:
            say(f"e2e run suite={name} test={test}")
            category = run_one(executable, test, list(flags), cwd,
                               suite.get("timeout_secs", 900), out)
            if category is None:
                passed += 1
            else:
                failed += 1
                say(f"e2e {category}: {test}")
        status = 0 if failed == 0 and passed == len(selected) else 1
    except SuiteError as error:
        say(f"e2e {error}")
    finally:
        if not list_only:
            say(
                f"e2e suite={name} scope={'partial' if partial else 'full'} expected={total} "
                f"passed={passed} failed={failed} not_run={total - passed - failed} "
                f"unexpected={unexpected}"
            )
    return status


def main(argv):
    flags = []
    if "--" in argv:
        split = argv.index("--")
        argv, flags = argv[:split], argv[split + 1:]
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("suite")
    parser.add_argument("--check-list", action="store_true")
    parser.add_argument("--only", nargs="+")
    parser.add_argument("--match")
    args = parser.parse_args(argv)
    return run(args.suite, only=args.only, match=args.match, flags=flags,
               list_only=args.check_list)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
