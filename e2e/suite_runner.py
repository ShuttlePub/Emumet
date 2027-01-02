#!/usr/bin/env python3
"""Run one E2E suite and prove that exactly the expected tests ran.

    python3 e2e/suite_runner.py <suite> [--check-list] [--only ID ...] [--match TEXT] [-- <flags>]
    python3 e2e/suite_runner.py <suite> --shard K/N --weights PATH [--manifest PATH | --plan] [-- <flags>]
    python3 e2e/suite_runner.py <suite> --aggregate DIR --shards S --weights PATH --jobs-result R

`e2e/expected-tests.json` names, per suite, the package, the single test target, its features, the
name prefix and the test IDs. The runner builds the target (exactly one test executable), compares
`--list --ignored` with the expected IDs, then runs every ID alone (`--exact`) once and streams its
output unchanged. A test passes only with exit status 0 and a single libtest summary that says
`1 passed; 0 failed; 0 ignored`. `--only` / `--match` run a part of the suite: the last line then
says `scope=partial` and is no evidence for the whole suite.

`elsewhere` lists IDs that the same executable contains but another run is responsible for; they
must still be listed. `--check-list` stops after the comparison.

`--shard K/N` runs the tests of shard K: the IDs are split by the seconds of the weights file,
longest first onto the least loaded shard. The build and the list comparison stay those of the whole
suite, the last line says `scope=shard` and `--manifest` records what ran. `--plan` prints the split
without cargo. `--aggregate` reads the manifests `DIR/*/shard.json` and prints `scope=full` only
when S shards together passed every expected ID exactly once.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import threading
import time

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


def parse_shard(text):
    """(K, N) of `K/N` with 1 <= K <= N, else None."""
    match = re.fullmatch(r"([0-9]+)/([0-9]+)", text)
    if not match or not 1 <= int(match[1]) <= int(match[2]):
        return None
    return int(match[1]), int(match[2])


def sha256_of(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def load_weights(path, name, suite):
    """The weights file of a suite. A `secs` key that is no longer in the suite is allowed."""
    try:
        weights = json.loads(Path(path).read_text(), object_pairs_hook=unique_object)
        image = weights["release_image"]
        checks = {
            "version": type(weights["version"]) is int and weights["version"] == 1,
            "suite": weights["suite"] == name,
            "default_secs": type(weights["default_secs"]) is int and weights["default_secs"] >= 1,
            "secs": all(type(value) is int and value >= 1 for value in weights["secs"].values()),
            "release_image.secs": type(image["secs"]) is int and image["secs"] >= 0,
            "release_image.tests": isinstance(image["tests"], list)
            and set(image["tests"]) <= set(suite["ids"]),
        }
    except (OSError, ValueError, LookupError, TypeError, AttributeError, SuiteError) as error:
        raise SuiteError("weights-invalid", f"{path}: {error!r}") from error
    wrong = [key for key, right in checks.items() if not right]
    if wrong:
        raise SuiteError("weights-invalid", f"{path}: {', '.join(wrong)}")
    return weights


def stale_weights(weights, suite):
    return len(set(weights["secs"]) - set(suite["ids"]))


def partition(ids, weights, shards):
    """[(tests in the order of `ids`, load in seconds)] of each shard."""
    image = weights["release_image"]

    def weight(test):
        seconds = weights["secs"].get(test, weights["default_secs"])
        return seconds + (image["secs"] if test in image["tests"] else 0)

    loads = [0] * shards
    members = [set() for _ in range(shards)]
    for test in sorted(ids, key=lambda test: (-weight(test), test)):
        index = min(range(shards), key=lambda index: (loads[index], index))
        loads[index] += weight(test)
        members[index].add(test)
    if not all(members):
        raise SuiteError("shard-empty", f"{shards} shards for {len(ids)} tests")
    return [([test for test in ids if test in chosen], load) for chosen, load in zip(members, loads)]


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


def writer(out):
    def say(text):
        out.write((text + "\n").encode())
        out.flush()

    return say


def write_manifest(path, name, shard, expected, weights, assigned, results, unexpected, status):
    def digest(source):
        try:
            return sha256_of(source)
        except OSError:
            return None

    entries = []
    for test in assigned:
        result, secs = results.get(test, ("not-run", 0))
        entries.append({"id": test, "result": result, "secs": secs})
    passed = sum(entry["result"] == "passed" for entry in entries)
    not_run = sum(entry["result"] == "not-run" for entry in entries)
    manifest = {
        "version": 1,
        "suite": name,
        "shard": shard[0],
        "shards": shard[1],
        "inputs": {"expected_sha256": digest(expected), "weights_sha256": digest(weights)},
        "assigned": assigned,
        "results": entries,
        "counts": {"expected": len(assigned), "passed": passed,
                   "failed": len(entries) - passed - not_run, "not_run": not_run,
                   "unexpected": unexpected},
        "status": status,
    }
    Path(path).write_text(json.dumps(manifest, indent=1) + "\n")


def run(name, *, expected=EXPECTED, root=ROOT, cargo=None, only=None, match=None,
        flags=(), list_only=False, shard=None, weights=None, manifest=None, out=None):
    """Returns the exit status. Output goes to `out` (a binary stream)."""
    out = out or sys.stdout.buffer
    cargo = cargo or [os.environ.get("CARGO_BIN", "cargo")]
    say = writer(out)

    passed = failed = unexpected = 0
    total = 0
    partial = bool(only or match)
    status = 1
    selected = []
    results = {}
    try:
        suite = load_suite(expected, name)
        ids = suite["ids"]
        if shard:
            ids = partition(ids, load_weights(weights, name, suite), shard[1])[shard[0] - 1][0]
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
            started = time.monotonic()
            category = run_one(executable, test, list(flags), cwd,
                               suite.get("timeout_secs", 900), out)
            results[test] = (category or "passed", round(time.monotonic() - started, 3))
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
            scope = "partial" if partial else "full"
            if shard:
                scope = f"shard shard={shard[0]}/{shard[1]}"
            say(
                f"e2e suite={name} scope={scope} expected={total} "
                f"passed={passed} failed={failed} not_run={total - passed - failed} "
                f"unexpected={unexpected}"
            )
        if manifest:
            write_manifest(manifest, name, shard, expected, weights, selected, results,
                           unexpected, status)
    return status


def plan(name, shard, weights, *, expected=EXPECTED, out=None):
    """Prints the split of one shard. Neither cargo nor a test runs."""
    say = writer(out or sys.stdout.buffer)
    try:
        suite = load_suite(expected, name)
        found = load_weights(weights, name, suite)
        tests, load = partition(suite["ids"], found, shard[1])[shard[0] - 1]
    except SuiteError as error:
        say(f"e2e {error}")
        return 1
    image = "yes" if set(tests) & set(found["release_image"]["tests"]) else "no"
    say(f"shard={shard[0]}/{shard[1]} tests={len(tests)} load_secs={load}")
    say(f"release_image={image}")
    say(f"stale={stale_weights(found, suite)}")
    return 0


def read_manifest(path):
    """A manifest with the shape the checks of `aggregate` rely on; version and suite are theirs."""
    manifest = json.loads(Path(path).read_text(), object_pairs_hook=unique_object)
    shaped = (
        type(manifest["shard"]) is int
        and isinstance(manifest["assigned"], list)
        and all(isinstance(test, str) for test in manifest["assigned"])
        and isinstance(manifest["results"], list)
        and all(isinstance(entry["id"], str) and isinstance(entry["result"], str)
                for entry in manifest["results"])
        and isinstance(manifest["counts"], dict)
        and isinstance(manifest["inputs"], dict)
        and {"shards", "status"} <= manifest.keys()
    )
    if not shaped:
        raise ValueError("unexpected shape")
    return manifest


def repeated(names):
    return sorted({name for name in names if names.count(name) > 1})


def aggregate(name, directory, shards, weights, jobs_result, *, expected=EXPECTED, out=None):
    """0 only when `shards` manifests show every expected ID passed exactly once."""
    say = writer(out or sys.stdout.buffer)
    problems = []

    def problem(category, detail):
        problems.append(f"e2e aggregate {category}: {detail}")

    def listed(names):
        return ", ".join(map(repr, names))

    if jobs_result != "success":
        problem("jobs-result", f"the shard jobs ended with {jobs_result!r}")
    suite = found = assignment = inputs = None
    try:
        suite = load_suite(expected, name)
        found = load_weights(weights, name, suite)
        assignment = [tests for tests, _ in partition(suite["ids"], found, shards)]
        inputs = {"expected_sha256": sha256_of(expected), "weights_sha256": sha256_of(weights)}
    except (OSError, ValueError, LookupError, TypeError, SuiteError) as error:
        problem("inputs", error)

    paths = sorted(Path(directory).glob("*/shard.json"))
    if len(paths) != shards:
        problem("manifest-count", f"expected {shards} manifests, found {len(paths)}")
    manifests = []
    for path in paths:
        where = path.parent.name
        try:
            manifests.append((where, read_manifest(path)))
        except (OSError, ValueError, LookupError, TypeError, AttributeError, SuiteError) as error:
            problem("manifest-invalid", f"{where!r}: {error!r}")
    manifests.sort(key=lambda found: found[1]["shard"])
    numbers = [manifest["shard"] for _, manifest in manifests]
    if numbers != list(range(1, shards + 1)):
        problem("shard-numbers", f"expected 1 to {shards}, got {numbers}")

    everything = []
    for where, manifest in manifests:
        number, assigned = manifest["shard"], manifest["assigned"]
        ran = [entry["id"] for entry in manifest["results"]]
        everything += ran
        if type(manifest.get("version")) is not int or manifest["version"] != 1:
            problem("manifest-version", f"{where!r}: {manifest.get('version')!r}")
        if manifest.get("suite") != name:
            problem("manifest-suite", f"{where!r}: {manifest.get('suite')!r}")
        if type(manifest["shards"]) is not int or manifest["shards"] != shards:
            problem("manifest-shards", f"{where!r}: {manifest['shards']!r}")
        if inputs and manifest["inputs"] != inputs:
            problem("inputs", f"{where!r}: made from other expected tests or weights")
        for what, names in (("assigned", assigned), ("results", ran)):
            if repeated(names):
                problem("test-duplicate", f"{where!r} {what}: {listed(repeated(names))}")
        tests = assigned
        if assignment and 1 <= number <= shards:
            tests = assignment[number - 1]
            if assigned != tests:
                problem("assignment", f"{where!r}: not the split of shard {number}")
            if set(ran) != set(tests):
                problem("results", f"{where!r}: not the tests of shard {number}")
        failed = [entry["id"] for entry in manifest["results"] if entry["result"] != "passed"]
        if failed:
            problem("not-passed", f"{where!r}: {listed(failed)}")
        right = {"expected": len(tests), "passed": len(tests), "failed": 0, "not_run": 0,
                 "unexpected": 0, "status": 0}
        stated = {**manifest["counts"], "status": manifest["status"]}
        if stated != right or any(type(value) is not int for value in stated.values()):
            problem("counts", f"{where!r}: {stated!r}")
    if suite:
        ids = set(suite["ids"])
        for category, names in (("test-duplicate", repeated(everything)),
                                ("test-missing", sorted(ids - set(everything))),
                                ("test-unexpected", sorted(set(everything) - ids))):
            if names:
                problem(category, listed(names))

    for _, manifest in manifests:
        passed = sum(entry["result"] == "passed" for entry in manifest["results"])
        say(f"e2e shard={manifest['shard']}/{shards} tests={len(manifest['assigned'])} "
            f"passed={passed} status={manifest['status']!r}")
    if found:
        say(f"e2e shard-weights stale={stale_weights(found, suite)}")
    for line in problems:
        say(line)
    if problems:
        say(f"e2e suite={name} scope=aggregate result=failed problems={len(problems)}")
        return 1
    total = len(suite["ids"])
    say(f"e2e suite={name} scope=full expected={total} passed={total} failed=0 not_run=0 "
        "unexpected=0")
    return 0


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
    parser.add_argument("--shard", metavar="K/N")
    parser.add_argument("--weights")
    parser.add_argument("--manifest")
    parser.add_argument("--plan", action="store_true")
    parser.add_argument("--aggregate", metavar="DIR")
    parser.add_argument("--shards", type=int)
    parser.add_argument("--jobs-result")
    args = parser.parse_args(argv)
    shard = None
    if args.shard is not None:
        shard = parse_shard(args.shard) or parser.error("--shard is K/N with 1 <= K <= N")
    selection = args.only or args.match or args.check_list
    if args.aggregate is not None:
        if (shard or selection or args.plan or args.manifest or not args.weights
                or args.jobs_result is None or args.shards is None or args.shards < 1):
            parser.error("--aggregate takes --shards (1 or more), --weights and --jobs-result")
        return aggregate(args.suite, args.aggregate, args.shards, args.weights, args.jobs_result,
                         expected=EXPECTED)
    if args.shards is not None or args.jobs_result is not None:
        parser.error("--shards and --jobs-result belong to --aggregate")
    if not shard:
        if args.weights or args.manifest or args.plan:
            parser.error("--weights, --manifest and --plan belong to --shard")
        return run(args.suite, only=args.only, match=args.match, flags=flags,
                   list_only=args.check_list)
    if selection or not args.weights or (args.plan and args.manifest):
        parser.error("--shard takes --weights and either --manifest or --plan, and no selection")
    if args.plan:
        return plan(args.suite, shard, args.weights, expected=EXPECTED)
    return run(args.suite, flags=flags, expected=EXPECTED, shard=shard, weights=args.weights,
               manifest=args.manifest)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
