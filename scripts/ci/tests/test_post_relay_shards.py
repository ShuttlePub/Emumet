"""Post-relay E2E in shards (CI plan unit 3c): split, aggregation, run.sh and the workflow.

`CompatTest` runs the calls that do not use the shard options against the recorded output of the
runner and of run.sh before the split (`fixtures/post_relay_compat/`, made from 3de54c5). Set
`COMPAT_ROOT=<an export of 3de54c5>` to check the same records against that tree.
"""
import importlib.util
import io
import itertools
import json
import os
from pathlib import Path
import random
import shutil
import subprocess
import sys
import tempfile
import unittest
import uuid

REPO = Path(__file__).resolve().parents[3]
COMPAT_ROOT = Path(os.environ.get("COMPAT_ROOT") or REPO)
GOLDEN = Path(__file__).resolve().parent / "fixtures/post_relay_compat"
sys.path.insert(0, str(REPO / "scripts/ci"))
import ci_graph  # noqa: E402

SPEC = importlib.util.spec_from_file_location("suite_runner_shards", REPO / "e2e/suite_runner.py")
runner = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(runner)

OK = "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 9 filtered out"
FAILED = "test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 9 filtered out"
CASE29 = "release_image::case29_c"
CONFORMANCE = "key_conformance::k_5b"

LIBTEST = """#!{python}
import os, sys, time
behaviour = {behaviour!r}
with open({log!r}, "a") as log:
    log.write("libtest " + " ".join(sys.argv[1:]) + " (cwd=" + os.getcwd() + ")\\n")
if "--list" in sys.argv:
    for name in {listed!r}:
        print(name + ": test")
    sys.exit(0)
name = sys.argv[sys.argv.index("--exact") + 1]
lines, status, sleep = behaviour.get(name, (["running " + name, {ok!r}], 0, 0))
time.sleep(sleep)
for line in lines:
    print(line, flush=True)
sys.exit(status)
"""

CARGO = """#!{python}
import json, os, sys
with open({log!r}, "a") as log:
    log.write("cargo " + " ".join(sys.argv[1:]) + " (cwd=" + os.getcwd() + ")\\n")
print(json.dumps({{"reason": "compiler-artifact", "executable": {libtest!r}, "profile": {{"test": True}}}}))
"""


def suite_entry(package, target, ids, elsewhere=(), prefix="", features=()):
    entry = {"package": package, "target": target, "features": list(features), "prefix": prefix,
             "timeout_secs": 2, "ids": list(ids)}
    if elsewhere:
        entry["elsewhere"] = list(elsewhere)
    return entry


def compat_expected():
    guard = "registration_guard::kratos_e2e::"
    return {
        "post-relay": suite_entry("server", {"test": "e2e_post_relay"},
                                  ["case01_a", "delivery::case10_b", CASE29], [CONFORMANCE],
                                  features=["test-mode"]),
        "registration-enforcement": suite_entry("server", {"bin": "server"}, [guard + "a", guard + "b"],
                                                prefix=guard),
        "ap-basic": suite_entry("server", {"test": "e2e_basic_flow"}, ["login", "upload"]),
        "ap-key-rotation": suite_entry("server", {"test": "e2e_ap_key_rotation"}, ["rotation_a", "rotation_b"],
                                       ["support::peer"]),
    }


def write_executable(path, text):
    path.write_text(text, encoding="utf-8")
    path.chmod(0o755)
    return str(path)


def blob(parts, root):
    text = "".join(f"--- {name}\n{value}" + ("" if value.endswith("\n") or not value else "\n")
                   for name, value in parts)
    return text.replace(str(root), "<root>")


# The real command line of e2e/suite_runner.py: name -> (arguments, failing or slow tests, not listed).
SUITE_SCENARIOS = {
    "post-relay-all-pass": (["post-relay", "--", "--show-output"], {}, []),
    "post-relay-one-failure": (["post-relay", "--", "--show-output"],
                               {"delivery::case10_b": (["running", "assertion failed", FAILED], 101, 0)}, []),
    "post-relay-timeout": (["post-relay", "--", "--show-output"], {"delivery::case10_b": ([OK], 0, 30)}, []),
    "post-relay-match": (["post-relay", "--match", "delivery", "--", "--show-output"], {}, []),
    "post-relay-only": (["post-relay", "--only", "case01_a", CASE29, "--", "--show-output"], {}, []),
    "post-relay-id-not-listed": (["post-relay", "--", "--show-output"], {}, ["case01_a"]),
    "post-relay-elsewhere-not-listed": (["post-relay", "--", "--show-output"], {}, [CONFORMANCE]),
    "registration-enforcement": (["registration-enforcement", "--", "--nocapture"], {}, []),
    "ap-basic": (["ap-basic", "--", "--nocapture"], {}, []),
    "ap-key-rotation-check-list": (["ap-key-rotation", "--check-list"], {}, []),
}


def suite_record(name, source):
    argv, behaviour, unlisted = SUITE_SCENARIOS[name]
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory).resolve()
        (root / "e2e").mkdir()
        (root / "server").mkdir()
        shutil.copy(source / "e2e/suite_runner.py", root / "e2e/suite_runner.py")
        expected = compat_expected()
        (root / "e2e/expected-tests.json").write_text(json.dumps(expected), encoding="utf-8")
        suite = expected[argv[0]]
        listed = [test for test in suite["ids"] + suite.get("elsewhere", []) if test not in unlisted]
        log = root / "calls.log"
        libtest = write_executable(root / "libtest", LIBTEST.format(
            python=sys.executable, behaviour=behaviour, listed=listed, log=str(log), ok=OK))
        cargo = write_executable(root / "cargo", CARGO.format(
            python=sys.executable, log=str(log), libtest=libtest))
        done = subprocess.run([sys.executable, "-B", "e2e/suite_runner.py", *argv], cwd=root,
                              env={"PATH": os.environ["PATH"], "CARGO_BIN": cargo},
                              capture_output=True, text=True, timeout=60)
        return blob([("argv", " ".join(argv)), ("status", str(done.returncode)), ("stdout", done.stdout),
                     ("stderr", done.stderr), ("calls", log.read_text() if log.exists() else "")], root)


# Fake tools of run.sh. Each call is one line with its arguments and the environment that matters.
RECORDED_ENV = ["T1_COMPOSE_PROJECT", "COMPOSE_PROJECT", "COMPOSE_FILE", "T1_COMPOSE_FILES",
                "T1_RELEASE_IMAGE", "DATABASE_URL", "TMPDIR", "T1_FILTER", "T1_PRIVATE_DIR"]
FAKE_TOOL = """#!{python}
import os, sys
name = {name!r}
args = sys.argv[1:]
with open({log!r}, "a") as log:
    log.write(" ".join([name, *args]) + " | " + " ".join(
        key + "=" + os.environ.get(key, "-") for key in {env!r}) + "\\n")
marker = {marker!r}
if name == "docker":
    if "logs" in args:
        print("stack log " + marker)
    sys.exit(0)
if name == "cargo":
    print("private test output " + marker)
    print("private test diagnostics " + marker, file=sys.stderr)
    status = int(os.environ.get("FAKE_CARGO_STATUS", "0"))
    print({ok!r} if status == 0 else {failed!r})
    sys.exit(status)
if "--plan" in args:
    sys.stdout.write(os.environ.get("FAKE_PLAN", ""))
    sys.exit(int(os.environ.get("FAKE_PLAN_STATUS", "0")))
print("python3 " + " ".join(args))
sys.exit(0)
"""
PRIVATE_FILTER = "key_conformance::k2_13_5b_instance_key_conformance"


class RunSh:
    """One call of e2e/post-relay/run.sh of `source` in a temporary tree with fake tools."""

    def __init__(self, source, env=None, private=False, marker="marker"):
        self.directory = tempfile.TemporaryDirectory()
        self.root = Path(self.directory.name).resolve()
        for path in ("e2e/post-relay/hydra.yml", "e2e/post-relay/kratos.yml", "ory/kratos/courier.jsonnet",
                     "ory/kratos/identity.schema.json"):
            (self.root / path).parent.mkdir(parents=True, exist_ok=True)
            (self.root / path).write_text("x\n")
        shutil.copy(source / "e2e/post-relay/run.sh", self.root / "e2e/post-relay/run.sh")
        self.log = self.root / "calls.log"
        (self.root / "bin").mkdir()
        for name in ("docker", "python3", "cargo"):
            write_executable(self.root / "bin" / name, FAKE_TOOL.format(
                python=sys.executable, name=name, log=str(self.log), env=RECORDED_ENV, marker=marker,
                ok=OK, failed=FAILED))
        self.env = {"PATH": f"{self.root / 'bin'}{os.pathsep}{os.environ['PATH']}", **(env or {})}
        self.private = None
        if private:
            self.private = self.root / "private"
            self.private.mkdir(mode=0o700)
            self.env["T1_PRIVATE_DIR"] = str(self.private)

    def run(self):
        self.done = subprocess.run(["bash", "e2e/post-relay/run.sh"], cwd=self.root, env=self.env,
                                   capture_output=True, text=True, timeout=60)
        return self

    def read(self, path):
        target = self.root / path
        return target.read_text() if target.exists() else None

    def calls(self):
        return (self.read("calls.log") or "").splitlines()


RUN_SH_SCENARIOS = {
    "run-sh-default": ({}, False),
    "run-sh-filter": ({"T1_FILTER": "case01_real_auth_profile_link_signed_inbox_to_relay"}, False),
    "run-sh-private": ({"T1_FILTER": PRIVATE_FILTER}, True),
    "run-sh-release-image-given": ({"T1_RELEASE_IMAGE": "my:image"}, False),
}


def run_sh_record(name, source):
    env, private = RUN_SH_SCENARIOS[name]
    done = RunSh(source, env, private).run()
    parts = [("env", " ".join(f"{key}={value}" for key, value in sorted(env.items()))),
             ("status", str(done.done.returncode)), ("stdout", done.done.stdout),
             ("stderr", done.done.stderr), ("calls", "".join(line + "\n" for line in done.calls()))]
    for path in ("e2e/post-relay/result.log", "e2e/post-relay/stack.log", "private/result.log",
                 "private/stack.log"):
        parts.append((path, done.read(path) or "(no file)"))
    text = blob(parts, done.root)
    done.directory.cleanup()
    return text


def records(source):
    """Every golden record of `source`: file name -> content."""
    return {**{f"{name}.txt": suite_record(name, source) for name in SUITE_SCENARIOS},
            **{f"{name}.txt": run_sh_record(name, source) for name in RUN_SH_SCENARIOS}}


class CompatTest(unittest.TestCase):
    maxDiff = None

    def test_the_calls_without_shard_options_are_unchanged(self):
        found = records(COMPAT_ROOT)
        self.assertEqual(sorted(found), sorted(path.name for path in GOLDEN.iterdir()))
        for name, text in found.items():
            with self.subTest(name):
                self.assertEqual(text, (GOLDEN / name).read_text(encoding="utf-8"))

    def test_the_private_run_shows_and_publishes_nothing_it_prints(self):
        for status in (0, 101):
            with self.subTest(cargo_status=status):
                marker = f"canary-{uuid.uuid4().hex}"
                done = RunSh(COMPAT_ROOT, {"T1_FILTER": PRIVATE_FILTER, "FAKE_CARGO_STATUS": str(status)},
                             private=True, marker=marker).run()
                self.addCleanup(done.directory.cleanup)
                self.assertEqual(done.done.returncode == 0, status == 0, done.done.stderr)
                self.assertIn(f"private test output {marker}", done.read("private/result.log"))
                self.assertIn(f"private test diagnostics {marker}", done.read("private/result.log"))
                self.assertIn(f"stack log {marker}", done.read("private/stack.log"))
                cargo = [line for line in done.calls() if line.startswith("cargo ")]
                self.assertEqual(len(cargo), 1)
                self.assertIn(f"--exact {PRIVATE_FILTER}", cargo[0])
                self.assertIn(f"TMPDIR={done.private / 'tmp'} ", cargo[0])
                self.assertNotIn(marker, done.done.stdout + done.done.stderr)
                self.assertIsNone(done.read("e2e/post-relay/result.log"))
                self.assertIsNone(done.read("e2e/post-relay/stack.log"))
                self.assertIsNone(done.read("e2e/post-relay/shard.json"))
                self.assertFalse([line for line in done.calls() if "--plan" in line])


def weights_of(secs, default=10, image=0, tests=(), suite="post-relay"):
    return {"version": 1, "suite": suite, "default_secs": default,
            "release_image": {"secs": image, "tests": list(tests)}, "secs": dict(secs)}


IDS = ["case01_a", "case02_b", "case03_c", "case04_d", "delivery::case10_e", CASE29, "case30_g"]
SECS = {"case01_a": 50, "case02_b": 40, "case03_c": 30, "case04_d": 30, "delivery::case10_e": 20, CASE29: 10}
# By hand: weights 70 (case29 = 10 + 60), 50, 40, 30, 30, 20, 15 (case30, the default).
BY_HAND = [(["delivery::case10_e", CASE29], 90), (["case01_a", "case04_d"], 80),
           (["case02_b", "case03_c", "case30_g"], 85)]
WEIGHTS = weights_of(SECS, default=15, image=60, tests=[CASE29])


class Tree(unittest.TestCase):
    """A temporary suite with fake cargo and libtest."""

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()
        (self.root / "server").mkdir()
        self.log = self.root / "calls.log"
        self.expected = self.root / "expected.json"
        self.weights = self.root / "weights.json"
        self.write_inputs()

    def write_inputs(self, ids=tuple(IDS), weights=None, suite="post-relay"):
        self.expected.write_text(json.dumps({suite: suite_entry(
            "server", {"test": "e2e_post_relay"}, ids, [CONFORMANCE], features=["test-mode"])}))
        self.weights.write_text(json.dumps(weights or WEIGHTS))

    def fakes(self, behaviour=None, listed=None):
        listed = IDS + [CONFORMANCE] if listed is None else listed
        libtest = write_executable(self.root / "libtest", LIBTEST.format(
            python=sys.executable, behaviour=behaviour or {}, listed=listed, log=str(self.log), ok=OK))
        return [write_executable(self.root / "cargo", CARGO.format(
            python=sys.executable, log=str(self.log), libtest=libtest))]

    def shard(self, k, n=3, behaviour=None, manifest="shard.json", suite="post-relay"):
        out = io.BytesIO()
        status = runner.run(suite, expected=self.expected, root=self.root, cargo=self.fakes(behaviour),
                            shard=(k, n), weights=self.weights, manifest=self.root / manifest, out=out,
                            flags=["--show-output"])
        return status, out.getvalue().decode()

    def ran(self):
        lines = self.log.read_text().splitlines() if self.log.exists() else []
        return [line.split()[2] for line in lines if line.startswith("libtest --exact")]


class SplitTest(unittest.TestCase):
    def test_the_split_matches_the_one_made_by_hand(self):
        self.assertEqual(runner.partition(IDS, WEIGHTS, 3), BY_HAND)

    def test_the_order_of_the_ids_does_not_change_the_sets(self):
        sets = [set(tests) for tests, _ in runner.partition(IDS, WEIGHTS, 3)]
        for seed in range(5):
            shuffled = random.Random(seed).sample(IDS, len(IDS))
            found = runner.partition(shuffled, WEIGHTS, 3)
            self.assertEqual([set(tests) for tests, _ in found], sets)
            for tests, _ in found:
                self.assertEqual(tests, [test for test in shuffled if test in tests])

    def test_every_split_is_a_partition(self):
        rng = random.Random(3)
        for _ in range(100):
            ids = [f"case{index:02}" for index in range(rng.randint(6, 30))]
            weights = weights_of({test: rng.randint(1, 20) for test in ids if rng.random() < 0.8},
                                 default=rng.randint(1, 20), image=rng.randint(0, 50), tests=ids[:1])
            for n in range(1, 7):
                found = runner.partition(ids, weights, n)
                tests = [test for shard, _ in found for test in shard]
                self.assertEqual(len(found), n)
                self.assertEqual(sorted(tests), sorted(ids))
                self.assertTrue(all(shard for shard, _ in found))

    def test_more_shards_than_tests_fails(self):
        with self.assertRaises(runner.SuiteError):
            runner.partition(IDS, WEIGHTS, len(IDS) + 1)


class PlanTest(Tree):
    def plan(self, k, n=3, env=None):
        done = subprocess.run(
            [sys.executable, "-B", "-c",
             "import importlib.util, sys\n"
             "spec = importlib.util.spec_from_file_location('r', sys.argv[1])\n"
             "r = importlib.util.module_from_spec(spec); spec.loader.exec_module(r)\n"
             "r.EXPECTED = sys.argv[2]\n"
             "sys.exit(r.main(sys.argv[3:]))",
             str(REPO / "e2e/suite_runner.py"), str(self.expected), "post-relay", "--shard", f"{k}/{n}",
             "--weights", str(self.weights), "--plan"],
            env={**os.environ, "CARGO_BIN": self.fakes()[0], **(env or {})}, capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertFalse(self.log.exists(), "the plan runs neither cargo nor tests")
        return done.stdout.splitlines()

    def test_plan_of_each_shard_whatever_the_hash_seed(self):
        for k, (tests, load) in enumerate(BY_HAND, 1):
            lines = [f"shard={k}/3 tests={len(tests)} load_secs={load}",
                     f"release_image={'yes' if CASE29 in tests else 'no'}", "stale=0"]
            for seed in ("0", "1"):
                self.assertEqual(self.plan(k, env={"PYTHONHASHSEED": seed}), lines)

    def test_unknown_weights_are_ignored_and_counted(self):
        self.write_inputs(weights=weights_of({**SECS, "gone::case": 500, "gone::other": 1}, default=15,
                                             image=60, tests=[CASE29]))
        self.assertEqual(self.plan(2), ["shard=2/3 tests=2 load_secs=80", "release_image=no", "stale=2"])

    def test_the_conformance_case_is_in_no_shard(self):
        for n in (1, 2, 3):
            tests = [t for shard, _ in runner.partition(IDS, WEIGHTS, n) for t in shard]
            self.assertNotIn(CONFORMANCE, tests)


class WeightsFaultTest(Tree):
    def test_a_wrong_weights_file_fails_before_the_build(self):
        cases = {
            "version": {**WEIGHTS, "version": 2},
            "version is a bool": {**WEIGHTS, "version": True},
            "suite": {**WEIGHTS, "suite": "ap-basic"},
            "negative": weights_of({"case01_a": -1}),
            "zero": weights_of({"case01_a": 0}),
            "fraction": weights_of({"case01_a": 1.5}),
            "string": weights_of({"case01_a": "5"}),
            "default": weights_of({}, default=0),
            "image seconds": weights_of({}, image=-1),
            "image test": weights_of({}, tests=["release_image::other"]),
            "missing key": {"version": 1, "suite": "post-relay"},
            "not an object": [],
        }
        for name, weights in cases.items():
            with self.subTest(name):
                self.write_inputs()
                self.weights.write_text(json.dumps(weights))
                status, out = self.shard(1)
                self.assertEqual(status, 1, out)
                self.assertIn("e2e weights-invalid:", out)
                self.assertIn("scope=shard shard=1/3 expected=0 passed=0", out)
                self.assertFalse(self.log.exists(), "nothing is built or run")
        self.weights.write_text('{"version": 1, "version": 1}')
        status, out = self.shard(1)
        self.assertEqual((status, self.log.exists()), (1, False), out)


class ShardRunTest(Tree):
    def manifest(self):
        return json.loads((self.root / "shard.json").read_text())

    def test_a_shard_runs_its_tests_once_each_in_the_expected_order(self):
        status, out = self.shard(3)
        self.assertEqual(status, 0, out)
        tests = BY_HAND[2][0]
        self.assertEqual(self.ran(), tests)
        self.assertEqual([line for line in out.splitlines() if line.startswith("e2e suite=")], [
            "e2e suite=post-relay scope=shard shard=3/3 expected=3 passed=3 failed=0 not_run=0 unexpected=0"])
        self.assertNotIn("scope=full", out)
        manifest = self.manifest()
        self.assertEqual([entry["id"] for entry in manifest["results"]], tests)
        self.assertTrue(all(entry["result"] == "passed" and entry["secs"] >= 0 for entry in manifest["results"]))
        del manifest["results"]
        self.assertEqual(manifest, {
            "version": 1, "suite": "post-relay", "shard": 3, "shards": 3,
            "inputs": {"expected_sha256": runner.sha256_of(self.expected),
                       "weights_sha256": runner.sha256_of(self.weights)},
            "assigned": tests,
            "counts": {"expected": 3, "passed": 3, "failed": 0, "not_run": 0, "unexpected": 0},
            "status": 0})

    def test_a_failure_and_a_timeout_are_recorded(self):
        for behaviour, category in (({"case03_c": ([FAILED], 101, 0)}, "test-failure"),
                                    ({"case03_c": ([OK], 0, 30)}, "timeout")):
            with self.subTest(category):
                status, out = self.shard(3, behaviour=behaviour)
                self.assertEqual(status, 1, out)
                manifest = self.manifest()
                self.assertEqual([entry["result"] for entry in manifest["results"]],
                                 ["passed", category, "passed"])
                self.assertEqual((manifest["status"], manifest["counts"]["failed"]), (1, 1))

    def test_a_list_mismatch_runs_nothing_and_records_not_run(self):
        out = io.BytesIO()
        status = runner.run("post-relay", expected=self.expected, root=self.root,
                            cargo=self.fakes(listed=IDS), shard=(2, 3), weights=self.weights,
                            manifest=self.root / "shard.json", out=out)
        self.assertEqual(status, 1, out.getvalue())
        self.assertEqual(self.ran(), [])
        manifest = self.manifest()
        self.assertEqual([entry["result"] for entry in manifest["results"]], ["not-run", "not-run"])
        self.assertEqual((manifest["status"], manifest["counts"]["not_run"]), (1, 2))

    def test_wrong_arguments_fail_before_the_build(self):
        shard = ["--shard", "1/3", "--weights", str(self.weights)]
        cases = [["--shard", value, "--weights", str(self.weights)]
                 for value in ("0/3", "4/3", "1/0", "a/3", "1", "1/3/1", "-1/3", "", "１/3")]
        cases += [
            ["--shard", "1/3"], [*shard, "--only", "case01_a"], [*shard, "--match", "case"],
            [*shard, "--check-list"], ["--weights", str(self.weights)], ["--manifest", "x"], ["--plan"],
            ["--shards", "3"], ["--jobs-result", "success"], [*shard, "--aggregate", "x"],
            ["--aggregate", "x", "--weights", str(self.weights), "--jobs-result", "success"],
            ["--aggregate", "x", "--shards", "3", "--jobs-result", "success"],
            ["--aggregate", "x", "--shards", "3", "--weights", str(self.weights)],
            ["--aggregate", "x", "--shards", "0", "--weights", str(self.weights), "--jobs-result", "success"],
        ]
        for arguments in cases:
            with self.subTest(arguments):
                done = subprocess.run(
                    [sys.executable, "-B", str(REPO / "e2e/suite_runner.py"), "post-relay", *arguments],
                    env={"PATH": os.environ["PATH"], "CARGO_BIN": self.fakes()[0]}, capture_output=True)
                self.assertEqual(done.returncode, 2, done.stdout)
                self.assertFalse(self.log.exists())


class AggregateTest(Tree):
    def setUp(self):
        super().setUp()
        self.shards = self.root / "shards"
        for k in (1, 2, 3):
            (self.shards / f"post-relay-e2e-{k}").mkdir(parents=True)
            status, out = self.shard(k, manifest=self.path(k).relative_to(self.root))
            self.assertEqual(status, 0, out)

    def path(self, k):
        return self.shards / f"post-relay-e2e-{k}/shard.json"

    def edit(self, k, change):
        manifest = json.loads(self.path(k).read_text())
        change(manifest)
        self.path(k).write_text(json.dumps(manifest))

    def aggregate(self, jobs="success", shards=3):
        out = io.BytesIO()
        status = runner.aggregate("post-relay", self.shards, shards, self.weights, jobs,
                                  expected=self.expected, out=out)
        return status, out.getvalue().decode()

    def assert_fails(self, category, **options):
        status, out = self.aggregate(**options)
        self.assertEqual(status, 1, out)
        self.assertIn(f"e2e aggregate {category}: ", out)
        self.assertNotIn("scope=full", out)
        self.assertRegex(out.splitlines()[-1], r"^e2e suite=post-relay scope=aggregate result=failed problems=\d+$")

    def test_three_good_shards(self):
        status, out = self.aggregate()
        self.assertEqual(status, 0, out)
        self.assertEqual(out.splitlines(), [
            "e2e shard=1/3 tests=2 passed=2 status=0",
            "e2e shard=2/3 tests=2 passed=2 status=0",
            "e2e shard=3/3 tests=3 passed=3 status=0",
            "e2e shard-weights stale=0",
            "e2e suite=post-relay scope=full expected=7 passed=7 failed=0 not_run=0 unexpected=0",
        ])

    def test_a_missing_manifest(self):
        self.path(2).unlink()
        self.assert_fails("manifest-count")

    def test_an_empty_or_absent_directory(self):
        shutil.rmtree(self.shards)
        self.assert_fails("manifest-count")
        self.shards.mkdir()
        self.assert_fails("manifest-count")

    def test_version(self):
        for change in (lambda m: m.pop("version"), lambda m: m.update(version=2),
                       lambda m: m.update(version=True)):
            with self.subTest():
                self.setUp()
                self.edit(2, change)
                self.assert_fails("manifest-version")

    def test_suite(self):
        for change in (lambda m: m.pop("suite"), lambda m: m.update(suite="ap-basic")):
            with self.subTest():
                self.setUp()
                self.edit(2, change)
                self.assert_fails("manifest-suite")

    def test_shard_numbers_and_counts(self):
        self.edit(2, lambda m: m.update(shard=1))
        self.assert_fails("shard-numbers")
        self.setUp()
        self.edit(2, lambda m: m.update(shards=2))
        self.assert_fails("manifest-shards")

    def test_every_manifest_agreeing_on_a_wrong_count(self):
        for wrong in (2, 4):
            with self.subTest(wrong):
                self.setUp()
                for k in (1, 2, 3):
                    self.edit(k, lambda m: m.update(shards=wrong))
                self.assert_fails("manifest-shards")
                self.assert_fails("manifest-count", shards=wrong)

    def move(self, source, target, field):
        taken = {}
        self.edit(source, lambda m: taken.update(entry=m[field].pop()))
        self.edit(target, lambda m: m[field].append(taken["entry"]))

    def test_a_test_moved_to_another_shard(self):
        self.move(1, 2, "assigned")
        self.move(1, 2, "results")
        self.assert_fails("assignment")

    def test_results_swapped_between_shards(self):
        first = json.loads(self.path(1).read_text())["results"]
        second = json.loads(self.path(2).read_text())["results"]
        self.edit(1, lambda m: m.update(results=second))
        self.edit(2, lambda m: m.update(results=first))
        self.assert_fails("results")

    def test_an_extra_failed_result(self):
        self.edit(1, lambda m: m["results"].append({"id": "case01_a", "result": "test-failure", "secs": 1}))
        self.assert_fails("test-duplicate")

    def test_a_repeated_test_in_one_shard(self):
        self.edit(1, lambda m: m["assigned"].append(m["assigned"][0]))
        self.assert_fails("test-duplicate")

    def test_the_same_test_in_two_shards(self):
        self.edit(2, lambda m: m["results"].__setitem__(0, dict(m["results"][0], id=BY_HAND[0][0][0])))
        self.assert_fails("test-duplicate")

    def test_the_conformance_case_and_unknown_ids(self):
        for name in (CONFORMANCE, "case99_unknown"):
            with self.subTest(name):
                self.setUp()
                self.edit(1, lambda m: m["results"].append({"id": name, "result": "passed", "secs": 1}))
                self.assert_fails("test-unexpected")

    def test_a_missing_result(self):
        self.edit(3, lambda m: m["results"].pop())
        self.assert_fails("test-missing")

    def test_a_failed_test(self):
        self.edit(3, lambda m: m["results"][0].update(result="test-failure"))
        self.assert_fails("not-passed")

    def test_counts_that_do_not_fit(self):
        changes = (
            lambda m: m["counts"].update(passed=1),
            lambda m: m["counts"].update(expected=4),
            lambda m: m["counts"].update(not_run=1),
            lambda m: m["counts"].update(unexpected=1),
            lambda m: (m["counts"].update(failed=1), m.update(status=0)),
            lambda m: m.update(status=False),
        )
        for change in changes:
            with self.subTest():
                self.setUp()
                self.edit(3, change)
                self.assert_fails("counts")
        self.setUp()
        self.edit(3, lambda m: m.update(status=1))
        self.assert_fails("counts")

    def test_other_inputs(self):
        self.edit(1, lambda m: m["inputs"].update(expected_sha256="0" * 64))
        self.assert_fails("inputs")
        self.setUp()
        self.weights.write_text(json.dumps(WEIGHTS) + "\n")
        self.assert_fails("inputs")

    def test_the_result_of_the_shard_jobs(self):
        for jobs in ("failure", "cancelled", "skipped", ""):
            with self.subTest(jobs):
                self.assert_fails("jobs-result", jobs=jobs)

    def test_unreadable_manifests(self):
        for text in ("{", '{"version": 1, "version": 1}', "[]", '{"version": 1}'):
            with self.subTest(text):
                self.setUp()
                self.path(2).write_text(text)
                status, out = self.aggregate()
                self.assertEqual(status, 1, out)
                self.assertIn("e2e aggregate manifest-", out)
                self.assertNotIn("scope=full", out)

    def test_the_command_line(self):
        done = subprocess.run(
            [sys.executable, "-B", "-c",
             "import importlib.util, sys\n"
             "spec = importlib.util.spec_from_file_location('r', sys.argv[1])\n"
             "r = importlib.util.module_from_spec(spec); spec.loader.exec_module(r)\n"
             "r.EXPECTED = sys.argv[2]\n"
             "sys.exit(r.main(sys.argv[3:]))",
             str(REPO / "e2e/suite_runner.py"), str(self.expected), "post-relay", "--aggregate",
             str(self.shards), "--shards", "3", "--weights", str(self.weights), "--jobs-result", "success"],
            capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn("scope=full expected=7 passed=7", done.stdout)


class RunShShardTest(unittest.TestCase):
    PLAN_NO = "shard=2/3 tests=2 load_secs=80\nrelease_image=no\nstale=0\n"

    def run_sh(self, env, private=False):
        done = RunSh(REPO, env, private).run()
        self.addCleanup(done.directory.cleanup)
        return done

    def built(self, done):
        return [line for line in done.calls() if line.startswith("docker build ")]

    def test_the_release_image_is_left_out_only_on_a_clear_no(self):
        cases = {
            "no": (self.PLAN_NO, "0", False),
            "yes": (self.PLAN_NO.replace("=no", "=yes"), "0", True),
            "failed": (self.PLAN_NO, "1", True),
            "nothing": ("", "0", True),
            "not a whole line": ("release_image=none\nx release_image=no\n", "0", True),
        }
        for name, (plan, status, build) in cases.items():
            with self.subTest(name):
                done = self.run_sh({"T1_SHARD": "2/3", "FAKE_PLAN": plan, "FAKE_PLAN_STATUS": status})
                self.assertEqual(done.done.returncode, 0, done.done.stderr)
                self.assertEqual(bool(self.built(done)), build)
                word = "built" if build else "skipped"
                self.assertIn(f"post-relay release image: {word} (shard 2/3)\n", done.done.stdout)
                self.assertNotIn("release image", done.read("e2e/post-relay/result.log"))

    def test_a_given_image_asks_for_no_plan(self):
        done = self.run_sh({"T1_SHARD": "2/3", "T1_RELEASE_IMAGE": "my:image"})
        self.assertEqual(done.done.returncode, 0, done.done.stderr)
        self.assertEqual(self.built(done), [])
        self.assertFalse([line for line in done.calls() if "--plan" in line])

    def test_the_suite_call_of_a_shard(self):
        done = RunSh(REPO, {"T1_SHARD": "2/3", "FAKE_PLAN": self.PLAN_NO})
        self.addCleanup(done.directory.cleanup)
        stale = done.root / "e2e/post-relay/shard.json"
        stale.write_text("stale")
        done.run()
        self.assertFalse(stale.exists(), "the manifest of the run before is removed")
        python = [line.split(" | ")[0] for line in done.calls() if line.startswith("python3 ")]
        options = ("--shard 2/3 --weights e2e/post-relay/shard-weights.json")
        suite = (f"python3 e2e/stack_check.py --sentinel -- python3 e2e/suite_runner.py post-relay {options} "
                 "--manifest e2e/post-relay/shard.json -- --show-output")
        self.assertEqual(python, [
            f"python3 e2e/suite_runner.py post-relay {options} --plan",
            "python3 e2e/stack_check.py --static --project emumet-post-relay-e2e",
            "python3 e2e/stack_check.py --running --project emumet-post-relay-e2e",
            suite,
            "python3 e2e/stack_check.py --identities",
        ])
        self.assertEqual(done.read("e2e/post-relay/result.log"), suite + "\n")

    def test_a_shard_takes_neither_a_filter_nor_the_private_run(self):
        for env, private in (({"T1_FILTER": "case01"}, False), ({"T1_FILTER": PRIVATE_FILTER}, True),
                             ({}, True)):
            with self.subTest(env=env, private=private):
                done = self.run_sh({"T1_SHARD": "1/3", **env}, private)
                self.assertEqual(done.done.returncode, 2, done.done.stderr)
                self.assertEqual(done.calls(), [])


SHA_PINNED = r"^[\w.-]+/[\w./-]+@[0-9a-f]{40}$"


class RepositoryTest(unittest.TestCase):
    """e2e.yml, the weights file and the expected list of this repository agree."""

    def setUp(self):
        self.jobs = ci_graph.load_workflows(REPO)["e2e.yml"]["jobs"]
        self.post, self.result = self.jobs["post-relay"], self.jobs["post-relay-result"]
        self.shards = len(self.post["strategy"]["matrix"]["shard"])

    def step(self, job, action):
        (found,) = [s for s in job["steps"] if str(s.get("uses", "")).startswith(action + "@")]
        return found

    def test_the_matrix_and_the_shard_of_each_run(self):
        self.assertEqual(self.post["strategy"], {"fail-fast": False,
                                                 "matrix": {"shard": list(range(1, self.shards + 1))}})
        self.assertEqual(self.shards, 3)
        (run,) = [s for s in self.post["steps"] if "run" in s]
        self.assertEqual((run["run"], run["env"]),
                         ("bash e2e/post-relay/run.sh",
                          {"T1_SHARD": "${{ matrix.shard }}/${{ strategy.job-total }}"}))
        upload = self.step(self.post, "actions/upload-artifact")
        self.assertEqual(upload["if"], "always()")
        self.assertEqual(upload["with"]["name"], "post-relay-e2e-${{ matrix.shard }}")
        self.assertEqual(upload["with"]["path"].split(),
                         [f"e2e/post-relay/{name}" for name in ("result.log", "stack.log", "shard.json")])

    def test_the_result_job_checks_the_same_shards(self):
        self.assertEqual(self.result["needs"], ["changes", "post-relay"])
        self.assertEqual(" ".join(self.result["if"].split()), " ".join(self.post["if"].split()))
        self.assertEqual(self.step(self.result, "actions/download-artifact")["with"],
                         {"pattern": "post-relay-e2e-*", "path": "shards"})
        command = self.result["steps"][-1]["run"].split()
        self.assertEqual(command, [
            "python3", "e2e/suite_runner.py", "post-relay", "--aggregate", "shards", "--shards",
            str(self.shards), "--weights", "e2e/post-relay/shard-weights.json", "--jobs-result",
            '"${{', "needs.post-relay.result", '}}"'])

    def test_pinned_actions_and_least_permissions(self):
        for job in (self.post, self.result):
            for step in job["steps"]:
                if "uses" in step:
                    self.assertRegex(step["uses"], SHA_PINNED)
            self.assertEqual(job["permissions"], {"contents": "read"})
            self.assertIs(self.step(job, "actions/checkout")["with"]["persist-credentials"], False)
        self.assertEqual((self.post["timeout-minutes"], self.result["timeout-minutes"]), (45, 5))
        self.assertEqual(self.step(self.post, "dtolnay/rust-toolchain")["with"], {"toolchain": "stable"})
        self.assertEqual(self.step(self.post, "Swatinem/rust-cache")["with"], {
            "cache-on-failure": True,
            "save-if": "${{ github.event_name != 'pull_request' && matrix.shard == 1 }}"})

    def test_the_weights_split_the_expected_tests_with_one_release_image(self):
        suite = runner.load_suite(REPO / "e2e/expected-tests.json", "post-relay")
        weights = runner.load_weights(REPO / "e2e/post-relay/shard-weights.json", "post-relay", suite)
        found = runner.partition(suite["ids"], weights, self.shards)
        self.assertEqual(sorted(itertools.chain.from_iterable(t for t, _ in found)), sorted(suite["ids"]))
        (case29,) = weights["release_image"]["tests"]
        self.assertTrue(case29.startswith("release_image::case29_"))
        self.assertEqual([case29 in tests for tests, _ in found].count(True), 1)
        self.assertFalse(set(suite["elsewhere"]) & set(itertools.chain.from_iterable(t for t, _ in found)))


if __name__ == "__main__":
    unittest.main()
