"""The E2E suite runner against a fake cargo and fake libtest executables."""
import contextlib
import email.message
import importlib.util
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock
from urllib.error import HTTPError

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("suite_runner", ROOT / "e2e/suite_runner.py")
runner = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(runner)
STACK_SPEC = importlib.util.spec_from_file_location("stack_check", ROOT / "e2e/stack_check.py")
stack_check = importlib.util.module_from_spec(STACK_SPEC)
STACK_SPEC.loader.exec_module(stack_check)

OK = "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 9 filtered out"
NONE = "test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 10 filtered out"
IGNORED = "test result: ok. 0 passed; 0 failed; 1 ignored; 0 measured; 9 filtered out"

LIBTEST = """#!{python}
import sys, time
behaviour = {behaviour!r}
if "--list" in sys.argv:
    for name in {listed!r}:
        print(name + ": test")
    sys.exit(0)
name = sys.argv[sys.argv.index("--exact") + 1]
with open({log!r}, "a") as log:
    log.write(" ".join(sys.argv[1:]) + "\\n")
lines, status, sleep = behaviour.get(name, ([{ok!r}], 0, 0))
time.sleep(sleep)
for line in lines:
    print(line, flush=True)
sys.exit(status)
"""

# Emits the same artifacts whatever target is asked for: only the runner can refuse a wrong one.
CARGO = """#!{python}
import json, sys
with open({log!r}, "a") as log:
    log.write("cargo " + " ".join(sys.argv[1:]) + "\\n")
executables = {executables!r}
for path, test in [(path, True) for path in executables] + [("/nonexistent/plain", False)]:
    print(json.dumps({{"reason": "compiler-artifact", "executable": path,
                       "profile": {{"test": test}}}}))
"""


class SuiteRunnerTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.root = Path(self.dir.name)
        (self.root / "server").mkdir()
        self.log = self.root / "calls.log"

    def tearDown(self):
        self.dir.cleanup()

    def script(self, name, text):
        path = self.root / name
        path.write_text(text)
        path.chmod(0o755)
        return str(path)

    def run_suite(self, ids=("p::a", "p::b"), listed=None, behaviour=None, executables=1,
                  target=None, raw=None, suite="re", package="server", **options):
        listed = list(ids) + ["other::c"] if listed is None else listed
        libtest = self.script("libtest", LIBTEST.format(
            python=sys.executable, behaviour=behaviour or {}, listed=listed,
            log=str(self.log), ok=OK))
        cargo = self.script("cargo", CARGO.format(
            python=sys.executable, log=str(self.log), executables=[libtest] * executables))
        expected = self.root / "expected.json"
        (self.root / package).mkdir(exist_ok=True)
        expected.write_text(raw or json.dumps({suite: {
            "package": package, "target": target or {"bin": "server"}, "features": [],
            "prefix": "p::", "timeout_secs": 3, "ids": list(ids)}}))
        out = io.BytesIO()
        status = runner.run(suite, expected=expected, root=self.root, cargo=[cargo], out=out,
                            **options)
        return status, out.getvalue().decode()

    def runs(self):
        lines = self.log.read_text().splitlines() if self.log.exists() else []
        return [line for line in lines if line.startswith("--exact")]

    def test_all_expected_tests_run_once_each_alone(self):
        status, out = self.run_suite(flags=["--nocapture"])
        self.assertEqual(status, 0, out)
        self.assertIn("scope=full expected=2 passed=2 failed=0 not_run=0 unexpected=0", out)
        self.assertEqual(self.runs(), [
            "--exact p::a --ignored --test-threads=1 --nocapture",
            "--exact p::b --ignored --test-threads=1 --nocapture",
        ])

    def test_missing_unexpected_and_duplicate_ids_fail_before_any_run(self):
        cases = {
            "test-missing": {"listed": ["p::a"]},
            "test-unexpected": {"listed": ["p::a", "p::b", "p::new"]},
            "test-duplicate": {"ids": ("p::a", "p::a")},
        }
        for category, arguments in cases.items():
            with self.subTest(category):
                status, out = self.run_suite(**arguments)
                self.assertEqual(status, 1, out)
                self.assertIn(category, out)
                self.assertIn("passed=0", out)
        status, out = self.run_suite(listed=["p::a", "p::b", "p::b"])
        self.assertEqual(status, 1, out)
        self.assertIn("test-duplicate", out)
        status, out = self.run_suite(raw='{"re": {}, "re": {}}')
        self.assertEqual(status, 1, out)
        self.assertIn("test-duplicate", out)
        self.assertEqual(self.runs(), [])

    def test_exactly_one_test_executable_of_the_single_target(self):
        for arguments in ({"executables": 2}, {"executables": 0}):
            with self.subTest(arguments):
                status, out = self.run_suite(**arguments)
                self.assertEqual(status, 1, out)
                self.assertIn("test-binary", out)
        self.assertIn("-p server --bin server", self.log.read_text())
        self.assertEqual(self.runs(), [])

    def test_the_real_kratos_suite_is_the_server_binary_only(self):
        # The fake cargo answers one executable for any target, so only the pin can fail these.
        suite = "registration-enforcement"
        for arguments in ({"target": {"test": "other"}}, {"target": {"bin": "other"}},
                          {"target": {"test": "server"}}, {"package": "kernel"}):
            with self.subTest(arguments):
                status, out = self.run_suite(suite=suite, **arguments)
                self.assertEqual(status, 1, out)
                self.assertIn("test-binary", out)
        self.assertEqual(self.runs(), [])
        status, out = self.run_suite(suite=suite)
        self.assertEqual(status, 0, out)
        self.assertIn("passed=2", out)

    def test_a_run_that_did_not_pass_exactly_one_test_fails(self):
        cases = {
            "exit status": (([OK], 101, 0), "test-failure"),
            "no summary": (([], 0, 0), "test-failure"),
            "no test matched": (([NONE], 0, 0), "test-failure"),
            "only ignored": (([IGNORED], 0, 0), "test-failure"),
            "success then empty": (([OK, NONE], 0, 0), "result-mismatch"),
            "success then ignored": (([OK, IGNORED], 0, 0), "result-mismatch"),
            "two successes": (([OK, OK], 0, 0), "result-mismatch"),
            "hang": (([], 0, 30), "timeout"),
        }
        for label, (behaviour, category) in cases.items():
            with self.subTest(label):
                status, out = self.run_suite(behaviour={"p::a": behaviour})
                self.assertEqual(status, 1, out)
                self.assertIn(f"e2e {category}: p::a", out)
                self.assertIn("passed=1 failed=1 not_run=0", out)

    def test_a_partial_run_is_marked_partial(self):
        status, out = self.run_suite(only=["p::b"])
        self.assertEqual(status, 0, out)
        self.assertIn("scope=partial expected=2 passed=1 failed=0 not_run=1", out)
        status, out = self.run_suite(match="::a")
        self.assertIn("scope=partial expected=2 passed=1", out)
        for arguments in ({"only": ["p::zz"]}, {"match": "zz"}):
            status, out = self.run_suite(**arguments)
            self.assertEqual(status, 1, out)

    def test_elsewhere_ids_must_be_listed_but_are_not_run(self):
        raw = json.dumps({"re": {
            "package": "server", "target": {"bin": "server"}, "prefix": "p::",
            "ids": ["p::a"], "elsewhere": ["p::b"]}})
        status, out = self.run_suite(raw=raw)
        self.assertEqual(status, 0, out)
        self.assertEqual([line.split()[1] for line in self.runs()], ["p::a"])
        status, out = self.run_suite(raw=raw, listed=["p::a"])
        self.assertIn("test-missing: p::b", out)


class IdentityListingTests(unittest.TestCase):
    """`stack_check.py --identities` against a fake Kratos admin API."""

    ORDINARY = {"traits": {"email": "user@example.com"}}
    RESERVED = {"traits": {"email": "Probe@Registration-Canary.invalid"}}
    BOTH = ([], ["--partial"])

    def check(self, flags, *pages):
        """Runs the command; `pages` are bodies (or an exception), each linking to the next."""
        urls = []

        def urlopen(url, timeout):
            urls.append(url)
            body = pages[len(urls) - 1]
            if isinstance(body, Exception):
                raise body
            response = io.BytesIO(body if isinstance(body, bytes) else json.dumps(body).encode())
            response.headers = email.message.Message()
            if len(urls) < len(pages):
                response.headers["Link"] = (
                    f'</admin/identities?page_token=t{len(urls)}>; rel="next"')
            return response

        out = io.StringIO()
        with mock.patch.object(stack_check, "urlopen", urlopen), contextlib.redirect_stdout(out):
            stack_check.main(["--identities", *flags])
        self.assertEqual(len(urls), len(pages))
        return out.getvalue()

    def test_only_a_partial_run_may_list_no_identity(self):
        with self.assertRaisesRegex(SystemExit, "no identity listed"):
            self.check([], [])
        self.assertIn("listed=0 reserved=0", self.check(["--partial"], []))
        for flags in self.BOTH:
            self.assertIn("listed=2 reserved=0",
                          self.check(flags, [self.ORDINARY], [self.ORDINARY]))

    def test_a_reserved_identity_on_a_later_page_fails(self):
        for flags in self.BOTH:
            with self.assertRaisesRegex(SystemExit, "reserved canary identities=1"):
                self.check(flags, [self.ORDINARY], [self.RESERVED])

    def test_a_failed_or_malformed_listing_fails(self):
        failures = (
            ({}, SystemExit),
            ("", SystemExit),
            ({"error": {"code": 500}}, SystemExit),
            (None, SystemExit),
            (b"not json", ValueError),
            ([{}], KeyError),
            (HTTPError("url", 503, "unavailable", None, None), HTTPError),
        )
        for flags in self.BOTH:
            for body, error in failures:
                with self.subTest(flags=flags, body=body):
                    with self.assertRaises(error):
                        self.check(flags, body)
                    with self.assertRaises(error):
                        self.check(flags, [self.ORDINARY], body)


class ExpectedListTests(unittest.TestCase):
    """The lists of the two private runs of the key lifecycle stay part of the expected sets."""

    def setUp(self):
        self.suites = json.loads((ROOT / "e2e/expected-tests.json").read_text())

    def required(self, name):
        lines = (ROOT / "e2e" / name).read_text().splitlines()
        return [line.split()[3] for line in lines if line and not line.startswith("#")]

    def test_private_runs_match_their_suites(self):
        self.assertEqual(sorted(self.required("key-rotation-required.txt")),
                         sorted(self.suites["ap-key-rotation"]["ids"]))
        self.assertEqual(self.required("key-relay-required.txt"),
                         self.suites["post-relay-conformance"]["ids"])
        self.assertEqual(self.suites["post-relay"]["elsewhere"],
                         self.suites["post-relay-conformance"]["ids"])


if __name__ == "__main__":
    unittest.main()
