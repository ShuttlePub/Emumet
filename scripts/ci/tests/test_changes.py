import itertools
import json
import os
import re
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import changes  # noqa: E402
import ci_graph  # noqa: E402

REPO = Path(__file__).resolve().parents[3]
SCRIPT = REPO / "scripts/ci/changes.py"
RULES = changes.load(changes.RULES)
ALL = set(RULES.suites)
KEYS = {"key_ops", "key_rotation", "key_5b"}
NONE = set()
# Suites of expected-tests.json that may be without a rule.
WITHOUT_RULE = set()

# One changed file -> the suites it starts.
TABLE = [
    (NONE, [
        "docs/testing-policy.md", ".github/workflows/lint-and-test.yml", "scripts/ci/ci_graph.py",
        "tools/check_no_kratos_password.py", "tools/test_registration_kratos.py", "tools/test_suite_runner.py",
        "server/tests/post_relay_capacity.rs", "server/tests/key_ops_operational.rs", "driver/tests/aws_rsa.rs",
        "e2e/registration-guard/test_runner.py", "e2e/registration-guard/evidence/manifest.json",
        "docs/contracts/link-consent-api/examples/E1.json", "docs/contracts/post-relay-v1-fixtures/x.json",
        "docs/日本語.md",
    ]),
    (ALL, [
        "Cargo.lock", "Cargo.toml", "server/Cargo.toml", "rust-toolchain.toml", "scripts/ci/paths.toml",
        "scripts/ci/changes.py", "kernel/src/entity/account.rs", "migrations/x.sql", "ory/kratos/kratos.yml",
        "docker-entrypoint-initdb.d/x.sql", "compose.yml", "compose.ap-e2e.yml", "server/tests/support.rs",
        "server/tests/support/barrier.rs", "server/tests/support/mail_code.rs", "e2e/suite_runner.py",
        "e2e/stack_check.py", "e2e/expected-tests.json",
        # required tests that live in the Rust sources
        "application/src/service/account/create.rs", "application/src/service/profile.rs",
        "application/src/service/profile_relationship/relationship.rs", "server/src/main.rs",
        "driver/src/database/postgres.rs", "server/src/cutover_tests.rs", "server/src/route/tests.rs",
        "application/src/key_ops/tests/support.rs", "application/src/service/auth_settings/tests.rs",
        "server/src/route/auth_settings_tests.rs", "server/src/auth_mail/settings_hook_tests.rs",
        "driver/src/kratos_admin/tests.rs", "server/src/registration_guard/kratos_e2e.rs",
        "server/src/registration_guard/kratos_e2e/harness.rs", "driver/src/kratos_admin.rs",
        "server/src/route/activitypub/profile_inbox.rs", "server/src/route/activitypub/profile_inbox_tests.rs",
        # SS-6a
        "server/src/auth_mail/settings_hook.rs", "server/src/route/auth_settings.rs",
        "application/src/service/auth_settings.rs", "ory/kratos/settings-hook-passkey.jsonnet",
        "ory/kratos/settings-hook-totp.jsonnet",
    ]),
    ({"d15"}, [
        "e2e/registration-enforcement/run.sh", "e2e/registration-enforcement/prepare.py",
        "e2e/registration-enforcement/compose.yml", "tools/render_registration_kratos.py",
    ]),
    ({"post_relay", "key_5b"}, [
        "docs/contracts/post-relay-v1.schema.json", "e2e/post-relay/run.sh", "e2e/post-relay/alerts.sql",
        "e2e/post-relay/alerts-sustain.sh", "e2e/post-relay/refusal-alert.sh",
        "e2e/post-relay/capacity-supplier.sh", "e2e/post-relay/compose.yml", "e2e/post-relay/テスト.sh",
        "e2e/post-relay/kratos.yml", "e2e/post-relay/kratos.web.yml", "e2e/post-relay/hydra.yml",
        "Dockerfile", ".dockerignore", "server/tests/e2e_post_relay/key_conformance.rs",
    ]),
    ({"ap", "key_rotation"}, [
        "server/tests/e2e_ap_mock.rs", "server/tests/e2e_basic_flow.rs", "server/tests/e2e_ap_iceshrimp.rs",
        "server/tests/e2e_ap_mastodon.rs", "e2e/run-ap-e2e.sh", "e2e/certs/nginx.conf", "e2e/mastodon/x",
        "e2e/iceshrimp/x",
    ]),
    ({"key_ops"}, [
        "server/tests/key_ops_required.txt", "server/tests/key_ops_proof.rs",
        "server/tests/key_ops_multiprocess.rs", "driver/tests/rsa3072_k8.rs",
    ]),
    ({"key_ops", "key_rotation"}, ["server/tests/e2e_ap_key_rotation.rs"]),
    (KEYS, ["e2e/key-evidence-summary.sh", ".github/workflows/key-lifecycle.yml"]),
    ({"key_rotation"}, ["e2e/key-rotation-required.txt"]),
    ({"key_5b"}, ["e2e/key-relay-required.txt"]),
    ({"post_relay", "ap", "d15", "key_rotation", "key_5b"}, [".github/workflows/e2e.yml"]),
]


class DerivationTableTest(unittest.TestCase):
    def test_each_changed_file_starts_its_suites(self):
        for suites, paths in TABLE:
            for path in paths:
                with self.subTest(path=path):
                    self.assertEqual(RULES.decide([path])[0], suites)

    def test_suites_of_several_files_add_up(self):
        selected, reason, matched = RULES.decide(["e2e/run-ap-e2e.sh", "docs/a.md", "e2e/post-relay/run.sh"])
        self.assertEqual((selected, reason), ({"ap", "post_relay", "key_rotation", "key_5b"}, "paths"))
        self.assertEqual(matched, {**{name: [] for name in ALL},
                                   "ap": ["e2e/run-ap-e2e.sh"], "post_relay": ["e2e/post-relay/run.sh"]})


class PatternTest(unittest.TestCase):
    def test_patterns(self):
        cases = [
            ("dir/", ["dir/a", "dir/a/b"], ["dir", "dirx/a", "x/dir/a"]),
            ("a/x*", ["a/x", "a/x.rs", "a/x/y.rs", "a/xy"], ["a/b/x", "b/a/x"]),
            ("**/Cargo.toml", ["Cargo.toml", "a/b/Cargo.toml"], ["Cargo.toml.bak", "aCargo.toml"]),
            ("compose.*.yml", ["compose.a.yml"], ["compose.yml", "compose./a.yml"]),
            ("a.b", ["a.b", "a.b/c"], ["axb", "a.bc"]),
        ]
        for pattern, matching, other in cases:
            compiled = changes.compile_pattern(pattern)
            for path in matching:
                self.assertTrue(compiled.fullmatch(path), (pattern, path))
            for path in other:
                self.assertFalse(compiled.fullmatch(path), (pattern, path))

    def test_follows_is_closed_over_the_suites_it_names(self):
        rules = changes.Rules({"version": 1, "all": {"paths": []}, "shared": {"paths": []}, "suite": {
            "a": {"paths": ["a"]}, "b": {"paths": ["b"], "follows": ["a"]}, "c": {"paths": [], "follows": ["b"]}}})
        self.assertEqual(rules.decide(["a"])[0], {"a", "b", "c"})
        self.assertEqual(rules.decide(["b"])[0], {"b", "c"})
        self.assertEqual(rules.decide(["x"])[0], NONE)


# Where the required tests live (their lists are read at test time, no count is fixed).

MODULE = re.compile(r"((?:#\[[^\]]*\]\s*)*)(?:pub(?:\(crate\))?\s+)?\bmod\s+(\w+)\s*;")
PATH_ATTRIBUTE = re.compile(r'#\[path\s*=\s*"([^"]*)"\]')
COMMENT = re.compile(r"//[^\n]*|/\*.*?\*/", re.DOTALL)


def child_modules(root, file, owns_directory):
    """The files of the `mod x;` declarations of one file, each with whether it owns its directory."""
    path = Path(file)
    base = path.parent if owns_directory else path.parent / path.stem
    for attributes, name in MODULE.findall(COMMENT.sub("", (root / file).read_text(encoding="utf-8"))):
        attribute = PATH_ATTRIBUTE.search(attributes)
        if attribute:
            yield os.path.normpath(path.parent / attribute.group(1)), True
        elif (root / base / f"{name}.rs").is_file():
            yield str(base / f"{name}.rs"), False
        elif (root / base / name / "mod.rs").is_file():
            yield str(base / name / "mod.rs"), True
        else:
            raise AssertionError(f"{file}: cannot resolve mod {name}")


def module_files(root, target_root, depth=2):
    """A test target's root and the module files up to `depth` declarations below it."""
    seen, level = [target_root], [(target_root, True)]
    for _ in range(depth):
        level = [child for file, owns in level for child in child_modules(root, file, owns)]
        seen += [file for file, _ in level]
    return seen


def required_tests(root):
    """(list, suite of expected-tests.json or None, package, target) of every required test."""
    suites = json.loads((root / "e2e/expected-tests.json").read_text(encoding="utf-8"))
    for name, suite in suites.items():
        (kind, value), = suite["target"].items()
        yield "e2e/expected-tests.json", name, suite["package"], f"{kind}:{value}"
    for file in [root / "server/tests/key_ops_required.txt", *sorted(root.glob("e2e/key-*-required.txt"))]:
        for line in file.read_text(encoding="utf-8").splitlines():
            if line.strip() and not line.startswith("#"):
                package, target = line.split()[:2]
                yield str(file.relative_to(root)), None, package, target


def uncovered(rules, root=REPO):
    """(suite, file) for every file holding required tests whose change would not start the suite;
    the suite is "all" for tests in the sources, which have to start every suite."""
    missing = set()
    for listed_in, expected, package, target in required_tests(root):
        suites = [name for name, suite in rules.suites.items()
                  if expected in suite.get("expected", []) or listed_in in suite.get("required", [])]
        kind, _, name = target.partition(":")
        if kind in ("lib", "bin"):
            file = f"{package}/src/{'lib' if kind == 'lib' else 'main'}.rs"
            if rules.decide([file])[0] != set(rules.suites):
                missing.add(("all", file))
            continue
        target_root = f"{package}/tests/{name}.rs"
        if not (root / target_root).is_file():
            target_root = f"{package}/tests/{name}/main.rs"
        for suite in suites:
            missing |= {(suite, file) for file in module_files(root, target_root)
                        if suite not in rules.decide([file])[0]}
    return missing


class RequiredLocationsTest(unittest.TestCase):
    def test_required_locations(self):
        self.assertEqual(uncovered(RULES), set())

    def test_every_expected_suite_has_a_rule(self):
        expected = set(json.loads((REPO / "e2e/expected-tests.json").read_text(encoding="utf-8")))
        ruled = {name for suite in RULES.suites.values() for name in suite.get("expected", [])}
        self.assertEqual(ruled - expected, set(), "a rule names a suite that does not exist")
        self.assertLessEqual(expected - ruled, WITHOUT_RULE)

    def test_a_support_module_two_levels_below_a_target_is_checked(self):
        data = tomllib.loads(changes.RULES.read_text(encoding="utf-8"))
        data["shared"]["paths"].remove("server/tests/support/")
        self.assertIn(("ap", "server/tests/support/ap_peer.rs"), uncovered(changes.Rules(data)))


class RepositoryTest(unittest.TestCase):
    """changes.py as the workflow runs it, on a real checkout of a merge commit."""

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.repo = self.root / "repo"
        self.repo.mkdir()
        self.env = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1",
                    "GIT_AUTHOR_NAME": "a", "GIT_AUTHOR_EMAIL": "a@example.com",
                    "GIT_COMMITTER_NAME": "a", "GIT_COMMITTER_EMAIL": "a@example.com",
                    "GITHUB_EVENT_NAME": "pull_request"}
        self.env.pop("GITHUB_STEP_SUMMARY", None)
        self.git("init", "-q", "-b", "main")
        self.write("e2e/post-relay/a.sh", "moved\n" * 20)
        self.commit("base")

    def git(self, *arguments):
        subprocess.run(["git", *arguments], cwd=self.repo, env=self.env, check=True, capture_output=True)

    def write(self, path, content="x\n"):
        file = os.path.join(os.fsencode(self.repo), os.fsencode(path))
        os.makedirs(os.path.dirname(file), exist_ok=True)
        with open(file, "w", encoding="utf-8") as stream:
            stream.write(content)

    def commit(self, message):
        self.git("add", "-A")
        self.git("commit", "-q", "--allow-empty", "-m", message)

    def merge(self, change):
        self.git("switch", "-q", "-c", "branch")
        change()
        self.commit("change")
        self.git("switch", "-q", "main")
        self.git("merge", "-q", "--no-ff", "-m", "merge", "branch")

    def run_script(self, *arguments, env=None):
        output = self.root / "output"
        output.unlink(missing_ok=True)
        result = subprocess.run([sys.executable, str(SCRIPT), *arguments], cwd=self.repo, capture_output=True,
                                env={**self.env, "GITHUB_OUTPUT": str(output), **(env or {})})
        return result, output.read_bytes().decode("utf-8") if output.exists() else ""

    def outputs(self, *arguments, env=None):
        result, text = self.run_script(*arguments, env=env)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("\r", text)
        lines = text.removesuffix("\n").split("\n")
        self.assertEqual([line.split("=", 1)[0] for line in lines],
                         [*RULES.suites, "suites", "reason", "decided"])
        return dict(line.split("=", 1) for line in lines)

    def assert_starts(self, outputs, suites, reason):
        self.assertEqual({name for name in ALL if outputs[name] == "true"}, suites)
        self.assertEqual(set(json.loads(outputs["suites"])), suites)
        self.assertEqual((outputs["reason"], outputs["decided"]), (reason, "true"))

    def test_non_ascii_names(self):
        self.merge(lambda: self.write("docs/日本語.md"))
        self.assert_starts(self.outputs(), NONE, "paths")

    def test_non_ascii_name_of_a_suite(self):
        self.merge(lambda: self.write("e2e/post-relay/テスト.sh"))
        self.assert_starts(self.outputs(), {"post_relay", "key_5b"}, "paths")

    def test_a_rename_counts_the_old_path(self):
        def rename():
            (self.repo / "docs").mkdir()
            self.git("mv", "e2e/post-relay/a.sh", "docs/a.sh")

        self.merge(rename)
        self.assert_starts(self.outputs(), {"post_relay", "key_5b"}, "paths")

    def test_line_breaks_in_a_path_stay_inside_one_output_line(self):
        for name, escaped in (("a\nb.rs", "a\\nb.rs"), ("a\rdecided=false", "a\\rdecided=false")):
            with self.subTest(name=name):
                self.setUp()
                self.merge(lambda: self.write(f"kernel/src/{name}"))
                result, _ = self.run_script()
                self.assert_starts(self.outputs(), ALL, f"all:kernel/src/{escaped}")
                for line in result.stdout.decode().split("\n"):
                    self.assertFalse(line.startswith(("b.rs", "::")), line)

    def test_a_head_that_is_not_a_merge_starts_everything(self):
        self.write("docs/a.md")
        self.commit("one parent")
        self.assert_starts(self.outputs(), ALL, "undetermined:not-a-merge-commit")

    def test_a_git_failure_starts_everything(self):
        outputs = self.outputs(env={"GIT_DIR": str(self.root / "no-repository")})
        self.assert_starts(outputs, ALL, "undetermined:git-failed")

    def test_a_path_that_is_not_utf8_starts_everything(self):
        self.merge(lambda: self.write(os.fsdecode(b"docs/\xff.md")))
        self.assert_starts(self.outputs(), ALL, "undetermined:non-utf8-path")

    def test_no_changed_file_starts_everything(self):
        self.merge(lambda: None)
        self.assert_starts(self.outputs(), ALL, "undetermined:no-changed-files")

    def test_other_events_start_everything(self):
        self.merge(lambda: self.write("docs/a.md"))
        for event in ("push", "schedule", "workflow_dispatch"):
            self.assert_starts(self.outputs(env={"GITHUB_EVENT_NAME": event}), ALL, "non-pr-event")

    def test_files_from(self):
        listed = self.root / "files"
        listed.write_bytes(b"e2e/run-ap-e2e.sh\0docs/a.md\0")
        self.assert_starts(self.outputs("--files-from", str(listed)), {"ap", "key_rotation"}, "paths")

    def test_unreadable_rules_decide_nothing(self):
        self.merge(lambda: self.write("docs/a.md"))
        result, output = self.run_script("--rules", str(self.root / "missing.toml"))
        self.assertEqual((result.returncode, output), (1, ""))

    def test_the_summary_names_the_matched_files(self):
        summary = self.root / "summary"
        self.merge(lambda: self.write("e2e/post-relay/b.sh"))
        self.outputs(env={"GITHUB_STEP_SUMMARY": str(summary)})
        text = summary.read_text(encoding="utf-8")
        self.assertIn("- post_relay: start (1 matching files)\n  - e2e/post-relay/b.sh\n", text)
        self.assertIn("- ap: skip (0 matching files)", text)


class WorkflowConditionTest(unittest.TestCase):
    CONDITION = ("${{ !cancelled() && (github.event_name != 'pull_request' || needs.changes.result != 'success' "
                 "|| needs.changes.outputs.decided != 'true' || needs.changes.outputs.%s != 'false') }}")

    def test_only_a_successful_decision_skips_a_suite_of_a_pull_request(self):
        combinations = itertools.product(
            ("pull_request", "push", "schedule", "workflow_dispatch"),
            ("success", "failure", "cancelled", "skipped"), ("true", ""), ("true", "false", ""))
        for event, result, decided, suite in combinations:
            context = {"github.event_name": event, "needs.changes.result": result,
                       "needs.changes.outputs.decided": decided, "needs.changes.outputs.ap": suite}
            value = ci_graph.evaluate(self.CONDITION % "ap", context, {"cancelled": False})
            skipped = (event, result, decided, suite) == ("pull_request", "success", "true", "false")
            with self.subTest(context=context):
                self.assertIs(value, not skipped)
        self.assertIs(ci_graph.evaluate(self.CONDITION % "ap", {}, {"cancelled": True}), False)

    def test_each_gated_job_uses_that_condition(self):
        workflows = ci_graph.load_workflows(REPO)
        gated = set()
        for suite, rule in RULES.suites.items():
            self.assertTrue(rule.get("jobs"), f"{suite} gates no job")
            for entry in rule["jobs"]:
                gated.add(entry)
                with self.subTest(suite=suite, job=entry):
                    workflow, job = entry.split(":")
                    jobs = workflows[workflow]["jobs"]
                    self.assertEqual(jobs[job]["needs"], "changes")
                    self.assertEqual(" ".join(jobs[job]["if"].split()), self.CONDITION % suite)
                    for name in (suite, "decided"):
                        self.assertEqual(jobs["changes"]["outputs"].get(name),
                                         "${{ steps.changes.outputs.%s }}" % name)
        for job in workflows["key-lifecycle.yml"]["jobs"]:
            if job != "changes":
                self.assertIn(f"key-lifecycle.yml:{job}", gated)


if __name__ == "__main__":
    unittest.main()
