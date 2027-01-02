import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import ci_graph  # noqa: E402

REPO = Path(__file__).resolve().parents[3]
CHECK = "ShuttlePub/workflows/.github/workflows/check.yml"
SETTINGS = {
    "pr_limit": 10, "target": 5, "enforce": False, "matrix": {},
    "external": {CHECK: {"jobs": [
        {"id": "read"}, {"id": "check", "needs": ["read"], "count_from_input": "workspace"}]}},
}
PULL_REQUEST = {"pull_request": {"branches": ["main"]}}


def analyze(jobs, on=PULL_REQUEST, settings=SETTINGS, **others):
    return ci_graph.analyze({"w.yml": {"on": on, "jobs": jobs}, **others}, settings)


def counts(result, event="pull_request"):
    values = result["events"][event]
    return values["jobs"], values["concurrency"]


class GraphTest(unittest.TestCase):
    def test_needs_order_jobs_also_transitively(self):
        jobs = {"a": {}, "b": {"needs": "a"}, "c": {"needs": ["a"]}, "d": {"needs": "b"}}
        self.assertEqual(counts(analyze(jobs)), (4, 2))
        # counting level by level would give 2 here; the largest unordered set is {b, c, d}
        jobs = {"a": {}, "b": {"needs": "a"}, "c": {"needs": "a"}, "d": {}, "e": {"needs": ["b", "c", "d"]}}
        self.assertEqual(counts(analyze(jobs)), (5, 3))
        # the ends of a chain are ordered, also when the job between them does not run
        jobs = {"a": {}, "b": {"needs": "a"}, "c": {"needs": "b"}}
        self.assertEqual(counts(analyze(jobs)), (3, 1))
        jobs["b"]["if"] = "github.event_name != 'pull_request'"
        self.assertEqual(counts(analyze(jobs)), (2, 1))

    def test_jobs_of_different_workflows_are_not_ordered(self):
        other = {"on": PULL_REQUEST, "jobs": {"a": {}}}
        self.assertEqual(counts(analyze({"a": {}}, **{"x.yml": other})), (2, 2))

    def test_matrices(self):
        matrix = {"os": ["a", "b"], "shard": [1, 2, 3], "exclude": [{"os": "a", "shard": 1}],
                  "include": [{"os": "a", "extra": True}, {"os": "c", "shard": 1}]}
        self.assertEqual(counts(analyze({"m": {"strategy": {"matrix": matrix}}})), (6, 6))
        self.assertEqual(counts(analyze({"m": {"strategy": {"matrix": {"include": [{"n": 1}, {"n": 2}]}}}})), (2, 2))
        limited = {"m": {"strategy": {"matrix": {"shard": [1, 2, 3, 4]}, "max-parallel": 2}}, "z": {"needs": "m"}}
        self.assertEqual(counts(analyze(limited)), (5, 2))

    def test_an_expression_matrix_is_unknown_unless_its_count_is_set(self):
        jobs = {"m": {"strategy": {"matrix": "${{ fromJSON(needs.a.outputs.m) }}"}}}
        self.assertEqual(analyze(jobs)["unknown"], ["w.yml: job m has a matrix that is not literal"])
        jobs = {"m": {"strategy": {"matrix": {"shard": "${{ fromJSON(inputs.x) }}"}}}}
        self.assertEqual(len(analyze(jobs)["unknown"]), 1)
        result = analyze(jobs, settings={**SETTINGS, "matrix": {"w.yml:m": 3}})
        self.assertEqual((result["unknown"], counts(result)), ([], (3, 3)))

    def test_a_reusable_workflow_is_expanded_between_its_callers_needs_and_dependents(self):
        jobs = {"pre": {}, "call": {"uses": f"{CHECK}@abc", "needs": "pre", "with": {"workspace": '["a","b","c"]'}},
                "post": {"needs": "call"}}
        result = analyze(jobs)
        self.assertEqual((result["unknown"], counts(result)), ([], (6, 3)))
        self.assertEqual(result["events"]["pull_request"]["largest_set"], {"w.yml:call/check": 3})

    def test_a_local_reusable_workflow_is_expanded(self):
        called = {"on": "workflow_call", "jobs": {"a": {}, "b": {}}}
        result = analyze({"call": {"uses": "./.github/workflows/c.yml"}}, **{"c.yml": called})
        self.assertEqual((result["unknown"], counts(result)), ([], (2, 2)))

    def test_unknown_reusable_workflows(self):
        self.assertEqual(analyze({"call": {"uses": "o/r/.github/workflows/x.yml@abc"}})["unknown"],
                         ["w.yml: job call calls o/r/.github/workflows/x.yml@abc"])
        self.assertEqual(len(analyze({"call": {"uses": f"{CHECK}@abc", "with": {"workspace": "${{ vars.w }}"}}})
                             ["unknown"]), 1)

    def test_only_the_event_name_of_a_job_condition_is_decided(self):
        jobs = {"never_on_pr": {"if": "github.event_name != 'pull_request'"},
                "unknown_ref": {"if": "github.ref == 'refs/heads/x'"},
                "half": {"if": "${{ github.event_name == 'pull_request' && github.actor == 'x' }}"},
                "status": {"if": "failure() || contains(github.event_name, 'x')"}}
        on = {**PULL_REQUEST, "push": {"branches": ["main"]}}
        result = analyze(jobs, on=on)
        self.assertEqual(counts(result), (3, 3))
        self.assertEqual(counts(result, "push"), (3, 3))
        self.assertNotIn("w.yml:half", result["events"]["push"]["largest_set"])

    def test_events_and_branch_filters(self):
        cases = [
            ("push", {"push": {"tags": ["v*"]}}, 0),
            ("push", {"push": {"branches": ["release/*"]}}, 0),
            ("push", {"push": {"branches": ["**", "!main"]}}, 0),
            ("push", {"push": {"paths": ["x"]}}, 1),
            ("push", ["push", "workflow_dispatch"], 1),
            ("pull_request", "pull_request", 1),
            ("pull_request", {"pull_request": {"branches-ignore": ["main"]}}, 0),
            ("schedule", {"schedule": [{"cron": "0 0 * * *"}]}, 1),
        ]
        for event, on, jobs in cases:
            with self.subTest(on=on):
                self.assertEqual(counts(analyze({"a": {}}, on=on), event)[0], jobs)

    def test_manual_and_follow_up_triggers_are_listed_not_counted(self):
        result = analyze({"a": {}}, on={"workflow_dispatch": None, "workflow_run": {"workflows": ["x"]}})
        self.assertEqual(result["not_counted"], ["w.yml (workflow_dispatch)", "w.yml (workflow_run)"])
        self.assertEqual({values["jobs"] for values in result["events"].values()}, {0})


class EnforceTest(unittest.TestCase):
    """The exit code in both modes; unit 1b only flips `enforce`."""

    def exit_code(self, jobs, enforce, on=PULL_REQUEST):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / ".github/workflows").mkdir(parents=True)
            # JSON is YAML, so this is a workflow file.
            (root / ".github/workflows/w.yml").write_text(json.dumps({"on": on, "jobs": jobs}))
            config = root / "concurrency.toml"
            config.write_text(f"pr_limit = 2\ntarget = 1\nenforce = {str(enforce).lower()}\n")
            with contextlib.redirect_stdout(io.StringIO()):
                return ci_graph.main(["--root", str(root), "--config", str(config)])

    def test_modes(self):
        within, over = {"a": {}, "b": {}}, {"a": {}, "b": {}, "c": {}}
        unknown = {"a": {"uses": "o/r/.github/workflows/x.yml@abc"}}
        self.assertEqual([self.exit_code(jobs, False) for jobs in (within, over, unknown)], [0, 0, 0])
        self.assertEqual([self.exit_code(jobs, True) for jobs in (within, over, unknown)], [0, 1, 1])

    def test_main_and_nightly_have_no_limit(self):
        over = {"a": {}, "b": {}, "c": {}}
        self.assertEqual(self.exit_code(over, True, on={"push": {"branches": ["main"]}}), 0)


class RepositoryWorkflowsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.workflows = ci_graph.load_workflows(REPO)

    def test_every_workflow_can_be_counted(self):
        settings = ci_graph.load_settings(ci_graph.CONFIG)
        self.assertEqual(ci_graph.analyze(self.workflows, settings)["unknown"], [])

    def test_every_workflow_of_main_and_nightly_records_its_failures(self):
        recorded = ci_graph.triggers(self.workflows["ci-failure-record.yml"])["workflow_run"]["workflows"]
        for file, workflow in self.workflows.items():
            declared = ci_graph.triggers(workflow)
            if any(event in declared and ci_graph.starts_on_main(event, declared[event])
                   for event in ("push", "schedule")):
                with self.subTest(file=file):
                    self.assertIn(workflow.get("name"), recorded)


if __name__ == "__main__":
    unittest.main()
