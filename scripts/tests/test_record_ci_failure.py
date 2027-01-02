"""record-ci-failure.py against an in-memory GitHub that notes every request."""

import contextlib
import io
import json
import pathlib
import sys
import tempfile
import threading
import unittest
import urllib.parse
from unittest import mock

from loader import load

rec = load("record-ci-failure.py", "record_ci_failure")

REPO = "ShuttlePub/Emumet"
API = f"https://api.github.com/repos/{REPO}/"
WEB = f"https://github.com/{REPO}/actions/runs/"
TITLE = "CI 失敗（main・nightly）: Rust"
AMBIGUOUS = "取消（timeout か手動か不明）"
FIXTURE = pathlib.Path(__file__).resolve().parent / "fixtures" / "run-53087266167.json"
T0 = "2027-01-01T00:00:00Z"


def make_run(run_id=1, name="Rust", event="push", head_branch="main", conclusion="failure"):
    return {"id": run_id, "name": name, "event": event, "head_branch": head_branch, "conclusion": conclusion,
            "html_url": f"{WEB}{run_id}"}


def make_job(name="check", conclusion="failure", job_id=10, started_at=T0, completed_at=T0):
    return {"name": name, "conclusion": conclusion, "started_at": started_at, "completed_at": completed_at,
            "html_url": f"{WEB}1/job/{job_id}"}


def body_of(run_id, attempt=1, *jobs):
    links = [f"[run]({WEB}{run_id}/attempts/{attempt})"] + [f"[{job['name']}]({job['html_url']})" for job in jobs]
    return "URL: " + " / ".join(links) + "\n試験名: 未記入\n推定の原因: 未記入\n修正 PR: 未記入"


class FakeGitHub:
    def __init__(self):
        self.attempts = {}
        self.issues = {}
        self.requests = []
        self.failures = {}  # method -> HTTP status
        self.lock = threading.Lock()

    def add_run(self, run, jobs, attempt=1):
        self.attempts[(run["id"], attempt)] = (run, list(jobs))
        return self

    def add_issue(self, title, number, pull_request=False):
        self.issues[number] = {"title": title, "body": "", "state": "open", "comments": [], "created_by": "someone",
                               "closed_by": None, "pull_request": pull_request}

    def transport(self, actor="record"):
        def call(method, url, headers, body):
            with self.lock:
                return self._serve(actor, method, url, None if body is None else json.loads(body))
        return call

    def _serve(self, actor, method, url, payload):
        self.requests.append((method, url))
        if method in self.failures:
            return self.failures[method], b""
        assert url.startswith(API), url
        parsed = urllib.parse.urlsplit(url[len(API):])
        parts = parsed.path.split("/")
        query = dict(urllib.parse.parse_qsl(parsed.query))
        start = (int(query.get("page", 1)) - 1) * int(query.get("per_page", 30))
        stop = start + int(query.get("per_page", 30))
        status = 200
        if method == "GET" and parts[:2] == ["actions", "runs"] and parts[3] == "attempts" and len(parts) in (5, 6):
            key = (int(parts[2]), int(parts[4]))
            if key not in self.attempts:
                return 404, b""
            run, jobs = self.attempts[key]
            if len(parts) == 5:
                answer = run
            else:
                assert parts[5] == "jobs", url
                answer = {"total_count": len(jobs), "jobs": jobs[start:stop]}
        elif method == "GET" and parts == ["issues"]:
            assert query["state"] == "open", url
            answer = [{"number": number, "title": issue["title"],
                       **({"pull_request": {}} if issue["pull_request"] else {})}
                      for number, issue in sorted(self.issues.items()) if issue["state"] == "open"][start:stop]
        elif method == "POST" and parts == ["issues"]:
            number = max(self.issues, default=0) + 1
            self.add_issue(payload["title"], number)
            self.issues[number].update(body=payload["body"], created_by=actor)
            status, answer = 201, {"number": number}
        elif method == "POST" and len(parts) == 3 and parts[0] == "issues" and parts[2] == "comments":
            self.issues[int(parts[1])]["comments"].append(payload["body"])
            status, answer = 201, {}
        elif method == "PATCH" and len(parts) == 2 and parts[0] == "issues":
            assert payload == {"state": "closed", "state_reason": "not_planned"}, payload
            self.issues[int(parts[1])].update(state="closed", closed_by=actor)
            answer = {}
        else:
            raise AssertionError(f"forbidden request: {method} {url}")
        return status, json.dumps(answer).encode()

    def writes(self):
        return [(method, url) for method, url in self.requests if method != "GET"]

    def open_issues(self):
        return [issue for issue in self.issues.values() if issue["state"] == "open" and not issue["pull_request"]]


class Case(unittest.TestCase):
    def setUp(self):
        self.dir = pathlib.Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(contextlib.redirect_stdout(io.StringIO()))
        self.github = FakeGitHub()

    def main(self, argv, event=None, transport=None, actor="record"):
        summary = self.dir / f"summary-{actor}"
        summary.write_text("", encoding="utf-8")
        env = {"GITHUB_STEP_SUMMARY": str(summary), "GITHUB_TOKEN": "t", "GITHUB_REPOSITORY": REPO}
        if event is not None:
            path = self.dir / f"event-{actor}.json"
            path.write_text(json.dumps(event), encoding="utf-8")
            env["GITHUB_EVENT_PATH"] = str(path)
        status = rec.main(argv, env, transport or self.github.transport(actor))
        return status, summary.read_text(encoding="utf-8").splitlines()

    def record(self, run_id=1, attempt=1, transport=None, actor="record"):
        event = {"workflow_run": {"id": run_id, "run_attempt": attempt}, "repository": {"default_branch": "main"}}
        return self.main(["--mode", "record"], event, transport, actor)

    def dry_run(self, run_id=1, attempt=1):
        return self.main(["--mode", "dry-run", "--run-id", str(run_id), "--attempt", str(attempt)])

    def assert_one_new_issue(self, body):
        self.assertEqual([(i["title"], i["body"], i["comments"]) for i in self.open_issues()], [(TITLE, body, [])])

    def open_issues(self):
        return self.github.open_issues()


class NotRecordedTest(Case):
    def assert_nothing_written(self, run, jobs, reason):
        self.github.add_run(run, jobs)
        status, summary = self.record()
        self.assertEqual((status, summary), (0, [f"記録しない: {reason}"]))
        self.assertEqual(self.github.writes(), [])

    def test_pull_request_run(self):
        real = json.loads(FIXTURE.read_text(encoding="utf-8"))
        self.github.add_run(real["run"], real["jobs"])
        status, summary = self.record(real["run"]["id"])
        self.assertEqual((status, summary), (0, ["記録しない: event=pull_request"]))
        self.assertEqual(self.github.writes(), [])

    def test_pull_request_from_a_branch_named_main(self):
        self.assert_nothing_written(make_run(event="pull_request"), [make_job()], "event=pull_request")

    def test_workflow_dispatch_run(self):
        self.assert_nothing_written(make_run(event="workflow_dispatch"), [make_job()], "event=workflow_dispatch")

    def test_push_to_another_branch(self):
        self.assert_nothing_written(make_run(head_branch="feat/x"), [make_job()], "head_branch=feat/x")

    def test_success(self):
        self.assert_nothing_written(make_run(conclusion="success"), [make_job(conclusion="success")],
                                    "conclusion=success")

    def test_replaced_run_without_jobs(self):
        self.assert_nothing_written(make_run(conclusion="cancelled"), [], "置き換え（開始した job がない）")

    def test_replaced_run_whose_jobs_never_started(self):
        job = make_job(conclusion="cancelled", started_at=None)
        self.assert_nothing_written(make_run(conclusion="cancelled"), [job], "置き換え（開始した job がない）")


class RecordedTest(Case):
    def assert_recorded(self, run, jobs, *linked):
        self.github.add_run(run, jobs)
        status, _ = self.record()
        self.assertEqual(status, 0)
        self.assert_one_new_issue(body_of(1, 1, *linked))

    def test_failure_links_only_the_failed_jobs(self):
        failed = make_job("check / test", job_id=11)
        self.assert_recorded(make_run(), [make_job("fmt", "success"), failed], failed)

    def test_scheduled_run(self):
        self.assert_recorded(make_run(event="schedule"), [make_job()], make_job())

    def test_timed_out_run(self):
        job = make_job(conclusion="timed_out")
        self.assert_recorded(make_run(conclusion="timed_out"), [job], job)

    def test_startup_failure_without_jobs(self):
        self.assert_recorded(make_run(conclusion="startup_failure"), [])

    def test_cancelled_run_with_a_timed_out_job(self):
        job = make_job(conclusion="timed_out")
        self.assert_recorded(make_run(conclusion="cancelled"), [job, make_job("other", "cancelled", 11)], job)

    def test_cancelled_run_with_a_failed_job(self):
        job = make_job()
        self.assert_recorded(make_run(conclusion="cancelled"), [make_job("other", "cancelled", 11), job], job)

    def test_job_name_cannot_break_the_link(self):
        self.github.add_run(make_run(), [make_job("a] [b\nc")])
        self.record()
        self.assertIn(f"[a\\] \\[b c]({WEB}1/job/10)", self.open_issues()[0]["body"])
        self.assertEqual(len(self.open_issues()[0]["body"].splitlines()), 4)

    def test_comments_on_the_oldest_open_issue_with_the_same_title(self):
        self.github.add_issue(TITLE, 3, pull_request=True)
        self.github.add_issue(TITLE + " (2)", 4)
        self.github.add_issue(TITLE, 9)
        self.github.add_issue(TITLE, 7)
        self.github.add_run(make_run(), [make_job()])
        status, summary = self.record()
        self.assertEqual((status, summary), (0, ["#7 にコメントした"]))
        self.assertEqual(self.github.issues[7]["comments"], [body_of(1, 1, make_job())])
        self.assertEqual([url for _, url in self.github.writes()], [f"{API}issues/7/comments"])


class AmbiguousCancellationTest(Case):
    def assert_left_to_a_person(self, jobs, *cancelled):
        self.github.add_run(make_run(conclusion="cancelled"), jobs)
        status, summary = self.record()
        self.assertEqual(status, 1)
        self.assertEqual(summary, [AMBIGUOUS, f"- {WEB}1/attempts/1"] + [f"- {job['html_url']}" for job in cancelled])
        self.assertEqual(self.github.writes(), [])

    def test_manual_cancel_just_before_the_timeout(self):
        # 29 min 30 s in a job with a 30 minute limit: the duration is not used to call it a timeout.
        job = make_job(conclusion="cancelled", completed_at="2027-01-01T00:29:30Z")
        self.assert_left_to_a_person([job], job)

    def test_cancel_next_to_a_long_successful_job(self):
        long = make_job("long", "success", 11, completed_at="2027-01-01T00:29:00Z")
        manual = make_job("short", "cancelled", 12, completed_at="2027-01-01T00:01:00Z")
        self.assert_left_to_a_person([long, manual], manual)


class UndeterminableTest(Case):
    def assert_undeterminable(self, **record):
        status, summary = self.record(**record)
        self.assertEqual(status, 1)
        self.assertTrue(summary[0].startswith("判定できない: "), summary)
        self.assertEqual(self.open_issues(), [])

    def test_api_failure(self):
        self.github.add_run(make_run(), [make_job()])
        self.github.failures["GET"] = 500
        self.assert_undeterminable()

    def test_unknown_run(self):
        self.assert_undeterminable()

    def test_run_without_a_conclusion(self):
        self.github.add_run(make_run(conclusion=None), [])
        self.assert_undeterminable()

    def test_job_without_a_conclusion(self):
        self.github.add_run(make_run(), [make_job(conclusion=None)])
        self.assert_undeterminable()

    def test_job_without_started_at(self):
        job = make_job()
        del job["started_at"]
        self.github.add_run(make_run(conclusion="cancelled"), [job])
        self.assert_undeterminable()

    def test_event_without_the_completed_run(self):
        status, summary = self.main(["--mode", "record"], {"repository": {"default_branch": "main"}})
        self.assertEqual(status, 1)
        self.assertTrue(summary[0].startswith("判定できない: "), summary)
        self.assertEqual(self.github.requests, [])

    def test_failed_write(self):
        self.github.add_run(make_run(), [make_job()])
        self.github.failures["POST"] = 403
        self.assert_undeterminable()


class ConcurrentRecordTest(Case):
    """Three failures of one workflow: no record is lost and one issue stays open."""

    RUNS = (1, 2, 3)

    def setUp(self):
        super().setUp()
        self.reset()

    def reset(self):
        self.github = FakeGitHub()
        for run_id in self.RUNS:
            self.github.add_run(make_run(run_id), [make_job()])

    def in_threads(self, transport_of):
        statuses = {}

        def one(run_id):
            statuses[run_id] = self.record(run_id, transport=transport_of(run_id), actor=f"run-{run_id}")[0]

        threads = [threading.Thread(target=one, args=(run_id,)) for run_id in self.RUNS]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=30)
        self.assertEqual(statuses, dict.fromkeys(self.RUNS, 0))

    def assert_all_in_one_open_issue(self):
        self.assertEqual(len(self.open_issues()), 1)
        text = "\n".join([self.open_issues()[0]["body"], *self.open_issues()[0]["comments"]])
        for run_id in self.RUNS:
            self.assertEqual(text.count(f"{WEB}{run_id}/attempts/1)"), 1, text)
        for issue in self.github.issues.values():
            if issue["state"] == "closed":
                self.assertEqual(issue["closed_by"], issue["created_by"])

    def test_one_after_another(self):
        for run_id in self.RUNS:
            self.assertEqual(self.record(run_id, actor=f"run-{run_id}")[0], 0)
        self.assert_all_in_one_open_issue()
        self.assertEqual(len(self.github.issues), 1)

    def test_all_list_before_any_creates(self):
        barrier = threading.Barrier(len(self.RUNS))

        def transport_of(run_id):
            call, listed = self.github.transport(f"run-{run_id}"), []

            def wrapped(method, url, headers, body):
                answer = call(method, url, headers, body)
                if "issues?state=open" in url and not listed:
                    listed.append(url)
                    barrier.wait(timeout=10)
                return answer
            return wrapped

        self.in_threads(transport_of)
        self.assertEqual(len(self.github.issues), 3)
        self.assert_all_in_one_open_issue()

    def test_at_the_same_time(self):
        self.addCleanup(sys.setswitchinterval, sys.getswitchinterval())
        sys.setswitchinterval(1e-6)  # switch threads between requests as often as possible
        for _ in range(100):
            self.reset()
            self.in_threads(lambda run_id: self.github.transport(f"run-{run_id}"))
            self.assert_all_in_one_open_issue()

    def test_stopped_before_closing_the_duplicate(self):
        older = self.github.transport("older")
        call = self.github.transport("run-1")

        def wrapped(method, url, headers, body):
            if method == "PATCH":
                return 502, b""
            answer = call(method, url, headers, body)
            if method == "GET" and "issues?state=open" in url and not self.github.issues:
                # Another record run creates its issue between our first listing and our creation.
                older("POST", f"{API}issues", {}, json.dumps({"title": TITLE, "body": "older"}).encode())
            return answer

        self.assertEqual(self.record(1, transport=wrapped)[0], 1)
        self.assertEqual(self.github.issues[1]["comments"], [body_of(1, 1, make_job())])
        self.assertEqual(self.github.issues[2]["body"], body_of(1, 1, make_job()))
        self.assertEqual(self.github.issues[2]["state"], "open")


class AttemptTest(Case):
    """Attempt 1 failed and attempt 2 succeeded: run and jobs are read from the same attempt."""

    def setUp(self):
        super().setUp()
        self.github.add_run(make_run(), [make_job()], attempt=1)
        self.github.add_run(make_run(conclusion="success"), [make_job(conclusion="success")], attempt=2)

    def actions_calls(self):
        return [url[len(API):] for _, url in self.github.requests if "/actions/" in url]

    def test_dry_run_of_the_first_attempt(self):
        status, summary = self.dry_run(1, 1)
        self.assertEqual(status, 0)
        self.assertIn("本番では記録する", summary)
        self.assertEqual("\n".join(summary[summary.index("~~~") + 1:summary.index("~~~") + 5]),
                         body_of(1, 1, make_job()))
        self.assertEqual(self.actions_calls(),
                         ["actions/runs/1/attempts/1", "actions/runs/1/attempts/1/jobs?per_page=100&page=1"])

    def test_completion_of_the_second_attempt_records_nothing(self):
        status, _ = self.record(1, attempt=2)
        self.assertEqual(status, 0)
        self.assertEqual(self.github.writes(), [])
        self.assertEqual(self.github.issues, {})
        self.assertEqual(self.actions_calls(), ["actions/runs/1/attempts/2"])


class PaginationTest(Case):
    def test_failed_job_on_the_second_page(self):
        failed = make_job("last", job_id=150)
        jobs = [make_job(f"job {n}", "success", n) for n in range(149)] + [failed]
        self.github.add_run(make_run(), jobs)
        self.assertEqual(self.record()[0], 0)
        self.assert_one_new_issue(body_of(1, 1, failed))

    def test_issue_on_the_second_page(self):
        for number in range(1, 101):
            self.github.add_issue("other", number)
        self.github.add_issue(TITLE, 101)
        self.github.add_run(make_run(), [make_job()])
        self.assertEqual(self.record(), (0, ["#101 にコメントした"]))


class DryRunTest(Case):
    def test_known_pull_request_failure(self):
        real = json.loads(FIXTURE.read_text(encoding="utf-8"))
        self.github.add_run(real["run"], real["jobs"])
        status, summary = self.dry_run(53087266167)
        self.assertEqual(status, 0)
        runs = f"{API}actions/runs/53087266167/attempts/1"
        issues = f"{API}issues?state=open&sort=created&direction=asc&per_page=100&page=1"
        self.assertEqual(summary, [
            "dry-run: run 53087266167 attempt 1",
            "本番では記録しない: event=pull_request",
            "題名: CI 失敗（main・nightly）: Key lifecycle",
            "書き方: issue を作る",
            "本文:",
            "~~~",
            f"URL: [run]({WEB}53087266167/attempts/1) / "
            f"[Key rotation against Mastodon and Iceshrimp]({WEB}53087266167/job/164390433947)",
            "試験名: 未記入",
            "推定の原因: 未記入",
            "修正 PR: 未記入",
            "~~~",
            "呼んだ URL:",
            f"- GET {runs}",
            f"- GET {runs}/jobs?per_page=100&page=1",
            f"- GET {issues}",
        ])
        self.assertEqual(self.github.writes(), [])

    def test_says_it_would_comment(self):
        self.github.add_issue(TITLE, 5)
        self.github.add_run(make_run(), [make_job()])
        self.assertIn("書き方: #5 にコメント", self.dry_run()[1])
        self.assertEqual(self.github.writes(), [])

    def test_ambiguous_cancellation(self):
        self.github.add_run(make_run(conclusion="cancelled"), [make_job(conclusion="cancelled")])
        status, summary = self.dry_run()
        self.assertEqual(status, 1)
        self.assertIn(AMBIGUOUS, summary)

    def test_client_refuses_to_write(self):
        github = rec.GitHub("https://api.github.com", REPO, "t", read_only=True, transport=self.github.transport())
        for write in (lambda: github.create_issue("t", "b"), lambda: github.comment(1, "b"), lambda: github.close(1)):
            with self.assertRaisesRegex(RuntimeError, "dry-run refuses"):
                write()
        self.assertEqual(self.github.requests, [])

    def test_dry_run_mode_gets_the_client_that_refuses_to_write(self):
        with mock.patch.object(rec, "handle", lambda github, *_: github.create_issue("t", "b")):
            with self.assertRaisesRegex(RuntimeError, "dry-run refuses"):
                self.dry_run()
        self.assertEqual(self.github.requests, [])


if __name__ == "__main__":
    unittest.main()
