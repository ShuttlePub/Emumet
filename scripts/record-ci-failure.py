#!/usr/bin/env python3
"""Record a failed main or nightly CI run as a GitHub issue (ci-failure-record.yml).

  --mode record   (workflow_run) Record the completed attempt named by the event payload, only for a
                  push or schedule run of the default branch. failure, timed_out and
                  startup_failure are recorded; a cancelled run only when one of its jobs failed or
                  timed out. A cancellation that cannot be told apart from a timeout is reported in
                  the summary and exits 1: nothing is inferred from durations.
  --mode dry-run  (workflow_dispatch, or by hand) Judge the run and attempt given on the command
                  line and print what record mode would do. Sends GET requests only.

Only run and job metadata is read, both from the same attempt. Logs, artifacts and annotations are
never requested. An issue says nothing but URLs and three fields a person fills in. Exit status 1
means "a person has to look": the cancellation above, or an answer that cannot be judged.
"""

from __future__ import annotations

import argparse
import http.client
import json
import os
import sys
import urllib.error
import urllib.request
from typing import Callable, Dict, List, Mapping, Optional, Sequence, Tuple

TITLE_PREFIX = "CI 失敗（main・nightly）: "
RECORDED_EVENTS = ("push", "schedule")
FAILED_RUN = ("failure", "timed_out", "startup_failure")
FAILED_JOB = ("failure", "timed_out")

RECORD = "record"
NOT_A_FAILURE = "not-a-failure"
SUPERSEDED = "superseded"
AMBIGUOUS = "ambiguous-cancellation"

Transport = Callable[[str, str, Dict[str, str], Optional[bytes]], Tuple[int, bytes]]


class Undeterminable(Exception):
    """The API did not give what is needed to judge or to write."""


def urllib_transport(method: str, url: str, headers: Dict[str, str], body: Optional[bytes]) -> Tuple[int, bytes]:
    request = urllib.request.Request(url, data=body, method=method)
    for name, value in headers.items():
        request.add_unredirected_header(name, value)
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return response.status, response.read()
    except urllib.error.HTTPError as error:
        return error.code, b""
    except (http.client.HTTPException, OSError) as error:
        raise Undeterminable(f"{method} {url}: {error}") from None


def require(record: object, *names: str) -> dict:
    if not isinstance(record, dict):
        raise Undeterminable("the API answer is not an object")
    missing = [name for name in names if record.get(name) in (None, "")]
    if missing:
        raise Undeterminable(f"missing in the API answer: {', '.join(missing)}")
    return record


class GitHub:
    """The only requests this script can make."""

    def __init__(self, api_url: str, repo: str, token: str, read_only: bool, transport: Transport) -> None:
        self.base = f"{api_url}/repos/{repo}"
        self.token = token
        self.read_only = read_only
        self.transport = transport
        self.calls: List[str] = []

    def _request(self, method: str, path: str, payload: Optional[dict] = None):
        if self.read_only and method != "GET":
            raise RuntimeError(f"dry-run refuses {method} {path}")
        url = f"{self.base}/{path}"
        self.calls.append(f"{method} {url}")
        headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28",
                   "User-Agent": "record-ci-failure"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        body = None if payload is None else json.dumps(payload).encode()
        status, answer = self.transport(method, url, headers, body)
        if status not in (200, 201):
            raise Undeterminable(f"{method} {url}: HTTP {status}")
        try:
            return json.loads(answer)
        except ValueError:
            raise Undeterminable(f"{method} {url}: not JSON") from None

    def run(self, run_id: int, attempt: int) -> dict:
        answer = self._request("GET", f"actions/runs/{run_id}/attempts/{attempt}")
        return require(answer, "name", "event", "head_branch", "conclusion", "html_url")

    def jobs(self, run_id: int, attempt: int) -> List[dict]:
        jobs: List[dict] = []
        page = 1
        while True:
            path = f"actions/runs/{run_id}/attempts/{attempt}/jobs?per_page=100&page={page}"
            answer = self._request("GET", path)
            if not isinstance(answer, dict) or not isinstance(answer.get("jobs"), list) \
                    or not isinstance(answer.get("total_count"), int):
                raise Undeterminable("the job list of the API answer is malformed")
            for job in answer["jobs"]:
                require(job, "name", "conclusion", "html_url")
                if "started_at" not in job:
                    raise Undeterminable("missing in the API answer: started_at")
                jobs.append(job)
            if len(jobs) >= answer["total_count"]:
                return jobs
            if not answer["jobs"]:
                raise Undeterminable("the job list is shorter than its total_count")
            page += 1

    def open_issues(self, title: str) -> List[int]:
        """Numbers of the open issues (not pull requests) with exactly this title, oldest first."""
        numbers: List[int] = []
        page = 1
        while True:
            answer = self._request("GET", f"issues?state=open&sort=created&direction=asc&per_page=100&page={page}")
            if not isinstance(answer, list):
                raise Undeterminable("the issue list of the API answer is malformed")
            for issue in answer:
                require(issue, "number", "title")
                if "pull_request" not in issue and issue["title"] == title:
                    numbers.append(issue["number"])
            if len(answer) < 100:
                return sorted(numbers)
            page += 1

    def create_issue(self, title: str, body: str) -> int:
        answer = self._request("POST", "issues", {"title": title, "body": body})
        return require(answer, "number")["number"]

    def comment(self, number: int, body: str) -> None:
        self._request("POST", f"issues/{number}/comments", {"body": body})

    def close(self, number: int) -> None:
        self._request("PATCH", f"issues/{number}", {"state": "closed", "state_reason": "not_planned"})


def judge(run: dict, jobs: Sequence[dict]) -> str:
    if run["conclusion"] in FAILED_RUN:
        return RECORD
    if run["conclusion"] != "cancelled":
        return NOT_A_FAILURE
    if any(job["conclusion"] in FAILED_JOB for job in jobs):
        return RECORD
    if not any(job["started_at"] for job in jobs):
        return SUPERSEDED
    return AMBIGUOUS


def not_recorded_because(run: dict, default_branch: str) -> Optional[str]:
    """Why record mode leaves this run alone whatever its result, or None."""
    if run["event"] not in RECORDED_EVENTS:
        return f"event={run['event']}"
    if run["head_branch"] != default_branch:
        return f"head_branch={run['head_branch']}"
    return None


def run_url(run: dict, attempt: int) -> str:
    return f"{run['html_url'].split('/attempts/')[0]}/attempts/{attempt}"


def link(text: str, url: str) -> str:
    text = " ".join(text.split()).replace("\\", "\\\\").replace("[", "\\[").replace("]", "\\]")
    return f"[{text}]({url})"


def issue_body(run: dict, attempt: int, jobs: Sequence[dict]) -> str:
    links = [link("run", run_url(run, attempt))]
    links += [link(job["name"], job["html_url"]) for job in jobs if job["conclusion"] in FAILED_JOB]
    return "\n".join(["URL: " + " / ".join(links), "試験名: 未記入", "推定の原因: 未記入", "修正 PR: 未記入"])


def write_record(github: GitHub, title: str, body: str) -> str:
    """Write this record exactly once, into the oldest open issue of the workflow or a new one."""
    existing = github.open_issues(title)
    if existing:
        github.comment(existing[0], body)
        return f"#{existing[0]} にコメントした"
    mine = github.create_issue(title, body)
    older = [number for number in github.open_issues(title) if number < mine]
    if not older:
        return f"#{mine} を作った"
    # Another record run created one at the same time. Move the record first, then close only ours.
    github.comment(older[0], body)
    github.comment(mine, f"重複（#{older[0]} へ移した）")
    github.close(mine)
    return f"#{older[0]} にコメントし、重複した #{mine} を閉じた"


def handle(github: GitHub, run_id: int, attempt: int, default_branch: str, dry_run: bool) -> Tuple[int, List[str]]:
    run = github.run(run_id, attempt)
    excluded = not_recorded_because(run, default_branch)
    lines = [f"dry-run: run {run_id} attempt {attempt}"] if dry_run else []
    if excluded:
        if not dry_run:
            return 0, [f"記録しない: {excluded}"]
        lines.append(f"本番では記録しない: {excluded}")

    jobs = github.jobs(run_id, attempt) if run["conclusion"] in FAILED_RUN + ("cancelled",) else []
    verdict = judge(run, jobs)
    if verdict == NOT_A_FAILURE:
        return 0, lines + [f"記録しない: conclusion={run['conclusion']}"]
    if verdict == SUPERSEDED:
        return 0, lines + ["記録しない: 置き換え（開始した job がない）"]
    if verdict == AMBIGUOUS:
        urls = [run_url(run, attempt)]
        urls += [job["html_url"] for job in jobs if job["started_at"] and job["conclusion"] == "cancelled"]
        return 1, lines + ["取消（timeout か手動か不明）"] + [f"- {url}" for url in urls]

    title = TITLE_PREFIX + run["name"]
    body = issue_body(run, attempt, jobs)
    if not dry_run:
        return 0, [write_record(github, title, body)]
    existing = github.open_issues(title)
    if not excluded:
        lines.append("本番では記録する")
    lines.append(f"題名: {title}")
    lines.append(f"書き方: #{existing[0]} にコメント" if existing else "書き方: issue を作る")
    return 0, lines + ["本文:", "~~~", body, "~~~"]


def report(lines: Sequence[str], env: Mapping[str, str]) -> None:
    text = "\n".join(lines)
    print(text, flush=True)
    summary = env.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as stream:
            stream.write(text + "\n")


def load_event(env: Mapping[str, str]) -> dict:
    path = env.get("GITHUB_EVENT_PATH")
    if not path:
        return {}
    with open(path, encoding="utf-8") as stream:
        return json.load(stream)


def positive(text: str) -> int:
    value = int(text)
    if value <= 0:
        raise argparse.ArgumentTypeError(f"not a positive number: {text}")
    return value


def main(argv: Optional[Sequence[str]] = None, env: Optional[Mapping[str, str]] = None,
         transport: Transport = urllib_transport) -> int:
    env = os.environ if env is None else env
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--mode", required=True, choices=["record", "dry-run"])
    parser.add_argument("--run-id", type=positive, help="dry-run only")
    parser.add_argument("--attempt", type=positive, default=1, help="dry-run only (default 1)")
    parser.add_argument("--repo", default=env.get("GITHUB_REPOSITORY", "ShuttlePub/Emumet"))
    args = parser.parse_args(argv)
    dry_run = args.mode == "dry-run"
    if dry_run and args.run_id is None:
        parser.error("--mode dry-run needs --run-id")

    github = GitHub(env.get("GITHUB_API_URL", "https://api.github.com"), args.repo, env.get("GITHUB_TOKEN", ""),
                    read_only=dry_run, transport=transport)
    try:
        event = load_event(env)
        if dry_run:
            run_id, attempt = args.run_id, args.attempt
            default_branch = (event.get("repository") or {}).get("default_branch") or "main"
        else:
            completed = require(event.get("workflow_run"), "id", "run_attempt")
            run_id, attempt = completed["id"], completed["run_attempt"]
            default_branch = require(event.get("repository"), "default_branch")["default_branch"]
        status, lines = handle(github, run_id, attempt, default_branch, dry_run)
    except Undeterminable as error:
        status, lines = 1, [f"判定できない: {error}"]
    if dry_run:
        lines += ["呼んだ URL:"] + [f"- {call}" for call in github.calls]
    report(lines, env)
    return status


if __name__ == "__main__":
    sys.exit(main())
