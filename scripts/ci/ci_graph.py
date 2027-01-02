#!/usr/bin/env python3
"""Design concurrency of this repository's workflows (CI plan §7; settings in concurrency.toml).

For each event it is the largest set of jobs that `needs` leaves unordered: what would run at the same
moment if every job started as early as it could. Needs `yq` (v4) to read the workflows.
"""

import argparse
import itertools
import json
import os
import re
import subprocess
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CONFIG = Path(__file__).with_name("concurrency.toml")
EVENTS = {"pull_request": "pull request to main", "push": "push to main", "schedule": "nightly"}
NOT_COUNTED = ("workflow_dispatch", "workflow_run")

UNKNOWN = object()  # the third truth value of an `if:` expression
TOKEN = re.compile(
    r"\s*(?:(?P<op>&&|\|\||==|!=|<=|>=|[!()<>,])|'(?P<string>(?:[^']|'')*)'"
    r"|(?P<number>-?\d+(?:\.\d+)?)|(?P<name>[A-Za-z_][A-Za-z0-9_.*-]*))"
)


def truth(value):
    return UNKNOWN if value is UNKNOWN else value not in (False, None, 0, "")


def evaluate(expression, context, functions=None):
    """Evaluates a GitHub `if:` expression. Anything not given in `context` or `functions`, and
    anything this reader does not understand, is UNKNOWN."""
    functions = {"always": True, **(functions or {})}
    text = str(expression).strip()
    if text.startswith("${{") and text.endswith("}}"):
        text = text[3:-2]
    text = text.rstrip()
    tokens, position = [], 0
    while position < len(text):
        found = TOKEN.match(text, position)
        if not found:
            return UNKNOWN
        tokens.append((found.lastgroup, found.group(found.lastgroup)))
        position = found.end()

    def take(operator):
        if tokens and tokens[0] == ("op", operator):
            return tokens.pop(0)
        return None

    def either():
        value = both()
        while take("||"):
            left, right = truth(value), truth(both())
            value = True if True in (left, right) else UNKNOWN if UNKNOWN in (left, right) else False
        return value

    def both():
        value = comparison()
        while take("&&"):
            left, right = truth(value), truth(comparison())
            value = False if False in (left, right) else UNKNOWN if UNKNOWN in (left, right) else True
        return value

    def comparison():
        value = unary()
        for operator in ("==", "!=", "<=", ">=", "<", ">"):
            if take(operator):
                other = unary()
                if operator not in ("==", "!=") or UNKNOWN in (value, other) or type(value) is not type(other):
                    return UNKNOWN
                equal = value.lower() == other.lower() if isinstance(value, str) else value == other
                return equal if operator == "==" else not equal
        return value

    def unary():
        if take("!"):
            value = truth(unary())
            return UNKNOWN if value is UNKNOWN else not value
        if take("("):
            value = either()
            if not take(")"):
                raise ValueError("unbalanced")
            return value
        kind, token = tokens.pop(0)
        if kind == "string":
            return token.replace("''", "'")
        if kind == "number":
            return float(token)
        if kind != "name":
            raise ValueError(token)
        if take("("):
            while not take(")"):
                if not take(","):
                    either()
            return functions.get(token, UNKNOWN)
        return {"true": True, "false": False, "null": None}.get(token, context.get(token, UNKNOWN))

    try:
        value = either()
    except (IndexError, ValueError):
        return UNKNOWN
    return UNKNOWN if tokens else value


def load_workflows(root):
    workflows = {}
    for path in sorted((root / ".github/workflows").glob("*.y*ml")):
        converted = subprocess.run(["yq", "-o=json", ".", str(path)], check=True, capture_output=True, text=True)
        workflows[path.name] = json.loads(converted.stdout)
    return workflows


def load_settings(path):
    with open(path, "rb") as file:
        return tomllib.load(file)


def triggers(workflow):
    on = workflow.get("on")
    if isinstance(on, str):
        return {on: None}
    if isinstance(on, list):
        return dict.fromkeys(on)
    return dict(on or {})


def branch_matches(pattern, branch):
    regex = "".join(".*" if part == "**" else "[^/]*" if part == "*" else re.escape(part)
                    for part in re.split(r"(\*\*|\*)", pattern))
    return re.fullmatch(regex, branch) is not None


def starts_on_main(event, options):
    """Whether the filters of a trigger let it start for main. A `paths` filter counts as able to."""
    options = options or {}
    if event == "schedule":
        return True
    if "branches" in options:
        included = False
        for pattern in options["branches"]:
            if branch_matches(pattern.removeprefix("!"), "main"):
                included = not pattern.startswith("!")
        return included
    if "branches-ignore" in options:
        return not any(branch_matches(pattern, "main") for pattern in options["branches-ignore"])
    # A push filter that names only tags does not start on a branch push.
    return not (event == "push" and ("tags" in options or "tags-ignore" in options))


def matrix_count(matrix):
    """The number of jobs a literal matrix expands to, or None if it is not literal."""
    if matrix is None:
        return 1
    if not isinstance(matrix, dict):
        return None
    include, exclude = matrix.get("include", []), matrix.get("exclude", [])
    axes = {name: values for name, values in matrix.items() if name not in ("include", "exclude")}
    if not all(isinstance(values, list) for values in (include, exclude, *axes.values())):
        return None
    combinations = [dict(zip(axes, values)) for values in itertools.product(*axes.values())] if axes else []
    combinations = [c for c in combinations
                    if not any(all(c.get(name) == value for name, value in entry.items()) for entry in exclude)]
    # An `include` entry extends the combinations it does not contradict, otherwise it adds one.
    added = [entry for entry in include
             if not any(all(c[name] == value for name, value in entry.items() if name in axes) for c in combinations)]
    return len(combinations) + len(added)


def reusable_jobs(job, workflows, settings):
    """The jobs of the reusable workflow a job calls, or None if it is not known."""
    uses = job["uses"]
    if uses.startswith("./.github/workflows/"):
        called = workflows.get(uses.rsplit("/", 1)[1])
        return called["jobs"] if called else None
    definition = settings.get("external", {}).get(uses.split("@")[0])
    if definition is None:
        return None
    jobs = {}
    for entry in definition["jobs"]:
        inner = {"needs": entry.get("needs", [])}
        if "count_from_input" in entry:
            value = job.get("with", {}).get(entry["count_from_input"])
            try:
                value = json.loads(value)
            except (TypeError, ValueError):
                pass
            inner["strategy"] = {"matrix": {"input": value}}
        jobs[entry["id"]] = inner
    return jobs


def expand(event, workflow_file, jobs, workflows, settings, unknown, prefix=""):
    """The jobs of one workflow as {name: {count, slots, needs, runs}}, reusable workflows expanded."""
    groups, members = {}, {}
    for job_id, job in jobs.items():
        name = f"{prefix}{job_id}"
        runs = "if" not in job or truth(evaluate(job["if"], {"github.event_name": event})) is not False
        if "uses" in job:
            called = reusable_jobs(job, workflows, settings)
            if called is not None and "strategy" not in job:
                inner = expand(event, workflow_file, called, workflows, settings, unknown, f"{name}/")
                for group in inner.values():
                    group["runs"] = group["runs"] and runs
                groups.update(inner)
                members[job_id] = list(inner)
                continue
            unknown.add(f"{workflow_file}: job {name} calls {job['uses']}")
        strategy = job.get("strategy") or {}
        count = settings.get("matrix", {}).get(f"{workflow_file}:{name}", matrix_count(strategy.get("matrix")))
        if count is None:
            unknown.add(f"{workflow_file}: job {name} has a matrix that is not literal")
            count = 1
        limit = strategy.get("max-parallel")
        slots = min(count, limit) if isinstance(limit, int) else count
        groups[f"{workflow_file}:{name}"] = {"count": count, "slots": slots, "needs": set(), "runs": runs}
        members[job_id] = [f"{workflow_file}:{name}"]
    for job_id, job in jobs.items():
        needs = job.get("needs", [])
        needed = {group for need in ([needs] if isinstance(needs, str) else needs) for group in members[need]}
        for group in members[job_id]:
            groups[group]["needs"] |= needed
    return groups


def max_antichain(nodes, later):
    """The largest set of nodes no two of which are ordered; `later[n]` is everything after n in a
    transitively closed order. Dilworth's theorem: bipartite matching, then Koenig's vertex cover."""
    matched = {}  # later node -> earlier node

    def augment(node, seen):
        for other in later[node]:
            if other not in seen:
                seen.add(other)
                if other not in matched or augment(matched[other], seen):
                    matched[other] = node
                    return True
        return False

    for node in nodes:
        augment(node, set())
    left = set(nodes) - set(matched.values())
    right, queue = set(), list(left)
    while queue:
        for other in later[queue.pop()]:
            if other not in right:
                right.add(other)
                earlier = matched.get(other)
                if earlier is not None and earlier not in left:
                    left.add(earlier)
                    queue.append(earlier)
    return [node for node in nodes if node in left and node not in right]


def measure(groups):
    """(number of jobs, {name: how many of its jobs are in the largest unordered set})."""
    ancestors = {}

    def before(name):
        if name not in ancestors:
            ancestors[name] = set()
            for need in groups[name]["needs"]:
                ancestors[name] |= {need} | before(need)
        return ancestors[name]

    nodes = [name for name, group in groups.items() if group["runs"] for _ in range(group["slots"])]
    later = [[j for j, other in enumerate(nodes) if name in before(other)] for name in nodes]
    largest = [nodes[i] for i in max_antichain(range(len(nodes)), later)]
    jobs = sum(group["count"] for group in groups.values() if group["runs"])
    return jobs, {name: largest.count(name) for name in dict.fromkeys(largest)}


def analyze(workflows, settings):
    unknown, events = set(), {}
    for event in EVENTS:
        groups = {}
        for file, workflow in workflows.items():
            declared = triggers(workflow)
            if event in declared and starts_on_main(event, declared[event]):
                groups.update(expand(event, file, workflow["jobs"], workflows, settings, unknown))
        jobs, largest = measure(groups)
        events[event] = {"jobs": jobs, "concurrency": sum(largest.values()), "largest_set": largest}
    not_counted = [f"{file} ({event})" for file, workflow in workflows.items()
                   for event in NOT_COUNTED if event in triggers(workflow)]
    return {"events": events, "unknown": sorted(unknown), "not_counted": not_counted}


def report(result, settings, yq_version):
    limit, target = settings["pr_limit"], settings["target"]
    lines = ["### Design concurrency of the workflows",
             f"enforce: {str(settings['enforce']).lower()} (limit for pull requests: {limit}); {yq_version}",
             "",
             f"| event | jobs | design concurrency | {limit} or fewer | {target} or fewer |",
             "|---|---|---|---|---|"]
    for event, label in EVENTS.items():
        values = result["events"][event]
        width = values["concurrency"]
        lines.append(f"| {label} | {values['jobs']} | {width} | {'yes' if width <= limit else 'no'} "
                     f"| {'yes' if width <= target else 'no'} |")
    for event, label in EVENTS.items():
        largest = result["events"][event]["largest_set"]
        lines += ["", f"Largest set, {label}: " + ", ".join(
            name if count == 1 else f"{name} x{count}" for name, count in largest.items())]
    lines += ["", "Unknown: " + ("; ".join(result["unknown"]) or "none"),
              "", "Not counted: " + (", ".join(result["not_counted"]) or "none")]
    return "\n".join(lines) + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT, help="repository root")
    parser.add_argument("--config", type=Path, default=CONFIG)
    parser.add_argument("--summary", action="store_true", help="also append the report to the step summary")
    parser.add_argument("--json", action="store_true", help="print JSON instead of the report")
    arguments = parser.parse_args(argv)

    settings = load_settings(arguments.config)
    yq_version = subprocess.run(["yq", "--version"], check=True, capture_output=True, text=True).stdout.strip()
    result = analyze(load_workflows(arguments.root), settings)
    text = report(result, settings, yq_version)
    print(json.dumps({**result, "yq": yq_version}, indent=2) if arguments.json else text, end="")
    if arguments.summary and os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as file:
            file.write(text)
    # Only pull requests have a limit; main and nightly are reported.
    over = result["events"]["pull_request"]["concurrency"] > settings["pr_limit"]
    return 1 if settings["enforce"] and (over or result["unknown"]) else 0


if __name__ == "__main__":
    sys.exit(main())
