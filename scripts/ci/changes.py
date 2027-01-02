#!/usr/bin/env python3
"""Decide which E2E suites a run starts (CI plan §6; the rules are in paths.toml).

A pull request starts the suites its changed files belong to. Every other event, and every case in
which the changed files cannot be determined, starts all of them.
"""

import argparse
import json
import os
import re
import subprocess
import sys
import tomllib
from pathlib import Path

RULES = Path(__file__).with_name("paths.toml")
SUMMARY_FILES = 20


class Undetermined(Exception):
    """The changed files are not known; the message is the reason."""


def compile_pattern(pattern):
    """A pattern is matched from the repository root. `dir/` means everything below dir; any other
    pattern means the path itself or anything below it. `*` stays within one segment, `**` spans zero
    or more segments."""
    below = pattern.endswith("/")
    segments = pattern.rstrip("/").split("/")
    regex = ""
    for index, segment in enumerate(segments):
        last = index == len(segments) - 1
        if segment == "**":
            regex += ".*" if last else "(?:[^/]*/)*"
        else:
            regex += "[^/]*".join(map(re.escape, segment.split("*"))) + ("" if last else "/")
    regex += "/.+" if below else "(?:/.*)?"
    # DOTALL: a file name may contain a line break and still has to match.
    return re.compile(regex, re.DOTALL)


def matches(patterns, path):
    return any(pattern.fullmatch(path) for pattern in patterns)


class Rules:
    def __init__(self, data):
        if data.get("version") != 1:
            raise ValueError("unsupported rules version")
        # These start every suite.
        self.everything = [compile_pattern(p) for section in ("all", "shared") for p in data[section]["paths"]]
        self.suites = data["suite"]
        self.patterns = {name: [compile_pattern(p) for p in suite["paths"]] for name, suite in self.suites.items()}

    def decide(self, files):
        """Returns (suites to start, reason, {suite: files that matched})."""
        for pattern in self.everything:
            for path in files:
                if pattern.fullmatch(path):
                    hits = [f for f in files if matches(self.everything, f)]
                    return set(self.suites), f"all:{path}", dict.fromkeys(self.suites, hits)
        matched = {name: [f for f in files if matches(self.patterns[name], f)] for name in self.suites}
        selected = {name for name, hits in matched.items() if hits}
        # `follows`: a suite that also starts whenever one of the suites it builds on starts.
        while True:
            followers = {name for name, suite in self.suites.items() if selected & set(suite.get("follows", []))}
            if followers <= selected:
                return selected, "paths", matched
            selected |= followers


def load(path):
    with open(path, "rb") as file:
        return Rules(tomllib.load(file))


def split_paths(data):
    """NUL-separated UTF-8 paths."""
    try:
        files = [name for name in data.decode("utf-8").split("\0") if name]
    except UnicodeDecodeError as error:
        raise Undetermined("non-utf8-path") from error
    if not files:
        raise Undetermined("no-changed-files")
    return files


def git(*arguments):
    try:
        return subprocess.run(["git", *arguments], check=True, capture_output=True).stdout
    except (OSError, subprocess.CalledProcessError) as error:
        raise Undetermined("git-failed") from error


def changed_files():
    # The checkout of a pull request is the merge commit; its first parent is the base branch.
    if len(git("rev-list", "--parents", "-n", "1", "HEAD").split()) != 3:
        raise Undetermined("not-a-merge-commit")
    return split_paths(git("diff", "-z", "--name-only", "--no-renames", "HEAD^1", "HEAD"))


def evaluate(rules, files_from=None):
    if files_from is None and os.environ.get("GITHUB_EVENT_NAME") != "pull_request":
        return set(rules.suites), "non-pr-event", {}
    try:
        return rules.decide(split_paths(files_from.read_bytes()) if files_from else changed_files())
    except Undetermined as error:
        return set(rules.suites), f"undetermined:{error}", {}


def one_line(text):
    """Keeps a path from ending an output record or starting a line of its own in the log."""
    return text.replace("\r", "\\r").replace("\n", "\\n")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rules", type=Path, default=RULES)
    parser.add_argument("--files-from", type=Path, help="NUL-separated changed files, instead of git diff")
    arguments = parser.parse_args(argv)

    rules = load(arguments.rules)
    selected, reason, matched = evaluate(rules, arguments.files_from)
    outputs = [f"{name}={'true' if name in selected else 'false'}" for name in rules.suites]
    # `decided` is last: without it the workflow starts every suite.
    outputs += [f"suites={json.dumps(sorted(selected))}", f"reason={one_line(reason)}", "decided=true"]

    summary = ["### E2E suites", f"- reason: {one_line(reason)}"]
    for name in rules.suites:
        hits = matched.get(name, [])
        summary.append(f"- {name}: {'start' if name in selected else 'skip'} ({len(hits)} matching files)")
        summary += [f"  - {one_line(path)}" for path in hits[:SUMMARY_FILES]]

    print("\n".join(outputs + summary))
    for variable, lines in (("GITHUB_OUTPUT", outputs), ("GITHUB_STEP_SUMMARY", summary)):
        if os.environ.get(variable):
            with open(os.environ[variable], "a", encoding="utf-8") as file:
                file.write("".join(f"{line}\n" for line in lines))
    return 0


if __name__ == "__main__":
    sys.exit(main())
