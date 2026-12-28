#!/usr/bin/env python3
"""Proves that nothing relies on a Kratos password any more (plan E3-8).

Structure: the production and post-relay Kratos configs disable the method, the identity schema
declares no password credential and the seed identity carries no credentials.
Text: no test, E2E file or canary code asks Kratos for one. Only E3-4, which proves that Kratos
refuses the method, may. The master key password and the Iceshrimp / Mastodon accounts are other
things and do not match.
"""
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
CONFIGS = ("ory/kratos/kratos.yml", "e2e/post-relay/kratos.yml")
SCHEMA = "ory/kratos/identity.schema.json"
SEED = "ory/kratos/seed-users.json"
SCANNED = ("server/tests", "e2e", "server/src/registration_guard",
           "driver/src/registration_enforcement_probe.rs")
# The password-era experiment (E15b) is kept as it was; `runtime` holds rendered configs.
SKIPPED = ("e2e/registration-guard", "e2e/registration-enforcement/runtime")
SUFFIXES = {".rs", ".py", ".sh", ".yml", ".yaml", ".json", ".jsonnet"}
REQUEST = re.compile(
    r"""["']method["']\s*[:,]\s*["']password["']|method=password|credentials\.password"""
    r"""|password_identifier|["']credentials["']\s*:\s*\{\s*["']password["']""")
ALLOWED = {
    "server/src/registration_guard/kratos_e2e.rs":
        'let mut body = json!({"method": "password", "password": "Fixture-only-Password-4281!"});',
}


def load(path):
    return json.loads((ROOT / path).read_text())


def keys(value):
    if isinstance(value, dict):
        for key, child in value.items():
            yield key
            yield from keys(child)
    elif isinstance(value, list):
        for child in value:
            yield from keys(child)


def structure():
    for path in CONFIGS:
        if load(path)["selfservice"]["methods"]["password"].get("enabled") is not False:
            yield f"{path}: the password method is not disabled"
    if "password" in keys(load(SCHEMA)):
        yield f"{SCHEMA}: declares a password credential"
    if "credentials" in keys(load(SEED)):
        yield f"{SEED}: seeds credentials"


def files():
    for entry in SCANNED:
        path = ROOT / entry
        for file in [path] if path.is_file() else sorted(path.rglob("*")):
            name = file.relative_to(ROOT).as_posix()
            if (file.is_file() and file.suffix in SUFFIXES
                    and not name.startswith(tuple(f"{skip}/" for skip in SKIPPED))):
                yield name, file.read_text()


def text(sources):
    for name, content in sources:
        for number, line in enumerate(content.splitlines(), 1):
            if REQUEST.search(line) and ALLOWED.get(name) != line.strip():
                yield f"{name}:{number}: asks Kratos for a password"


def main():
    findings = [*structure(), *text(files())]
    for finding in findings:
        print(finding)
    print(f"check-no-kratos-password findings={len(findings)}")
    return int(bool(findings))


if __name__ == "__main__":
    sys.exit(main())
