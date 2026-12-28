#!/usr/bin/env python3
"""Checks of the post-relay stack (plan E3-11).

    stack_check.py --static [--project NAME ...]   `docker compose config` only; starts nothing
    stack_check.py --running --project NAME        after `up`: what the started containers are
    stack_check.py --sentinel -- COMMAND ...       runs COMMAND while 127.0.0.1:4433/4434 are held
    stack_check.py --identities [--partial]        after the suite: what the stack's Kratos holds

The sentinel stands where a default Kratos would be. The server under test must have no canary
target there, so any connection fails the step.
"""
import argparse
import json
from pathlib import Path
import re
import socket
import subprocess
import sys
import threading
from urllib.parse import parse_qs, urlsplit
from urllib.request import urlopen

ROOT = Path(__file__).resolve().parents[1]
BASE = ROOT / "e2e/post-relay/compose.yml"
OVERRIDE = ROOT / "e2e/post-relay/compose.emumet.yml"
DEFAULT_PROJECT = "emumet-post-relay-e2e"
SERVICES = {"postgres", "kratos-migrate", "kratos", "hydra-migrate", "hydra", "keto-migrate", "keto"}
PORTS = {("127.0.0.1", "15450"), ("127.0.0.1", "14433"), ("127.0.0.1", "14434"),
         ("127.0.0.1", "14444"), ("127.0.0.1", "14445"), ("127.0.0.1", "14466"),
         ("127.0.0.1", "14467")}
MAILPIT_PORT = ("127.0.0.1", "18025")
COURIER_BEARER = "Bearer post-relay-e2e-courier-fixture-not-a-secret"
KRATOS_ADMIN = "http://127.0.0.1:14434"
RESERVED_DOMAIN = "@registration-canary.invalid"


def require(condition, what):
    if not condition:
        raise SystemExit(f"stack-check: {what}")


def docker(*args):
    done = subprocess.run(["docker", *args], cwd=ROOT, stdout=subprocess.PIPE, check=False)
    require(done.returncode == 0, f"docker {' '.join(args[:4])} failed")
    return done.stdout.decode()


def config(project, *files):
    command = ["compose", "-p", project]
    for file in files:
        command += ["-f", str(file)]
    return json.loads(docker(*command, "config", "--format", "json"))["services"]


def published(services):
    return {(port.get("host_ip", ""), str(port["published"]))
            for service in services.values() for port in service.get("ports", [])}


def check_fixture_files():
    """L5-E1, E3, E5 and E7 as far as the mounted configs decide them."""
    hydra = (ROOT / "e2e/post-relay/hydra.yml").read_text()
    require("http://127.0.0.1:14444/" in hydra, "hydra issuer changed (L5-E1)")
    kratos = json.loads((ROOT / "e2e/post-relay/kratos.yml").read_text())
    courier = kratos["courier"]
    request = courier["http"]["request_config"]
    require(courier["delivery_strategy"] == "http"
            and request["url"] == "http://127.0.0.1:8082/courier/messages"
            and request["auth"]["config"]["value"] == COURIER_BEARER,
            "the default courier must stay the HTTP one (L5-E3)")
    require("cookie" not in kratos.get("session", {}) and "cookies" not in kratos,
            "no cookie domain (L5-E5)")
    require(kratos["serve"]["public"]["port"] == 14433, "public port changed (L5-E5)")
    require(kratos["selfservice"]["default_browser_return_url"] == "http://127.0.0.1:3000/"
            and all(kratos["selfservice"]["flows"][name]["ui_url"].startswith("http://127.0.0.1:3000/")
                    for name in ("registration", "login")),
            "UI URLs must stay overridable keys (L5-E7)")


def static(projects):
    check_fixture_files()
    for project in projects:
        base = config(project, BASE)
        require(set(base) == SERVICES, "base service names changed (L5-E2)")
        for name in ("kratos", "hydra"):
            require(set(base[name].get("networks", {})) <= {"default"},
                    f"{name} must not list networks (L5-E2)")
        require("--watch-courier" in base["kratos"]["command"], "courier not watched (L5-E4)")
        require(not any(key.startswith("COURIER_") for key in base["kratos"].get("environment", {})),
                "COURIER_* belongs to the override (L5-E3)")
        require(published(base) == PORTS, "base published ports changed")
        both = config(project, BASE, OVERRIDE)
        require(set(both) == SERVICES | {"mailpit"}, "override must add only mailpit (L5-E6)")
        require(published(both) == PORTS | {MAILPIT_PORT}, "published ports")
        require([port["target"] for port in both["mailpit"]["ports"]] == [8025]
                and any(t.startswith("/data") for t in both["mailpit"].get("tmpfs", [])),
                "mailpit API port and tmpfs data (L5-E6)")
        for name, service in both.items():
            for volume in service.get("volumes", []):
                require(volume["type"] != "volume" or volume.get("source"),
                        f"{name} has an anonymous volume")
    print(f"stack-check static ok projects={','.join(projects)}")


def running(project):
    ids = docker("compose", "-p", project, "-f", str(BASE), "-f", str(OVERRIDE),
                 "ps", "-a", "-q").split()
    require(ids, "no container of the project")
    containers = json.loads(docker("inspect", *ids))
    services = {}
    for container in containers:
        labels = container["Config"]["Labels"]
        require(labels.get("com.docker.compose.project") == project, "foreign container")
        services[labels["com.docker.compose.service"]] = container
        require(set(container["NetworkSettings"]["Networks"])
                <= {f"{project}_default", f"{project}_internal"}, "foreign network")
        for mount in container["Mounts"]:
            require(mount["Type"] != "volume" or mount["Name"] == f"{project}_pgdata",
                    "anonymous or foreign volume")
    env = services["kratos"]["Config"]["Env"]
    require("COURIER_DELIVERY_STRATEGY=smtp" in env, "the override did not reach Kratos")
    require(any(re.match(r"COURIER_SMTP_CONNECTION_URI=smtp://mailpit:1025/", e) for e in env),
            "Kratos does not mail to mailpit")
    print(f"stack-check running ok project={project} containers={len(ids)}")


def sentinel(command, ports=(4433, 4434)):
    listeners, connections = [], []

    def accept(listener):
        while True:
            try:
                connection, _ = listener.accept()
            except OSError:
                return
            connections.append(listener.getsockname()[1])
            connection.close()

    for port in ports:
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            listener.bind(("127.0.0.1", port))
        except OSError:
            raise SystemExit(f"stack-check: sentinel-port-busy {port}") from None
        listener.listen()
        listeners.append(listener)
        threading.Thread(target=accept, args=(listener,), daemon=True).start()
    status = subprocess.run(command, check=False).returncode
    for listener in listeners:
        listener.close()
    print(f"stack-check sentinel connections={len(connections)}", flush=True)
    return status if status != 0 else int(bool(connections))


def identity_emails(admin=KRATOS_ADMIN, page_size=500):
    """Every identity, page by page. Only the token of the next link is used: its path and host
    are Kratos' own idea of its address."""
    emails, token = [], ""
    while token is not None:
        url = f"{admin}/admin/identities?page_size={page_size}"
        with urlopen(url + (f"&page_token={token}" if token else ""), timeout=30) as response:
            page = json.load(response)
            links = ",".join(response.headers.get_all("Link") or [])
        require(isinstance(page, list), "identity listing is not a list")
        emails += [identity["traits"]["email"].lower() for identity in page]
        following = re.search(r'<([^>]*)>;\s*rel="next"', links)
        token = None
        if page and following:
            token = parse_qs(urlsplit(following[1]).query)["page_token"][0]
    return emails


def identities(emails, partial=False):
    # The whole suite logs identities in: an empty list means the wrong place was asked. A part of
    # it may consist of tests that create none.
    require(partial or emails, "no identity listed")
    reserved = sum(email.endswith(RESERVED_DOMAIN) for email in emails)
    require(not reserved, f"reserved canary identities={reserved}")
    print(f"stack-check identities ok listed={len(emails)} reserved=0")


def main(argv):
    command = []
    if "--" in argv:
        split = argv.index("--")
        argv, command = argv[:split], argv[split + 1:]
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--static", action="store_true")
    mode.add_argument("--running", action="store_true")
    mode.add_argument("--sentinel", action="store_true")
    mode.add_argument("--identities", action="store_true")
    parser.add_argument("--project", action="append")
    parser.add_argument("--partial", action="store_true",
                        help="with --identities: only a part of the suite ran")
    args = parser.parse_args(argv)
    if args.sentinel:
        require(command, "--sentinel needs a command after --")
        return sentinel(command)
    if args.static:
        static(args.project or [DEFAULT_PROJECT])
    elif args.identities:
        identities(identity_emails(), args.partial)
    else:
        require(args.project and len(args.project) == 1, "--running needs one --project")
        running(args.project[0])
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
