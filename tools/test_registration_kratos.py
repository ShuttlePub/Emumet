import copy
import json
import re
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from render_registration_kratos import (
    COURIER_PLACEHOLDER, PLACEHOLDER, SETTINGS_HOOK_PLACEHOLDER, TEMPLATE, render,
    validate_contract)

ROOT = TEMPLATE.parents[2]
HOOK_URL = "http://127.0.0.1:8081/registration/pre-persist"
COURIER_URL = "http://127.0.0.1:8082/courier/messages"
SETTINGS_URL = "http://127.0.0.1:8082/auth-settings/hook"
KEY = "test-only-" * 6
COURIER_KEY = "courier-test-only-" * 3
SETTINGS_KEY = "settings-test-only-" * 3


def at(config, path):
    for part in path[:-1]:
        config = config[part]
    return config, path[-1]


class RegistrationKratosConfigTests(unittest.TestCase):
    def setUp(self):
        self.config = json.loads(TEMPLATE.read_text())

    def rejected(self, path, value=None, delete=False):
        config = copy.deepcopy(self.config)
        parent, key = at(config, path)
        if delete:
            del parent[key]
        else:
            parent[key] = value
        with self.subTest(path=path, value=value, delete=delete):
            with self.assertRaises((ValueError, KeyError)):
                validate_contract(config)

    def test_integration_kratos_images_use_the_same_verified_digest(self):
        digest = "sha256:c47903ba278bbcb330b5af4ce43d33dc17adacc1d40456b8e2a235add8ababa5"
        expected = "docker.io/oryd/kratos:v1.3.1@" + digest
        compose = (ROOT / "e2e/registration-enforcement/compose.yml").read_text()
        images = re.findall(r"^\s+image:\s*(\S+)", compose, re.MULTILINE)
        self.assertEqual([ref for ref in images if "oryd/kratos" in ref], [expected] * 3)
        baseline = (ROOT / "e2e/registration-guard/evidence/manifest.json").read_text()
        self.assertIn("docker.io/oryd/kratos@" + digest, baseline)

    def test_all_enabled_registration_methods_have_authenticated_pre_persist_coverage(self):
        hooks = validate_contract(self.config)
        self.assertEqual(len(hooks), 2)
        for hook in hooks:
            self.assertEqual(hook["auth"]["config"]["name"], "Authorization")
            self.assertEqual(hook["response"], {"parse": True, "ignore": False})

    # 3.2 (a)
    def test_only_code_and_passkey_register(self):
        methods = ["selfservice", "methods"]
        for name in ["password", "oidc", "webauthn", "link", "profile"]:
            self.rejected(methods + [name], {"enabled": True})
            self.rejected(methods + [name], delete=True)
            self.rejected(methods + [name], {})
        self.rejected(methods + ["unknown"], {"enabled": True})
        self.rejected(methods + ["code", "passwordless_enabled"], False)
        self.rejected(methods + ["code", "enabled"], False)
        self.rejected(methods + ["passkey", "enabled"], False)

    # 3.2 (b)
    def test_each_method_keeps_exactly_its_guard(self):
        after = ["selfservice", "flows", "registration", "after"]
        hooks = self.config["selfservice"]["flows"]["registration"]["after"]
        guard, session = hooks["code"]["hooks"]
        self.rejected(after + ["code", "hooks"], [session, guard])
        self.rejected(after + ["code", "hooks"], [guard])
        self.rejected(after + ["code", "hooks"], [session])
        self.rejected(after + ["passkey", "hooks"], [])
        self.rejected(after + ["passkey", "hooks"], hooks["passkey"]["hooks"] + [session])
        self.rejected(after + ["passkey", "hooks"], [guard])
        self.rejected(after + ["passkey"], delete=True)
        self.rejected(after + ["password"], {"hooks": [guard]})
        self.rejected(after + ["hooks"], [guard])
        for method in ["code", "passkey"]:
            config = after + [method, "hooks", 0, "config"]
            self.rejected(config + ["method"], "PUT")
            self.rejected(config + ["response", "parse"], False)
            self.rejected(config + ["response", "ignore"], True)
            self.rejected(config + ["auth", "config", "value"], "Bearer fixed")
            self.rejected(config + ["body"], "file:///etc/config/kratos/other.jsonnet")

    # 3.2 (c)-(e)
    def test_disabled_flows_and_lifespans(self):
        flows = ["selfservice", "flows"]
        for name in ["recovery", "verification"]:
            self.rejected(flows + [name, "enabled"], True)
            self.rejected(flows + [name], delete=True)
        for name in ["registration", "login"]:
            for value in ["10m", "600s", "soon", 3600, None]:
                self.rejected(flows + [name, "lifespan"], value)
            self.rejected(flows + [name, "lifespan"], delete=True)
        code = ["selfservice", "methods", "code", "config", "lifespan"]
        for value in ["9m59s", "10m1s", "1h", None]:
            self.rejected(code, value)
        self.rejected(code, delete=True)

    # 3.2 (f)-(g)
    def test_courier_contract_and_log_redaction(self):
        courier = ["courier"]
        request = courier + ["http", "request_config"]
        self.rejected(courier + ["delivery_strategy"], "smtp")
        self.rejected(courier + ["message_retries"], delete=True)
        self.rejected(courier + ["message_retries"], "5")
        self.rejected(courier + ["message_retries"], True)
        self.rejected(request + ["url"], delete=True)
        for url in ["", "   ", "http://127.0.0.1:8083/courier/messages",
                    "https://mail.internal/courier/messages"]:
            self.rejected(request + ["url"], url)
        self.rejected(request + ["method"], "PUT")
        self.rejected(request + ["body"], "file:///etc/config/kratos/other.jsonnet")
        self.rejected(request + ["auth", "config", "value"], "Bearer fixed")
        self.rejected(["log", "leak_sensitive_values"], True)

    def test_the_code_lifespan_is_the_one_emumet_mail_uses(self):
        source = (ROOT / "kernel/src/entity/auth_mail.rs").read_text()
        seconds = re.search(r"AUTH_MAIL_CODE_TTL[^=]*=\s*[\w:]*seconds\((\d+)\)", source)
        self.assertEqual(int(seconds.group(1)), 600)
        self.assertEqual(self.config["selfservice"]["methods"]["code"]["config"]["lifespan"], "10m")

    def test_post_relay_config_differs_from_production_only_in_the_fixture_parts(self):
        fixture = json.loads((ROOT / "e2e/post-relay/kratos.yml").read_text())
        expected = copy.deepcopy(self.config)
        expected["serve"] = fixture["serve"]
        selfservice = expected["selfservice"]
        # Kratos cannot reach Emumet from the bridge network of this stack.
        del selfservice["flows"]["settings"]["after"]
        selfservice["default_browser_return_url"] = "http://127.0.0.1:3000/"
        selfservice["flows"]["registration"]["ui_url"] = "http://127.0.0.1:3000/registration"
        selfservice["flows"]["login"]["ui_url"] = "http://127.0.0.1:3000/login"
        selfservice["flows"]["registration"]["after"] = {"code": {"hooks": [{"hook": "session"}]}}
        selfservice["methods"]["passkey"]["config"]["rp"] = (
            fixture["selfservice"]["methods"]["passkey"]["config"]["rp"])
        expected["identity"]["schemas"][0]["url"] = "file:///etc/e2e/identity.schema.json"
        request = expected["courier"]["http"]["request_config"]
        request["url"] = fixture["courier"]["http"]["request_config"]["url"]
        request["body"] = "file:///etc/e2e/courier.jsonnet"
        request["auth"]["config"]["value"] = (
            "Bearer post-relay-e2e-courier-fixture-not-a-secret")
        self.assertEqual(fixture, expected)

    def test_a_passkey_change_is_judged_before_and_reported_after_it_is_persisted(self):
        after = ["selfservice", "flows", "settings", "after"]
        hooks = self.config["selfservice"]["flows"]["settings"]["after"]["passkey"]["hooks"]
        before, persisted = hooks
        self.rejected(after, delete=True)
        self.rejected(after + ["passkey"], delete=True)
        for wrong in [[], [before], [persisted], [persisted, before], [before, before],
                      [before, {"hook": "session"}], [before, persisted, {"hook": "session"}]]:
            self.rejected(after + ["passkey", "hooks"], wrong)
        self.rejected(after + ["hooks"], hooks)
        self.rejected(after + ["totp"], {"hooks": hooks})
        for index, parse in [(0, True), (1, False)]:
            config = after + ["passkey", "hooks", index, "config"]
            self.rejected(after + ["passkey", "hooks", index, "hook"], "session")
            self.rejected(config + ["method"], "PUT")
            self.rejected(config + ["url"], "http://127.0.0.1:8083/auth-settings/hook")
            self.rejected(config + ["url"], "http://127.0.0.1:8083/auth-settings/hook/persisted")
            self.rejected(config + ["body"], "file:///etc/config/kratos/other.jsonnet")
            self.rejected(config + ["body"], delete=True)
            self.rejected(config + ["response", "parse"], not parse)
            self.rejected(config + ["response", "ignore"], True)
            self.rejected(config + ["auth", "config", "value"], "Bearer fixed")
            self.rejected(config + ["auth"], delete=True)

    def test_every_settings_method_keeps_exactly_its_hooks(self):
        after = ["selfservice", "flows", "settings", "after"]
        settings = self.config["selfservice"]["flows"]["settings"]["after"]
        self.assertEqual(
            {name: [(hook["config"]["url"], hook["config"]["response"]["parse"])
                    for hook in entry["hooks"]] for name, entry in settings.items()},
            {"passkey": [(SETTINGS_URL, True), (SETTINGS_URL + "/persisted", False)],
             "totp": [(SETTINGS_URL, True), (SETTINGS_URL + "/persisted", False)],
             "lookup_secret": [(SETTINGS_URL, True)]})
        bodies = {"passkey": "passkey", "totp": "totp", "lookup_secret": "lookup-secret"}
        for name, entry in settings.items():
            hooks = entry["hooks"]
            self.rejected(after + [name], delete=True)
            self.rejected(after + [name, "hooks"], [])
            self.rejected(after + [name, "hooks"], hooks + [hooks[-1]])
            for index, hook in enumerate(hooks):
                request = after + [name, "hooks", index, "config"]
                url = hook["config"]["url"]
                parse = hook["config"]["response"]["parse"]
                self.assertEqual(
                    hook["config"]["body"],
                    "file:///etc/config/kratos/settings-hook-%s.jsonnet" % bodies[name])
                for wrong in [url + "/other", url.replace("8082", "8083")]:
                    self.rejected(request + ["url"], wrong)
                for other in set(bodies) - {name}:
                    self.rejected(
                        request + ["body"],
                        "file:///etc/config/kratos/settings-hook-%s.jsonnet" % bodies[other])
                for key in ["url", "body", "response", "auth", "method"]:
                    self.rejected(request + [key], delete=True)
                self.rejected(request + ["response", "parse"], not parse)
                self.rejected(request + ["response", "ignore"], True)

    def test_the_post_relay_web_config_only_adds_the_settings_hook(self):
        directory = ROOT / "e2e/post-relay"
        fixture = json.loads((directory / "kratos.yml").read_text())
        web = json.loads((directory / "kratos.web.yml").read_text())
        added = web["selfservice"]["flows"]["settings"].pop("after")
        self.assertEqual(web, fixture)
        expected = copy.deepcopy(self.config["selfservice"]["flows"]["settings"]["after"])
        for entry in expected.values():
            for hook in entry["hooks"]:
                request = hook["config"]
                request["auth"]["config"]["value"] = (
                    "Bearer post-relay-e2e-settings-hook-fixture-not-a-secret")
                request["body"] = request["body"].replace("/etc/config/kratos/", "/etc/e2e/")
        self.assertEqual(added, expected)

    def test_secrets_are_rendered_only_in_copy_and_transport_is_restricted(self):
        for url, courier in [(HOOK_URL, COURIER_URL),
                             ("https://guard.internal/registration/pre-persist",
                              "https://mail.internal/courier/messages")]:
            config = render(self.config, KEY, url, COURIER_KEY, courier, SETTINGS_KEY)
            settings = [hook for entry in
                        config["selfservice"]["flows"]["settings"]["after"].values()
                        for hook in entry["hooks"]]
            self.assertEqual(len(settings), 5)
            for hook in settings:
                self.assertEqual(hook["config"]["auth"]["config"]["value"],
                                 "Bearer " + SETTINGS_KEY)
            for method in ["code", "passkey"]:
                hook = config["selfservice"]["flows"]["registration"]["after"][method]["hooks"][0]["config"]
                self.assertEqual(hook["auth"]["config"]["value"], "Bearer " + KEY)
                self.assertEqual(hook["url"], url)
            request = config["courier"]["http"]["request_config"]
            self.assertEqual(request["auth"]["config"]["value"], "Bearer " + COURIER_KEY)
            self.assertEqual(request["url"], courier)
        self.assertEqual(
            validate_contract(self.config)[0]["auth"]["config"]["value"], PLACEHOLDER)
        self.assertEqual(
            self.config["courier"]["http"]["request_config"]["auth"]["config"]["value"],
            COURIER_PLACEHOLDER)

        for entry in self.config["selfservice"]["flows"]["settings"]["after"].values():
            for hook in entry["hooks"]:
                self.assertEqual(
                    hook["config"]["auth"]["config"]["value"], SETTINGS_HOOK_PLACEHOLDER)
        remote = "https://emumet.internal/auth-settings/hook"
        config = render(self.config, KEY, HOOK_URL, COURIER_KEY, COURIER_URL, SETTINGS_KEY, remote)
        self.assertEqual(
            {name: [hook["config"]["url"] for hook in entry["hooks"]] for name, entry in
             config["selfservice"]["flows"]["settings"]["after"].items()},
            {"passkey": [remote, remote + "/persisted"], "totp": [remote, remote + "/persisted"],
             "lookup_secret": [remote]})

        def refused(secret=KEY, url=HOOK_URL, courier_secret=COURIER_KEY, courier=COURIER_URL,
                    settings_secret=SETTINGS_KEY, settings=SETTINGS_URL):
            with self.assertRaises(ValueError):
                render(self.config, secret, url, courier_secret, courier,
                       settings_secret, settings)

        for scheme_url in ["http://guard.internal{}", "http://localhost{}",
                           "https://user:password@guard.internal{}",
                           "https://guard.internal{}?key=secret",
                           "https://guard.internal{}#fragment", "file://{}"]:
            with self.subTest(url=scheme_url):
                refused(url=scheme_url.format("/registration/pre-persist"))
                refused(courier=scheme_url.format("/courier/messages"))
                refused(settings=scheme_url.format("/auth-settings/hook"))
        refused(url=COURIER_URL)
        refused(courier=HOOK_URL)
        refused(settings=COURIER_URL)
        for bad in ["short", "with a space" * 10, "a" * 40 + "\n", "é" * 40]:
            with self.subTest(secret="invalid"):
                refused(secret=bad)
                refused(courier_secret=bad)
                refused(settings_secret=bad)
        refused(courier_secret=KEY)
        refused(settings_secret=KEY)
        refused(settings_secret=COURIER_KEY)

    def test_runtime_output_is_private_never_overwritten_and_secrets_are_not_logged(self):
        with tempfile.TemporaryDirectory() as temp:
            key = "unlogged-test-only-secret-" * 3
            courier_key = "unlogged-test-only-courier-" * 3
            settings_key = "unlogged-test-only-settings-" * 3
            secret, courier = Path(temp) / "secret", Path(temp) / "courier"
            settings = Path(temp) / "settings"
            output = Path(temp) / "runtime.json"
            for path, value in [(secret, key), (courier, courier_key), (settings, settings_key)]:
                path.write_text(value)
                path.chmod(0o600)
            command = [sys.executable, str(ROOT / "tools/render_registration_kratos.py"),
                       "--secret-file", str(secret), "--courier-secret-file", str(courier),
                       "--settings-hook-secret-file", str(settings), "--output", str(output)]

            def assert_silent(result):
                self.assertNotIn(key, result.stdout + result.stderr)
                self.assertNotIn(courier_key, result.stdout + result.stderr)
                self.assertNotIn(settings_key, result.stdout + result.stderr)

            courier.chmod(0o640)
            result = subprocess.run(command, capture_output=True, text=True, check=False)
            self.assertNotEqual(result.returncode, 0)
            assert_silent(result)
            self.assertFalse(output.exists())
            courier.chmod(0o600)
            result = subprocess.run(command, capture_output=True, text=True, check=True)
            assert_silent(result)
            self.assertEqual(output.stat().st_mode & 0o777, 0o600)
            initial = output.read_bytes()
            result = subprocess.run(command, capture_output=True, text=True, check=False)
            self.assertNotEqual(result.returncode, 0)
            assert_silent(result)
            self.assertEqual(output.read_bytes(), initial)


if __name__ == "__main__":
    unittest.main()
