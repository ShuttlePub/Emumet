#!/usr/bin/env python3
"""Render a secret-bearing runtime Kratos config without putting a key in argv/git."""
import argparse
import copy
import ipaddress
import json
import os
from pathlib import Path
import re
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
TEMPLATE = ROOT / "ory/kratos/kratos.yml"
HOOK_BODIES = {
    "code": "file:///etc/config/kratos/registration-hook.jsonnet",
    "passkey": "file:///etc/config/kratos/registration-hook-passkey.jsonnet",
}
COURIER_BODY = "file:///etc/config/kratos/courier.jsonnet"
COURIER_URL_PLACEHOLDER = "http://127.0.0.1:8082/courier/messages"
PLACEHOLDER = "__EMUMET_REGISTRATION_GUARD_BEARER__"
COURIER_PLACEHOLDER = "__EMUMET_AUTH_MAIL_COURIER_BEARER__"
SETTINGS_HOOK_URL_PLACEHOLDER = "http://127.0.0.1:8082/auth-settings/hook"
# The second hook, called after the change is persisted, is the first one's address plus this.
SETTINGS_HOOK_PERSISTED_SUFFIX = "/persisted"
# The hooks of each settings method, in order: (address suffix, response.parse).
# Kratos runs a hook that parses the response before it persists and any other one after.
SETTINGS_BEFORE = ("", True)
SETTINGS_AFTER = (SETTINGS_HOOK_PERSISTED_SUFFIX, False)
SETTINGS_HOOKS = {
    "passkey": (SETTINGS_BEFORE, SETTINGS_AFTER),
    "totp": (SETTINGS_BEFORE, SETTINGS_AFTER),
    "lookup_secret": (SETTINGS_BEFORE,),
}
SETTINGS_HOOK_BODIES = {
    "passkey": "file:///etc/config/kratos/settings-hook-passkey.jsonnet",
    "totp": "file:///etc/config/kratos/settings-hook-totp.jsonnet",
    "lookup_secret": "file:///etc/config/kratos/settings-hook-lookup-secret.jsonnet",
}
SETTINGS_HOOK_PLACEHOLDER = "__EMUMET_AUTH_SETTINGS_HOOK_BEARER__"
REGISTRATION_METHODS = {"code", "passkey"}
DISABLED_METHODS = {"password", "oidc", "webauthn", "link", "profile"}
SECOND_FACTORS = {"totp", "lookup_secret"}
CODE_TTL_SECONDS = 600
DURATION_UNITS = {"ns": 1e-9, "us": 1e-6, "µs": 1e-6, "ms": 1e-3, "s": 1, "m": 60, "h": 3600}
DURATION_PART = re.compile(r"(\d+(?:\.\d+)?)(ns|us|µs|ms|s|m|h)")


def duration_seconds(value):
    """A Go duration such as `10m` or `1h30m`."""
    if not isinstance(value, str) or not re.fullmatch(f"(?:{DURATION_PART.pattern})+", value):
        raise ValueError("flow and code lifespans must be explicit durations")
    return sum(float(number) * DURATION_UNITS[unit] for number, unit in DURATION_PART.findall(value))


def api_key(value):
    return {"type": "api_key", "config": {"name": "Authorization", "in": "header", "value": value}}


def guard_hook(hook, method):
    config = hook["config"]
    if (hook["hook"] != "web_hook" or config["method"] != "POST"
            or config["body"] != HOOK_BODIES[method]
            or config["response"] != {"parse": True, "ignore": False}
            or config["auth"] != api_key(PLACEHOLDER)):
        raise ValueError("registration guard contract changed")
    return config


def settings_hooks(flows):
    """A credential change is persisted only after Emumet judged it; Emumet is also told when a
    passkey or an authenticator app has been persisted.

    Returns the hook configurations with the address suffix of each.
    """
    after = flows["settings"]["after"]
    if set(after) != set(SETTINGS_HOOKS) or any(set(after[name]) != {"hooks"} for name in after):
        raise ValueError("settings after hooks must be exactly those of passkey, totp and lookup_secret")
    configs = []
    for name, expected in SETTINGS_HOOKS.items():
        hooks = after[name]["hooks"]
        if len(hooks) != len(expected):
            raise ValueError("settings requires the hooks before and after persisting")
        for hook, (suffix, parse) in zip(hooks, expected):
            config = hook["config"]
            if (hook["hook"] != "web_hook" or config["method"] != "POST"
                    or config["url"] != SETTINGS_HOOK_URL_PLACEHOLDER + suffix
                    or config["body"] != SETTINGS_HOOK_BODIES[name]
                    or config["response"] != {"parse": parse, "ignore": False}
                    or config["auth"] != api_key(SETTINGS_HOOK_PLACEHOLDER)):
                raise ValueError("settings hook contract changed")
            configs.append((config, suffix))
    return configs


def validate_methods(methods):
    for name, method in methods.items():
        if name not in REGISTRATION_METHODS | SECOND_FACTORS and method.get("enabled", False):
            raise ValueError("only code and passkey registration are accepted by this contract")
    if any(methods[name].get("enabled") is not False for name in DISABLED_METHODS):
        raise ValueError("password, oidc, webauthn, link and profile must be explicitly disabled")
    if not all(methods[name].get("enabled") for name in REGISTRATION_METHODS):
        raise ValueError("code and passkey must be enabled")
    if methods["code"].get("passwordless_enabled") is not True:
        raise ValueError("code must be a passwordless sign-up method")


def validate_contract(config):
    """Adding a registration method requires matching pre-persist coverage first."""
    selfservice = config["selfservice"]
    validate_methods(selfservice["methods"])
    flows = selfservice["flows"]
    after = flows["registration"]["after"]
    if set(after) != REGISTRATION_METHODS:
        raise ValueError("registration after hooks must be exactly the guarded methods")
    code, passkey = after["code"]["hooks"], after["passkey"]["hooks"]
    if len(code) != 2 or code[1] != {"hook": "session"} or len(passkey) != 1:
        raise ValueError("registration requires the method-specific guard hook")
    hooks = [guard_hook(code[0], "code"), guard_hook(passkey[0], "passkey")]
    settings_hooks(flows)
    if any(flows[name].get("enabled") is not False for name in ("recovery", "verification")):
        raise ValueError("recovery and verification must be disabled")
    if any(duration_seconds(flows[name].get("lifespan")) <= CODE_TTL_SECONDS
           for name in ("registration", "login")):
        raise ValueError("flows must outlive the code")
    if duration_seconds(selfservice["methods"]["code"]["config"]["lifespan"]) != CODE_TTL_SECONDS:
        raise ValueError("the code lifespan must be exactly 600 seconds")
    courier = config["courier"]
    request = courier["http"]["request_config"]
    retries = courier.get("message_retries")
    if (courier.get("delivery_strategy") != "http" or request["url"] != COURIER_URL_PLACEHOLDER
            or request["method"] != "POST" or request["body"] != COURIER_BODY
            or request["auth"] != api_key(COURIER_PLACEHOLDER)
            or type(retries) is not int):
        raise ValueError("courier contract changed")
    if config.get("log", {}).get("leak_sensitive_values", False) is not False:
        raise ValueError("sensitive values must not be logged")
    return hooks


def validate_url(value, path="/registration/pre-persist"):
    url = urlsplit(value)
    if (not url.hostname or url.username or url.password or url.query or url.fragment
            or url.path != path):
        raise ValueError("URL must name the private endpoint")
    loopback = False
    try:
        loopback = ipaddress.ip_address(url.hostname).is_loopback
    except ValueError:
        pass
    if url.scheme != "https" and not (url.scheme == "http" and loopback):
        raise ValueError("non-loopback transport requires HTTPS")


def validate_secret(secret):
    if len(secret) < 32 or not all(33 <= ord(c) <= 126 for c in secret):
        raise ValueError("secrets must contain at least 32 visible ASCII bytes")


def render(config, secret, hook_url, courier_secret, courier_url,
           settings_secret, settings_url=SETTINGS_HOOK_URL_PLACEHOLDER):
    for value in (secret, courier_secret, settings_secret):
        validate_secret(value)
    if len({secret, courier_secret, settings_secret}) != 3:
        raise ValueError("the guard, courier and settings hook secrets must differ")
    validate_url(hook_url)
    validate_url(courier_url, "/courier/messages")
    validate_url(settings_url, "/auth-settings/hook")
    config = copy.deepcopy(config)
    for hook in validate_contract(config):
        hook["url"] = hook_url
        hook["auth"]["config"]["value"] = "Bearer " + secret
    for settings, suffix in settings_hooks(config["selfservice"]["flows"]):
        settings["url"] = settings_url + suffix
        settings["auth"]["config"]["value"] = "Bearer " + settings_secret
    request = config["courier"]["http"]["request_config"]
    request["url"] = courier_url
    request["auth"]["config"]["value"] = "Bearer " + courier_secret
    return config


def read_secret(path):
    if path.stat().st_mode & 0o077:
        raise ValueError("secret files must not be group/world-readable")
    return path.read_text(encoding="ascii").strip()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--secret-file", type=Path, required=True)
    parser.add_argument("--courier-secret-file", type=Path, required=True)
    parser.add_argument("--settings-hook-secret-file", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--hook-url", default="http://127.0.0.1:8081/registration/pre-persist")
    parser.add_argument("--courier-url", default=COURIER_URL_PLACEHOLDER)
    parser.add_argument("--settings-hook-url", default=SETTINGS_HOOK_URL_PLACEHOLDER)
    args = parser.parse_args()
    try:
        config = render(json.loads(TEMPLATE.read_text()),
                        read_secret(args.secret_file), args.hook_url,
                        read_secret(args.courier_secret_file), args.courier_url,
                        read_secret(args.settings_hook_secret_file), args.settings_hook_url)
        args.output.parent.mkdir(parents=True, exist_ok=True)
        # Refuse overwriting another file; output contains a bearer credential.
        fd = os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as output:
            json.dump(config, output, indent=2)
            output.write("\n")
    except (ValueError, OSError, KeyError, TypeError, UnicodeError):
        parser.exit(1, "Could not render guarded Kratos config; check contract, key file and output path.\n")
    print("Rendered guarded Kratos config (secret omitted).")


if __name__ == "__main__":
    main()
