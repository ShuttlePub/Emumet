"""Render the production contract with fixture transport/addresses, plus the test-only variants."""
import copy
import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("renderer", ROOT / "tools/render_registration_kratos.py")
renderer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(renderer)

config = renderer.render(json.loads(renderer.TEMPLATE.read_text()),
                         "fixture-only-guard-secret-at-least-32-bytes",
                         "http://127.0.0.1:19481/registration/pre-persist",
                         "fixture-only-courier-secret-at-least-32-bytes",
                         "http://127.0.0.1:19482/courier/messages",
                         "fixture-only-settings-hook-secret-at-least-32-bytes",
                         # The E4 listener itself: the courier proxy would drop the answer body.
                         "http://127.0.0.1:19483/auth-settings/hook")
config["serve"]["public"].update({"base_url": "http://127.0.0.1:19433/", "host": "127.0.0.1", "port": 19433})
config["serve"]["admin"].update({"base_url": "http://127.0.0.1:19434/", "host": "127.0.0.1", "port": 19434})
# Without a fixed secret every Kratos start makes its own, and codes sent before a restart of a
# test would be refused as invalid instead of reaching the guard.
config["secrets"] = {"default": ["fixture-only-kratos-secret-at-least-32-bytes"]}

# Login and registration flows that expire during a test (R0 3).
flow1m = copy.deepcopy(config)
for name in ("registration", "login"):
    flow1m["selfservice"]["flows"][name]["lifespan"] = "1m"

# A schema without the verification extension: the hook must see the address as unverified.
schema = json.loads((ROOT / "ory/kratos/identity.schema.json").read_text())
del schema["properties"]["traits"]["properties"]["email"]["ory.sh/kratos"]["verification"]
unverified = copy.deepcopy(config)
unverified["identity"]["schemas"][0]["url"] = "file:///runtime/identity-unverified.json"

# The guard removed: the negative canary must notice it.
nohook = copy.deepcopy(config)
nohook["selfservice"]["flows"]["registration"]["after"]["code"]["hooks"] = [{"hook": "session"}]

# Passkeys added after a code alone, which the settings hook refuses, to judge the sessions (E5).
nosettingshook = copy.deepcopy(config)
del nosettingshook["selfservice"]["flows"]["settings"]["after"]

runtime = Path(__file__).resolve().parent / "runtime"
runtime.mkdir(exist_ok=True)
files = {
    "guarded.json": config,
    "kratos.json": config,
    "kratos-flow1m.json": flow1m,
    "kratos-unverified.json": unverified,
    "kratos-nohook.json": nohook,
    "kratos-nosettingshook.json": nosettingshook,
    "identity-unverified.json": schema,
}
for name, value in files.items():
    (runtime / name).write_text(json.dumps(value, indent=2) + "\n")
