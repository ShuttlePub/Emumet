"""git hook（.githooks/）の L2 試験。

保証: hook は期限の中で本体と全子孫を止めて exit 0、確定した検査の失敗は exit 1。
repo を書き換えず、ファイルを作らない。実の toolchain は使わず、偽の rustup・cargo・rustfmt を使う。
期限は監督の内部の引数で短くする。使い方と動作は docs/git-hooks.md。
"""

import os
import pathlib
import re
import shutil
import signal
import subprocess
import tempfile
import time
import unittest

REPO = pathlib.Path(__file__).resolve().parents[2]
HOOKS = REPO / ".githooks"
GIT = shutil.which("git")
TIMEOUT = shutil.which("timeout")
ZERO = "0" * 40

# 打ち切る回の期限（ms）: TERM は 2.0 秒、KILL は 2.5 秒、期限は 4 秒。
SHORT = (4000, 2000, 1500, 500)
# 打ち切らない回。遅い CI でも期限に当たらない長さにする。
LONG = (60000, 10000, 5000, 4500)

FAKE_RUSTUP = """#!/usr/bin/env bash
echo "rustup $*" >>"$FAKE_LOG"
[[ ${FAKE_PATH_RUSTUP:-} == fail ]] && exit 1
eval "${FAKE_RUSTUP:-}"
[[ -x $FAKE_TOOLCHAIN/${!#} ]] || exit 1
printf '%s\\n' "$FAKE_TOOLCHAIN/${!#}"
"""

FAKE_FALLBACK_RUSTUP = """#!/usr/bin/env bash
echo "fallback-rustup $*" >>"$FAKE_LOG"
[[ ${FAKE_FALLBACK:-} == fail ]] && exit 1
printf '%s\\n' "$FAKE_TOOLCHAIN/${!#}"
"""

FAKE_RUSTC = """#!/usr/bin/env bash
echo "rustc ${FAKE_RUSTC_VERSION:-1.97.0} (fake)"
"""

FAKE_CARGO = """#!/usr/bin/env bash
case "$*" in
  --version) echo "cargo ${FAKE_CARGO_VERSION:-1.97.0} (fake)"; exit ;;
  "clippy -V") echo "clippy 0.1.${FAKE_CLIPPY_MINOR:-97} (fake)"; exit ;;
  "fmt --version") echo "rustfmt ${FAKE_CARGO_FMT_VERSION:-1.9.0}-stable (fake)"; exit ;;
esac
echo "cargo[$0] RUSTC_WRAPPER=${RUSTC_WRAPPER-unset} $*" >>"$FAKE_LOG"
case $1 in
  fmt) eval "${FAKE_FMT:-}" ;;
  clippy) eval "${FAKE_CLIPPY:-}" ;;
  test) eval "${FAKE_OPENAPI:-echo 'test result: ok. 1 passed; 0 failed'}" ;;
esac
"""

FAKE_RUSTFMT = """#!/usr/bin/env bash
if [[ $1 == --version ]]; then echo "rustfmt 1.9.0-stable (fake)"; exit; fi
echo "rustfmt[$0] RUSTC_WRAPPER=${RUSTC_WRAPPER-unset} $*" >>"$FAKE_LOG"
data=$(cat; echo .)
data=${data%.}
eval "${FAKE_RUSTFMT:-}"
[[ $data == *SYNTAX* ]] && exit 1
printf %s "${data//UNFORMATTED/FORMATTED}"
"""

# step の中から別の repo を作り、hook の repo が変わらないことを確かめる。
PROBE = """
snapshot() {
  GIT_OPTIONAL_LOCKS=0 git -C "$PROBE_MAIN" rev-parse HEAD
  GIT_OPTIONAL_LOCKS=0 git -C "$PROBE_MAIN" for-each-ref
  sha256sum "$PROBE_MAIN/.git/index" "$PROBE_MAIN/.git/config"
}
before=$(snapshot)
other=$(mktemp -d "$PROBE_DIR/other.XXXXXX")
git -C "$other" init -q >&2
git -C "$other" commit -q --allow-empty -m probe >&2
if [[ $(git -C "$other" rev-parse --show-toplevel) == "$(realpath "$other")" &&
  -z ${GIT_INDEX_FILE+x} && $(snapshot) == "$before" ]]; then
  echo PROBE-OK >>"$FAKE_LOG"
else
  echo PROBE-NG >>"$FAKE_LOG"
fi
"""


def write_executable(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    path.chmod(0o755)


class HookTestCase(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.tmp = pathlib.Path(temporary.name).resolve()
        self.bin = self.tmp / "bin"
        self.toolchain = self.tmp / "toolchain" / "bin"
        self.repo = self.tmp / "repo"
        self.log = self.tmp / "calls.log"
        self.pids = self.tmp / "pids"
        for name in ("home", "cargo-home", "tmpdir"):
            (self.tmp / name).mkdir()
        write_executable(self.bin / "rustup", FAKE_RUSTUP)
        write_executable(self.toolchain / "rustc", FAKE_RUSTC)
        write_executable(self.toolchain / "cargo", FAKE_CARGO)
        write_executable(self.toolchain / "rustfmt", FAKE_RUSTFMT)
        for name in ("cargo-clippy", "cargo-fmt", "clippy-driver"):
            write_executable(self.toolchain / name, "#!/usr/bin/env bash\n")
        (self.tmp / "gitconfig").write_text(
            "[user]\n\tname = hook-test\n\temail = hook-test@example.invalid\n"
            "[init]\n\tdefaultBranch = main\n"
        )
        self.env = {
            "PATH": f"{self.bin}{os.pathsep}{os.environ['PATH']}",
            "HOME": str(self.tmp / "home"),
            "CARGO_HOME": str(self.tmp / "cargo-home"),
            "TMPDIR": str(self.tmp / "tmpdir"),
            "GIT_CONFIG_GLOBAL": str(self.tmp / "gitconfig"),
            "GIT_CONFIG_NOSYSTEM": "1",
            "LANG": "C.UTF-8",
            "FAKE_LOG": str(self.log),
            "FAKE_TOOLCHAIN": str(self.toolchain),
            "PIDS": str(self.pids),
        }

    # --- repo ---

    def git(self, *args, cwd=None, check=True, env=None):
        return subprocess.run(
            [GIT, *args],
            cwd=cwd or self.repo,
            env={**self.env, **(env or {})},
            check=check,
            capture_output=True,
            text=True,
            timeout=60,
        )

    def write(self, relative, text, repo=None):
        path = (repo or self.repo) / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)

    def commit(self, relative, text, message="change"):
        self.write(relative, text)
        self.git("add", "--", relative)
        self.git("commit", "-q", "--no-verify", "-m", message)
        return self.head()

    def head(self, cwd=None):
        return self.git("rev-parse", "HEAD", cwd=cwd).stdout.strip()

    def create_repo(self, hooks=True):
        """origin/main に最初の commit がある repo。hooks=True なら .githooks を含めて有効にする。"""
        origin = self.tmp / "origin.git"
        self.git("init", "-q", "--bare", str(origin), cwd=self.tmp)
        self.git("init", "-q", str(self.repo), cwd=self.tmp)
        self.write("rust-toolchain.toml", '[toolchain]\nchannel = "1.97.0"\n')
        self.write("README.md", "readme\n")
        self.write("openapi.json", "{}\n")
        self.write("server/src/main.rs", "fn main() {}\n")
        self.write("kernel/src/lib.rs", "// kernel\n")
        if hooks:
            shutil.copytree(HOOKS, self.repo / ".githooks")
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "base")
        self.git("remote", "add", "origin", str(origin))
        self.git("push", "-q", "origin", "main")
        self.git("remote", "set-head", "origin", "main")
        if hooks:
            self.git("config", "core.hooksPath", ".githooks")

    def push_line(self, local=None, remote=ZERO, ref="refs/heads/topic"):
        return f"{ref} {local or self.head()} {ref} {remote}\n"

    def rust_commit(self):
        self.commit("server/src/main.rs", "fn main() {} // change\n")
        return self.push_line()

    # --- hook の起動 ---

    def supervisor_command(self, hook, limits, t0=None):
        start = int(time.time() * 1_000_000) if t0 is None else t0
        script = self.repo / ".githooks" / "lib" / "supervise.sh"
        return ["bash", str(script), hook, str(start), *map(str, limits)]

    def hook(self, name, limits=LONG, stdin="", env=None, cwd=None, t0=None, stderr=subprocess.PIPE):
        started = time.monotonic()
        result = subprocess.run(
            self.supervisor_command(name, limits, t0),
            cwd=cwd or self.repo,
            env={**self.env, **(env or {})},
            input=stdin.encode(),
            stdout=subprocess.PIPE,
            stderr=stderr,
            timeout=120,
        )
        result.elapsed = time.monotonic() - started
        result.text = (result.stderr or b"").decode(errors="replace")
        return result

    def calls(self):
        return self.log.read_text() if self.log.exists() else ""

    def step_calls(self):
        return [line for line in self.calls().splitlines() if line.startswith("cargo[")]

    def assert_ok(self, result):
        self.assertEqual(result.returncode, 0, result.text)
        self.assertRegex(result.text, r"githooks pre-(commit|push): ok ")

    def assert_skip(self, result, reason=""):
        self.assertEqual(result.returncode, 0, result.text)
        self.assertRegex(result.text, r"githooks pre-(commit|push): skip（.*" + re.escape(reason))

    def assert_cut(self, result, limits=SHORT):
        self.assertEqual(result.returncode, 0, result.text)
        self.assertIn("打ち切り", result.text)
        self.assertLess(result.elapsed, limits[0] / 1000)

    def alive(self, pid):
        try:
            stat = pathlib.Path(f"/proc/{pid}/stat").read_text()
        except (FileNotFoundError, ProcessLookupError):
            return False
        return stat.rsplit(")", 1)[1].split()[0] != "Z"

    def wait_until(self, condition, limit=5.0):
        deadline = time.monotonic() + limit
        while not condition():
            self.assertLess(time.monotonic(), deadline, "条件が成り立たない")
            time.sleep(0.05)  # wait-ok: a

    def recorded_pids(self):
        return [int(line) for line in self.pids.read_text().split()] if self.pids.exists() else []

    def assert_descendants_stopped(self, count):
        pids = self.recorded_pids()
        self.assertEqual(len(pids), count, "偽の子孫が起動していない")
        self.wait_until(lambda: not any(map(self.alive, pids)), limit=2.0)


# TERM を無視する孫と、別の session に逃げる孫。どちらも PID を記録してから眠る。
IGNORES_TERM = """bash -c 'trap "" TERM; echo $$ >>"$PIDS"; sleep 30' & """  # wait-ok: b
ESCAPES = """setsid bash -c 'echo $$ >>"$PIDS"; exec sleep 30' >/dev/null 2>&1 & """  # wait-ok: b
HANG = "sleep 30"  # wait-ok: b


class SupervisorTests(HookTestCase):
    def setUp(self):
        super().setUp()
        self.create_repo()
        self.line = self.rust_commit()

    def test_success_failure_skip_and_internal_error(self):
        self.assert_ok(self.hook("pre-push", stdin=self.line))
        failed = self.hook("pre-push", stdin=self.line, env={"FAKE_CLIPPY": "echo bad; exit 1"})
        self.assertEqual(failed.returncode, 1, failed.text)
        self.assertIn("fail（clippy）", failed.text)
        self.assertIn("bad", failed.text)
        self.assertIn("GITHOOKS_SKIP=clippy", failed.text)
        self.assert_skip(self.hook("pre-push", stdin=self.line, env={"GITHOOKS_SKIP": "all"}))
        (self.repo / ".githooks" / "config.sh").write_text("exit 2\n")
        broken = self.hook("pre-push", stdin=self.line)
        self.assertEqual(broken.returncode, 0, broken.text)
        self.assertIn("内部の誤り（exit 2）", broken.text)

    def test_long_step_is_cut(self):
        result = self.hook("pre-push", SHORT, self.line, env={"FAKE_CLIPPY": HANG})
        self.assert_cut(result)
        self.assertIn("clippy --locked -p kernel", self.calls())

    def test_cut_stops_term_ignoring_and_escaped_descendants(self):
        for name, script, count in (
            ("ignores TERM", IGNORES_TERM, 1),
            ("new session", ESCAPES, 1),
            ("both", IGNORES_TERM + ESCAPES, 2),
        ):
            with self.subTest(name):
                self.pids.unlink(missing_ok=True)
                result = self.hook("pre-push", SHORT, self.line, env={"FAKE_CLIPPY": script + HANG})
                self.assert_cut(result)
                self.assert_descendants_stopped(count)

    def test_interrupt_exits_130_and_stops_descendants(self):
        process = subprocess.Popen(
            self.supervisor_command("pre-push", LONG),
            cwd=self.repo,
            env={**self.env, "FAKE_CLIPPY": ESCAPES + HANG},
            stdin=subprocess.PIPE,
            stderr=subprocess.PIPE,
            preexec_fn=lambda: signal.signal(signal.SIGINT, signal.SIG_DFL),
        )
        self.addCleanup(process.kill)
        process.stdin.write(self.line.encode())
        process.stdin.close()
        self.wait_until(lambda: len(self.recorded_pids()) == 1, limit=30.0)
        process.send_signal(signal.SIGINT)
        text = process.stderr.read().decode()
        self.assertEqual(process.wait(timeout=30), 130, text)
        process.stderr.close()
        self.assertIn("中断しました", text)
        self.assert_descendants_stopped(1)

    def test_slow_target_detection_and_slow_version_probe_are_cut(self):
        write_executable(
            self.tmp / "slow-git" / "git",
            f'#!/usr/bin/env bash\n[[ $1 == status ]] && sleep 30  # wait-ok: b\nexec "{GIT}" "$@"\n',
        )
        slow = {"PATH": f"{self.tmp / 'slow-git'}{os.pathsep}{self.env['PATH']}"}
        self.assert_cut(self.hook("pre-push", SHORT, self.line, env=slow))
        self.assert_cut(self.hook("pre-push", SHORT, self.line, env={"FAKE_RUSTUP": HANG}))
        self.assertEqual(self.step_calls(), [])

    def full_pipe(self):
        """読まれず満杯の pipe。書き込み側は blocking のまま渡す。"""
        reader, writer = os.pipe()
        self.addCleanup(os.close, reader)
        self.addCleanup(os.close, writer)
        os.set_blocking(writer, False)
        filler = 0
        for size in (4096, 1):
            while True:
                try:
                    filler += os.write(writer, b"x" * size)
                except BlockingIOError:
                    break
        os.set_blocking(writer, True)
        return reader, writer, filler

    def test_full_stderr_does_not_delay_any_outcome(self):
        for name, env, status in (
            ("ok", {}, 0),
            ("fail", {"FAKE_CLIPPY": "exit 1"}, 1),
            ("skip", {"GITHOOKS_SKIP": "all"}, 0),
            ("cut", {"FAKE_CLIPPY": IGNORES_TERM + HANG}, 0),
        ):
            with self.subTest(name):
                self.log.unlink(missing_ok=True)
                reader, writer, filler = self.full_pipe()
                result = self.hook("pre-push", SHORT, self.line, env=env, stderr=writer)
                self.assertEqual(result.returncode, status)
                self.assertLess(result.elapsed, SHORT[0] / 1000)
                os.set_blocking(reader, False)
                written = b""
                while True:
                    try:
                        written += os.read(reader, 65536)
                    except BlockingIOError:
                        break
                self.assertEqual(written, b"x" * filler, "満杯の出力先に書き込まれた")
                if name != "skip":
                    self.assertIn("clippy --locked -p kernel", self.calls())

    def test_shell_diagnostics_do_not_reach_stderr(self):
        result = self.hook("pre-push", SHORT, self.line, env={"FAKE_CLIPPY": IGNORES_TERM + HANG})
        self.assert_cut(result)
        for line in result.text.splitlines():
            self.assertTrue(line.startswith("githooks "), line)

    def test_large_diagnostics_are_limited(self):
        noisy = "head -c 1000000 /dev/zero | tr '\\0' x; echo; echo error; exit 1"
        result = self.hook("pre-push", stdin=self.line, env={"FAKE_CLIPPY": noisy})
        self.assertEqual(result.returncode, 1, result.text[:500])
        self.assertLess(len(result.stderr), 4096 + 1024)
        self.assertIn("error", result.text)

    def test_nothing_starts_without_remaining_time_and_no_zero_timeout(self):
        write_executable(
            self.bin / "timeout",
            f'#!/usr/bin/env bash\necho "timeout $*" >>"$FAKE_LOG"\nexec "{TIMEOUT}" "$@"\n',
        )
        # TERM の時刻まで 0.2 秒を切った回（表示の時間は残る）と、期限も過ぎた回。
        for age, expected in ((1.9, "打ち切り"), (100.0, "")):
            with self.subTest(age=age):
                past = int((time.time() - age) * 1_000_000)
                result = self.hook("pre-push", SHORT, self.line, t0=past)
                self.assertEqual(result.returncode, 0, result.text)
                self.assertIn(expected, result.text)
                self.assertNotIn("rustup", self.calls())
                self.assertEqual(self.step_calls(), [])
        self.assert_ok(self.hook("pre-push", stdin=self.line))
        self.assert_cut(self.hook("pre-push", SHORT, self.line, env={"FAKE_CLIPPY": HANG}))
        durations = []
        for line in self.calls().splitlines():
            if not line.startswith("timeout "):
                continue
            args = line.split()[1:]
            while args[0] in ("-s", "-k"):
                if args[0] == "-k":
                    durations.append(args[1])
                args = args[2:]
            durations.append(args[0])
        self.assertTrue(durations)
        for duration in durations:
            self.assertGreater(float(duration), 0, durations)

    def listing(self):
        roots = (self.repo, self.tmp / "home", self.tmp / "cargo-home", self.tmp / "tmpdir")
        return sorted(str(path) for root in roots for path in root.rglob("*"))

    def test_hooks_create_no_files(self):
        self.write("server/src/lib.rs", "// staged\n")
        self.git("add", "server/src/lib.rs")
        before = self.listing()
        self.assert_ok(self.hook("pre-commit"))
        self.assertEqual(self.listing(), before)
        self.git("commit", "-q", "--no-verify", "-m", "staged")
        line = self.push_line()
        before = self.listing()
        self.assert_ok(self.hook("pre-push", stdin=line))
        self.assert_cut(self.hook("pre-push", SHORT, line, env={"FAKE_CLIPPY": HANG}))
        failed = self.hook("pre-push", stdin=line, env={"FAKE_FMT": "exit 1"})
        self.assertEqual(failed.returncode, 1, failed.text)
        self.assertEqual(self.listing(), before)

    def test_confirmed_failure_stops_before_later_steps(self):
        result = self.hook("pre-push", SHORT, self.line, env={"FAKE_FMT": "exit 1", "FAKE_CLIPPY": HANG})
        self.assertEqual(result.returncode, 1, result.text)
        self.assertNotIn("clippy --locked", self.calls())

    def test_parallel_rustfmt_with_a_difference_and_a_slow_file_is_cut(self):
        self.write("a.rs", "UNFORMATTED\n")
        self.write("b.rs", "SLOW\n")
        self.git("add", "a.rs", "b.rs")
        slow = {"FAKE_RUSTFMT": "[[ $data == *SLOW* ]] && sleep 30"}  # wait-ok: b
        self.assert_cut(self.hook("pre-commit", SHORT, env=slow))


class ToolchainTests(HookTestCase):
    def setUp(self):
        super().setUp()
        self.create_repo()
        self.line = self.rust_commit()

    def test_pinned_tools_win_over_other_versions_on_path(self):
        for name in ("cargo", "rustfmt", "rustc", "cargo-clippy", "cargo-fmt"):
            write_executable(self.bin / name, f'#!/usr/bin/env bash\necho "WRONG {name}" >>"$FAKE_LOG"\n')
        self.assert_ok(self.hook("pre-push", stdin=self.line))
        self.assertNotIn("WRONG", self.calls())
        self.assertIn(f"cargo[{self.toolchain}/cargo]", self.calls())

    def test_mismatch_or_missing_toolchain_skips_without_running_cargo(self):
        for name, env in (
            ("clippy", {"FAKE_CLIPPY_MINOR": "99"}),
            ("rustc", {"FAKE_RUSTC_VERSION": "1.99.0"}),
            ("cargo", {"FAKE_CARGO_VERSION": "1.99.0"}),
            ("cargo fmt", {"FAKE_CARGO_FMT_VERSION": "1.10.0"}),
            ("rustup", {"FAKE_RUSTUP": "exit 1"}),
            ("RUSTC", {"RUSTC": "/nonexistent/rustc"}),
            ("RUSTFMT", {"RUSTFMT": "/nonexistent/rustfmt"}),
        ):
            with self.subTest(name):
                self.assert_skip(self.hook("pre-push", stdin=self.line, env=env))
                self.assertEqual(self.step_calls(), [])
        with self.subTest("cargo-fmt is missing"):
            (self.toolchain / "cargo-fmt").unlink()
            self.assert_skip(self.hook("pre-push", stdin=self.line), "cargo-fmt")
            self.assertEqual(self.step_calls(), [])

    def test_locked_is_used_only_for_clippy_and_test(self):
        self.assert_ok(self.hook("pre-push", stdin=self.line))
        commands = [line.split(" ", 2)[2] for line in self.step_calls()]
        self.assertEqual(
            commands,
            ["fmt --all -- --check"]
            + [
                f"clippy --locked -p {crate} --all-targets -- -D warnings"
                for crate in ("kernel", "application", "driver", "server")
            ]
            + [
                "test --locked -p server --bin server "
                "openapi::tests::openapi_spec_matches_committed_file -- --exact"
            ],
        )

    def test_rustup_fallback_in_cargo_home(self):
        fallback = pathlib.Path(self.env["CARGO_HOME"]) / "bin" / "rustup"
        write_executable(fallback, FAKE_FALLBACK_RUSTUP)
        self.assert_ok(self.hook("pre-push", stdin=self.line))
        self.assertNotIn("fallback-rustup", self.calls())
        broken = {"FAKE_PATH_RUSTUP": "fail"}
        self.assert_ok(self.hook("pre-push", stdin=self.line, env=broken))
        self.assertIn("fallback-rustup which --toolchain 1.97.0 cargo", self.calls())
        self.log.unlink()
        both = {"FAKE_PATH_RUSTUP": "fail", "FAKE_FALLBACK": "fail"}
        self.assert_skip(self.hook("pre-push", stdin=self.line, env=both), "使えません")
        self.assertEqual(self.step_calls(), [])

    def test_steps_do_not_use_rustc_wrapper_and_leave_other_servers(self):
        # 利用者がすでに動かしている server の代わり（hook の目印を持たないプロセス）。
        server = subprocess.Popen(["sleep", "30"], start_new_session=True)  # wait-ok: b
        self.addCleanup(server.wait)
        self.addCleanup(server.kill)
        wrapper = {"RUSTC_WRAPPER": "/nonexistent/sccache"}
        self.assert_ok(self.hook("pre-push", stdin=self.line, env=wrapper))
        self.assert_cut(self.hook("pre-push", SHORT, self.line, env={**wrapper, "FAKE_CLIPPY": HANG}))
        self.assertTrue(self.step_calls())
        for line in self.step_calls():
            self.assertIn("RUSTC_WRAPPER= ", line)
        self.assertIsNone(server.poll())


class PreCommitTests(HookTestCase):
    def setUp(self):
        super().setUp()
        self.create_repo()

    def try_commit(self, *args):
        return self.git("commit", "-q", "-m", "try", *args, check=False)

    def assert_rejected(self, result, *names):
        self.assertNotEqual(result.returncode, 0, result.stderr)
        listed = re.findall(r"^  (.+)$", result.stderr, re.MULTILINE)
        self.assertEqual(sorted(listed), sorted(names), result.stderr)

    def assert_committed(self, result):
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("githooks pre-commit: ok", result.stderr)

    def test_only_staged_content_is_checked(self):
        self.write("server/src/main.rs", "fn main() {} // staged\n")
        self.git("add", "server/src/main.rs")
        self.write("server/src/main.rs", "UNFORMATTED\n")
        self.assert_committed(self.try_commit())
        self.git("add", "server/src/main.rs")
        self.write("server/src/main.rs", "fn main() {}\n")
        self.assert_rejected(self.try_commit(), "server/src/main.rs")

    def test_commit_all_and_commit_path(self):
        self.write("server/src/main.rs", "UNFORMATTED\n")
        self.assert_rejected(self.try_commit("-a"), "server/src/main.rs")
        self.assert_rejected(self.try_commit("server/src/main.rs"), "server/src/main.rs")
        self.write("server/src/main.rs", "fn main() {} // ok\n")
        self.assert_committed(self.try_commit("server/src/main.rs"))

    def test_syntax_error_is_a_failure(self):
        self.write("bad.rs", "SYNTAX\n")
        self.git("add", "bad.rs")
        self.assert_rejected(self.try_commit(), "bad.rs")

    def test_deleted_renamed_and_spaced_names(self):
        self.commit("old name.rs", "fn a() {}\n" * 20)
        self.git("mv", "old name.rs", "new name.rs")
        self.git("rm", "-q", "kernel/src/lib.rs")
        self.assert_committed(self.try_commit())
        self.git("mv", "new name.rs", "third name.rs")
        self.write("third name.rs", "fn a() {}\n" * 20 + "UNFORMATTED\n")
        self.git("add", "third name.rs")
        self.assert_rejected(self.try_commit(), "third name.rs")

    def test_full_object_names_are_compared_under_short_abbrev(self):
        self.git("config", "core.abbrev", "7")
        self.write("good.rs", "fn good() {}\n")
        self.git("add", "good.rs")
        self.assert_committed(self.try_commit())
        self.write("good.rs", "fn good() {} // again\n")
        self.write("bad.rs", "UNFORMATTED\n")
        self.git("add", "good.rs", "bad.rs")
        self.assert_rejected(self.try_commit(), "bad.rs")

    def test_without_staged_rust_nothing_runs(self):
        self.write("README.md", "changed\n")
        self.git("add", "README.md")
        result = self.try_commit()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("staged の .rs がありません", result.stderr)
        self.assertEqual(self.calls(), "")


class PrePushTests(HookTestCase):
    def setUp(self):
        super().setUp()
        self.create_repo()

    def assert_no_cargo(self, result, reason):
        self.assert_skip(result, reason)
        self.assertEqual(self.step_calls(), [])

    def test_skip_conditions(self):
        line = self.rust_commit()
        head = self.head()
        self.assert_no_cargo(self.hook("pre-push", stdin=line, env={"GITHOOKS_SKIP": "all"}), "GITHOOKS_SKIP")
        deletion = f"(delete) {ZERO} refs/heads/gone {head}\n"
        self.assert_no_cargo(self.hook("pre-push", stdin=deletion), "削除")
        self.assert_no_cargo(self.hook("pre-push", stdin=""), "")
        other = self.git("rev-parse", "HEAD~1").stdout.strip()
        self.assert_no_cargo(self.hook("pre-push", stdin=line + self.push_line(local=other)), "HEAD と違います")

        self.write("README.md", "unstaged\n")
        self.assert_no_cargo(self.hook("pre-push", stdin=line), "未コミット")
        self.git("add", "README.md")
        self.assert_no_cargo(self.hook("pre-push", stdin=line), "未コミット")
        self.git("commit", "-q", "--no-verify", "-m", "readme")
        self.git("config", "status.showUntrackedFiles", "no")
        self.write("notes.txt", "untracked\n")
        self.assert_no_cargo(self.hook("pre-push", stdin=self.push_line()), "未追跡")

    def test_range_uses_remote_object_or_merge_base(self):
        self.rust_commit()
        pushed = self.head()
        self.commit("docs/note.md", "docs\n")
        self.assert_no_cargo(self.hook("pre-push", stdin=self.push_line(remote=pushed)), "Rust の変更なし")
        for remote in (ZERO, "1" * 40):
            with self.subTest(remote=remote):
                self.log.unlink(missing_ok=True)
                self.assert_ok(self.hook("pre-push", stdin=self.push_line(remote=remote)))
                self.assertTrue(self.step_calls())

    def test_rust_inputs(self):
        inputs = (
            "x.rs",
            "Cargo.toml",
            "server/Cargo.toml",
            "Cargo.lock",
            "rust-toolchain.toml",
            "openapi.json",
            "migrations/1.sql",
        )
        others = ("README.md", "docs/a.md", "e2e/run.sh", "compose.yml")
        for path, relevant in [(p, True) for p in inputs] + [(p, False) for p in others]:
            with self.subTest(path):
                before = self.head()
                target = self.repo / path
                old = target.read_text() if target.exists() else ""
                self.commit(path, old + "# changed\n")
                self.log.unlink(missing_ok=True)
                result = self.hook("pre-push", stdin=self.push_line(remote=before))
                if relevant:
                    self.assert_ok(result)
                else:
                    self.assert_no_cargo(result, "Rust の変更なし")

    def test_openapi_without_a_passed_test_fails(self):
        line = self.rust_commit()
        result = self.hook("pre-push", stdin=line, env={"FAKE_OPENAPI": "echo 'test result: ok. 0 passed'"})
        self.assertEqual(result.returncode, 1, result.text)
        self.assertIn("fail（openapi）", result.text)

    def test_skipping_one_step(self):
        line = self.rust_commit()
        result = self.hook("pre-push", stdin=line, env={"GITHOOKS_SKIP": "clippy"})
        self.assert_ok(result)
        self.assertIn("clippy skip", result.text)
        self.assertNotIn("clippy --locked", self.calls())
        self.assertIn("test --locked", self.calls())


class IsolationTests(HookTestCase):
    def setUp(self):
        super().setUp()
        self.create_repo()
        probe = self.tmp / "probe.sh"
        probe.write_text(PROBE)
        (self.tmp / "other-repos").mkdir()
        self.probe_env = {
            "PROBE_MAIN": str(self.repo),
            "PROBE_DIR": str(self.tmp / "other-repos"),
            "FAKE_RUSTFMT": f". '{probe}'",
            "FAKE_CLIPPY": f". '{probe}'",
        }
        self.worktree = self.tmp / "linked"
        self.git("worktree", "add", "-q", "-b", "topic", str(self.worktree))

    def test_steps_in_a_linked_worktree_cannot_reach_the_repository(self):
        self.write("server/src/main.rs", "fn main() {} // linked\n", repo=self.worktree)
        self.git("commit", "-q", "-a", "-m", "linked", cwd=self.worktree, env=self.probe_env)
        self.assertIn("PROBE-OK", self.calls())
        self.git("push", "-q", "origin", "topic", cwd=self.worktree, env=self.probe_env)
        self.assertIn("clippy --locked -p kernel", self.calls())
        self.assertNotIn("PROBE-NG", self.calls())
        self.assertEqual(self.calls().count("PROBE-OK"), 5)

    def test_pre_push_does_not_refresh_the_index(self):
        line = self.rust_commit()
        index = self.repo / ".git" / "index"
        old = time.time() - 1000
        os.utime(self.repo / "README.md", (old, old))
        before = index.read_bytes()
        self.assert_ok(self.hook("pre-push", stdin=line))
        self.assertEqual(index.read_bytes(), before)
        self.write("notes.txt", "untracked\n")
        self.assert_skip(self.hook("pre-push", stdin=line))
        self.assertEqual(index.read_bytes(), before)


class InstallTests(HookTestCase):
    def install(self, env=None, cwd=None):
        result = subprocess.run(
            ["bash", str(HOOKS / "install.sh")],
            cwd=cwd or self.repo,
            env={**self.env, **(env or {})},
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stderr

    def hooks_path(self):
        return self.git("config", "--local", "--get", "core.hooksPath", check=False).stdout.strip()

    def create_installable_repo(self):
        self.create_repo()
        self.git("config", "--unset", "core.hooksPath")

    def test_installs_only_after_the_default_branch_has_the_hooks(self):
        self.create_repo(hooks=False)
        shutil.copytree(HOOKS, self.repo / ".githooks")
        self.assertIn("未マージ", self.install())
        self.assertEqual(self.hooks_path(), "")
        self.git("add", ".githooks")
        self.git("commit", "-q", "-m", "hooks")
        self.assertIn("未マージ", self.install())
        self.git("push", "-q", "origin", "main")
        self.assertIn("hook を入れました", self.install())
        self.assertEqual(self.hooks_path(), ".githooks")
        self.assertEqual(self.install(), "")

        self.git("worktree", "add", "-q", "-b", "old", str(self.tmp / "old"), "HEAD~1")
        self.write("server/src/main.rs", "UNFORMATTED\n", repo=self.tmp / "old")
        self.git("commit", "-q", "-a", "-m", "old branch", cwd=self.tmp / "old")

    def test_existing_hooks_and_settings_are_kept(self):
        self.create_installable_repo()
        hook = self.repo / ".git" / "hooks" / "pre-commit"
        write_executable(hook, "#!/bin/sh\n")
        self.assertIn(str(hook), self.install())
        self.assertEqual(self.hooks_path(), "")
        hook.unlink()

        self.git("config", "--local", "core.hooksPath", "other")
        message = self.install()
        self.assertIn("local", message)
        self.assertIn("other", message)
        self.assertEqual(self.hooks_path(), "other")
        self.git("config", "--unset", "core.hooksPath")

        self.git("config", "--global", "core.hooksPath", "shared")
        message = self.install()
        self.assertIn("global", message)
        self.assertIn("shared", message)
        self.assertEqual(self.hooks_path(), "")

    def enter_dev_shell(self):
        """flake.nix の shellHook を、この repo の flake として self.repo の中で実行する。"""
        flake = (REPO / "flake.nix").read_text()
        script = re.search(r"shellHook = ''\n(.*?)\n *'';", flake, re.DOTALL).group(1)
        # Nix の埋め込みを、store の写しの代わりに元のパスで置き換える。
        script = script.replace("${./flake.nix}", str(REPO / "flake.nix"))
        script = script.replace(
            '${builtins.path { name = "githooks"; path = ./.githooks; }}', str(HOOKS)
        )
        result = subprocess.run(
            ["bash", "-c", script],
            cwd=self.repo,
            env=self.env,
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stderr

    def test_dev_shell_runs_the_installer_only_in_a_matching_checkout(self):
        self.create_installable_repo()
        flake = (REPO / "flake.nix").read_text()
        installer = (HOOKS / "install.sh").read_text()
        foreign = 'echo foreign-installer >>"$FAKE_LOG"\n'
        for name, flake_text, installer_text in (
            ("別の repo", "{ }\n", foreign),
            ("flake.nix だけ同じ", flake, foreign),
            (".githooks だけ同じ", "{ }\n", installer),
        ):
            with self.subTest(name):
                self.write("flake.nix", flake_text)
                self.write(".githooks/install.sh", installer_text)
                self.assertEqual(self.enter_dev_shell(), "")
                self.assertFalse(self.log.exists())
                self.assertEqual(self.hooks_path(), "")

        self.write("flake.nix", flake)
        self.write(".githooks/install.sh", installer)
        self.assertIn("hook を入れました", self.enter_dev_shell())
        self.assertEqual(self.hooks_path(), ".githooks")

    def test_disabled_outside_git_and_read_only(self):
        self.create_installable_repo()
        self.assertEqual(self.install(env={"GITHOOKS_AUTO_INSTALL": "0"}), "")
        self.assertEqual(self.install(cwd=self.tmp / "home"), "")
        self.assertEqual(self.hooks_path(), "")
        if os.geteuid() == 0:
            self.skipTest("root は読み取り専用の設定に書けるため")
        git_dir = self.repo / ".git"
        git_dir.chmod(0o555)
        self.addCleanup(git_dir.chmod, 0o755)
        self.assertIn("入れていません", self.install())
        self.assertEqual(self.hooks_path(), "")


class RepositoryTests(unittest.TestCase):
    def test_hook_files_are_executable_in_the_index(self):
        listing = subprocess.run(
            [GIT, "-C", str(REPO), "ls-files", "-s", "--", ".githooks"],
            capture_output=True,
            text=True,
            check=True,
        ).stdout.splitlines()
        self.assertTrue(listing)
        for entry in listing:
            self.assertTrue(entry.startswith("100755 "), entry)

    def test_lint_crates_match_the_workflow(self):
        workflow = (REPO / ".github" / "workflows" / "lint-and-test.yml").read_text()
        jobs = dict(re.findall(r"^  (check|check-driver):\n((?:    .*\n)+)", workflow, re.MULTILINE))
        crates = []
        for body in jobs.values():
            value = re.search(r"workspace: (.+)", body).group(1)
            crates += re.findall(r"[a-z][a-z-]*", value)
        config = (HOOKS / "config.sh").read_text()
        listed = re.search(r"^CFG_LINT_CRATES=\((.*)\)$", config, re.MULTILINE).group(1).split()
        self.assertEqual(sorted(listed), sorted(crates))


if __name__ == "__main__":
    unittest.main()
