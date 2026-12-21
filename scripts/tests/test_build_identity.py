#!/usr/bin/env python3
"""
Host-side unit tests for the kernel build identity: the script build.rs runs
to compute it (kernel/build-identity.sh) and the qemu-harness.py checks that
refuse a kernel that is not the one that was asked for.  Standard library
and git only; no cargo, no QEMU.

    python3 -m unittest discover -s scripts/tests -v
"""
import contextlib
import importlib.util
import io
import json
import os
import re
import shutil
import subprocess
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

from test_ci_verdict import suite

SCRIPTS = Path(__file__).resolve().parent.parent
IDENTITY_SH = SCRIPTS.parent / "kernel" / "build-identity.sh"
INPUTS = re.search(r'^INPUTS="([^"]*)"', IDENTITY_SH.read_text(),
                   re.M).group(1).split()


def _git(cwd, *args):
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    return subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid",
         "-c", "commit.gpgsign=false",
         # No background housekeeping: it would touch .git behind a test.
         "-c", "maintenance.auto=false", "-c", "gc.auto=0", *args],
        cwd=cwd, env=env, check=True, capture_output=True, text=True
    ).stdout.strip()


def _identity(root, **env):
    out = subprocess.run(["sh", str(IDENTITY_SH), str(root)], check=True,
                         env=dict(os.environ, **env),
                         capture_output=True, text=True).stdout
    pairs = [ln.split("=", 1) for ln in out.splitlines()]
    ident = {k: v for k, v in pairs if k != "watch"}
    ident["watch"] = [v for k, v in pairs if k == "watch"]
    return ident


def _source_tree(root):
    (root / "kernel" / "src").mkdir(parents=True)
    (root / "docs").mkdir()
    for p in INPUTS:
        if p.endswith((".toml", ".lock")):
            (root / p).write_text("")
        else:
            (root / p).mkdir(parents=True, exist_ok=True)
            (root / p / "f").write_text("")
    (root / "kernel" / "src" / "main.rs").write_text("// main\n")
    (root / "Cargo.toml").write_text("[workspace]\n")
    (root / "docs" / "a.md").write_text("a\n")
    (root / ".gitignore").write_text("*.bak\n")


class IdentityScriptTests(unittest.TestCase):

    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.tmp = Path(d.name).resolve()
        self.repo = self.tmp / "repo"
        self.repo.mkdir()
        _source_tree(self.repo)
        _git(self.repo, "init", "-q", "-b", "main")
        _git(self.repo, "add", "-A")
        _git(self.repo, "commit", "-q", "-m", "one")
        self.main = self.repo / "kernel" / "src" / "main.rs"

    def test_clean_checkout(self):
        i = _identity(self.repo)
        self.assertEqual(i["commit"], _git(self.repo, "rev-parse", "HEAD"))
        self.assertEqual(i["dirty"], "0")
        self.assertRegex(i["tree"], r"^[0-9a-f]{12}$")
        for p in ("kernel", "Cargo.toml", ".git/HEAD", ".git/refs/heads/main"):
            self.assertIn(str(self.repo / p), i["watch"])
        self.assertTrue(all(Path(p).exists() for p in i["watch"]), i["watch"])

    def test_worktree_watches_its_own_head_and_the_shared_ref(self):
        wt = self.tmp / "wt"
        _git(self.repo, "worktree", "add", "-q", "-b", "side", str(wt))
        base = _identity(self.repo)
        (wt / "kernel" / "src" / "main.rs").write_text("// side\n")
        _git(wt, "commit", "-qam", "two")
        i = _identity(wt)
        self.assertEqual(i["commit"], _git(wt, "rev-parse", "HEAD"))
        self.assertNotEqual(i["commit"], base["commit"])
        self.assertIn(str(self.repo / ".git/worktrees/wt/HEAD"), i["watch"])
        self.assertIn(str(self.repo / ".git/refs/heads/side"), i["watch"])
        self.assertEqual(_identity(self.repo), base)

    def test_dirty_tree_and_revert(self):
        clean = _identity(self.repo)
        self.main.write_text("// changed\n")
        dirty = _identity(self.repo)
        self.assertEqual((dirty["commit"], dirty["dirty"]),
                         (clean["commit"], "1"))
        self.assertNotEqual(dirty["tree"], clean["tree"])
        # The same source state has the same tree id, committed or not.
        _git(self.repo, "commit", "-qam", "two")
        after = _identity(self.repo)
        self.assertEqual((after["dirty"], after["tree"]), ("0", dirty["tree"]))
        self.main.write_text("// main\n")
        self.assertEqual(_identity(self.repo)["tree"], clean["tree"])

    def test_untracked_and_index_hidden_changes_count(self):
        clean = _identity(self.repo)
        new = self.main.with_name("new.rs")
        new.write_text("// new\n")
        i = _identity(self.repo)
        self.assertEqual(i["dirty"], "1")
        self.assertNotEqual(i["tree"], clean["tree"])
        new.unlink()
        _git(self.repo, "update-index", "--assume-unchanged",
             "kernel/src/main.rs")
        self.main.write_text("// hidden\n")
        self.assertEqual(_identity(self.repo)["dirty"], "1")

    def test_files_outside_the_kernel_inputs_do_not_count(self):
        clean = _identity(self.repo)
        (self.repo / "docs" / "a.md").write_text("b\n")
        self.main.with_name("main.rs.bak").write_text("ignored\n")
        self.assertEqual(_identity(self.repo), clean)

    def test_every_input_is_in_the_repository_and_watched(self):
        # Cargo re-runs build.rs on every build while a watched path is
        # missing, and never for a path it was not told about.
        for p in INPUTS:
            self.assertTrue(_git(SCRIPTS.parent, "ls-files", "--", p), p)
        shutil.rmtree(self.repo / ".cargo")
        i = _identity(self.repo)
        self.assertEqual(i["dirty"], "1")
        for p in INPUTS:
            self.assertIn(str(self.repo / p), i["watch"])

    def test_file_mode_does_not_count(self):
        # Cargo does not see a chmod, and it does not change the kernel.
        clean = _identity(self.repo)
        self.main.chmod(0o755)
        self.assertEqual(_identity(self.repo), clean)
        _git(self.repo, "commit", "-qam", "chmod")
        self.assertEqual(_identity(self.repo)["tree"], clean["tree"])

    def test_does_not_change_the_repository(self):
        self.main.write_text("// changed\n")

        def snap():
            return {p: p.read_bytes() for p in (self.repo / ".git").rglob("*")
                    if p.is_file()}
        before = snap()
        _identity(self.repo)
        self.assertEqual(snap(), before)

    def test_packed_ref_is_still_watched(self):
        _git(self.repo, "pack-refs", "--all")
        w = _identity(self.repo)["watch"]
        self.assertTrue(all(Path(p).exists() for p in w), w)
        self.assertIn(str(self.repo / ".git/packed-refs"), w)
        self.assertIn(str(self.repo / ".git/refs/heads"), w)

    def test_detached_head(self):
        _git(self.repo, "checkout", "-q", "--detach")
        i = _identity(self.repo)
        self.assertEqual(i["commit"], _git(self.repo, "rev-parse", "HEAD"))
        self.assertIn(str(self.repo / ".git/HEAD"), i["watch"])

    def test_outside_git_is_unknown(self):
        out = self.tmp / "tarball"
        out.mkdir()
        _source_tree(out)
        i = _identity(out)
        self.assertEqual((i["commit"], i["tree"]), ("unknown", "unknown"))
        self.assertIn(str(out / "kernel"), i["watch"])
        # A source copy inside some other repository is not that repository.
        inner = self.repo / "vendored"
        inner.mkdir()
        _source_tree(inner)
        self.assertEqual(_identity(inner)["commit"], "unknown")

    def test_inherited_git_environment_is_ignored(self):
        other = self.tmp / "other"
        other.mkdir()
        _git(other, "init", "-q")
        self.assertEqual(
            _identity(self.repo, GIT_DIR=str(other / ".git"),
                      GIT_INDEX_FILE=str(other / "idx")),
            _identity(self.repo))


# ── qemu-harness.py: staged / expected / booted build ───────────────────────

FEATURES_TOML = """
[features]
default = []
heap-canary = []
trace = []
test-mode = ["heap-canary", "trace"]
kdb = []
f3-codeDR-watch = ["kdb"]
"""
TEST_MODE = "default,heap-canary,test-mode,trace"


class HarnessBuildIdentityTests(unittest.TestCase):

    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.tmp = Path(d.name).resolve()
        self.root = self.tmp / "repo"
        self.root.mkdir()
        _source_tree(self.root)
        (self.root / "kernel" / "Cargo.toml").write_text(FEATURES_TOML)
        shutil.copy(IDENTITY_SH, self.root / "kernel")
        _git(self.root, "init", "-q")
        _git(self.root, "add", "-A")
        _git(self.root, "commit", "-q", "-m", "one")
        self.hdir = self.tmp / "h"
        with mock.patch.dict(os.environ, {"ASTRYX_HARNESS_DIR": str(self.hdir)}):
            spec = importlib.util.spec_from_file_location(
                "qemu_harness_identity", SCRIPTS / "qemu-harness.py")
            self.qh = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(self.qh)
        esp = self.root / "build" / "esp"
        self.kernel = esp / "EFI" / "astryx" / "kernel.bin"
        self.kernel.parent.mkdir(parents=True)
        (esp / "EFI" / "BOOT").mkdir()
        (esp / "EFI" / "BOOT" / "BOOTX64.EFI").write_bytes(b"efi")
        self.sidecar = self.kernel.with_name("kernel.build.json")
        self.wt = types.SimpleNamespace(
            ROOT=self.root, ESP_DIR=esp, KERNEL_BIN=self.kernel,
            DATA_IMG=self.root / "build" / "data.img")

    def _line(self, features=TEST_MODE):
        i = _identity(self.root)
        return (f"[BUILD] commit={i['commit']} dirty={i['dirty']} "
                f"tree={i['tree']} features={features} profile=release")

    def _stage(self, line, sidecar=True):
        self.kernel.write_bytes(b"\x7f\x00" + (line or "").encode() + b"\n\x00")
        if sidecar:
            self.qh._write_build_sidecar(self.kernel)

    def _start(self, features="test-mode", strict=False):
        """Run cmd_start --no-build up to the QEMU launch.  Returns
        (launched, stdout JSON or None, stderr)."""
        class Launched(Exception):
            pass
        args = types.SimpleNamespace(
            features=features, no_build=True, strict_build=strict, smp=1,
            gdb_port=0, gdb_wait=False, no_kvm=True, force_kvm=False,
            cpu_model=None, no_regen_data_img=True)
        out, err = io.StringIO(), io.StringIO()
        qh = self.qh
        with mock.patch.object(qh, "_get_watch_test", lambda: self.wt), \
                mock.patch.object(qh, "_launch_qemu_harness",
                                  side_effect=Launched), \
                mock.patch.object(qh, "_CANONICAL_BUILD_DIR", self.tmp / "no"), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                qh.cmd_start(args)
            except Launched:
                return True, None, err.getvalue()
            except SystemExit as e:
                self.assertEqual(e.code, 1)
        return False, json.loads(out.getvalue()), err.getvalue()

    def test_matching_kernel_starts_without_noise(self):
        self._stage(self._line())
        launched, _, err = self._start(strict=True)
        self.assertTrue(launched)
        self.assertNotIn("staged kernel", err)

    def test_feature_mismatch_is_refused_before_launch(self):
        self._stage(self._line())
        launched, r, _ = self._start("test-mode,kdb")
        self.assertFalse(launched)
        self.assertEqual(r["refused"], "features-mismatch")
        self.assertIn(TEST_MODE, r["error"])
        self.assertIn("default,heap-canary,kdb,test-mode,trace", r["error"])
        self.assertEqual(r["staged_build"]["features"], TEST_MODE.split(","))
        self.assertEqual(list(self.hdir.glob("*.esp")), [])

    def test_no_features_given_means_boot_what_is_staged(self):
        self._stage(self._line())
        self.assertTrue(self._start("")[0])

    def test_kernel_restaged_by_another_tool_is_still_identified(self):
        self._stage(self._line())
        self._stage(self._line("default,kdb"), sidecar=False)
        sb = self.qh._staged_build(self.kernel)
        self.assertEqual((sb["features"], sb["source"]),
                         (["default", "kdb"], "kernel-image"))
        self.assertFalse(self._start()[0])

    def test_kernel_without_identity(self):
        self._stage(None, sidecar=False)
        self.assertIsNone(self.qh._staged_build(self.kernel))
        self.assertTrue(self._start()[0])
        launched, r, _ = self._start(strict=True)
        self.assertFalse(launched)
        self.assertEqual(r["refused"], "no-staged-identity")
        self.assertIsNone(r["staged_build"])

    def test_tree_drift_is_reported_and_refused_only_when_strict(self):
        self._stage(self._line())
        (self.root / "kernel" / "src" / "main.rs").write_text("// drift\n")
        launched, _, err = self._start()
        self.assertTrue(launched)
        self.assertEqual(err.count("staged kernel"), 1, err)
        launched, r, _ = self._start(strict=True)
        self.assertFalse(launched)
        self.assertEqual(r["refused"], "tree-drift")
        self.assertIs(r["staged_matches_tree"], False)

    def test_feature_closure(self):
        c = lambda f: self.qh._feature_closure(f, self.root)  # noqa: E731
        self.assertEqual(",".join(c("test-mode")), TEST_MODE)
        # CARGO_FEATURE_* is upper case, so the kernel can only report lower.
        self.assertEqual(c(" f3-codeDR-watch"),
                         ["default", "f3-codedr-watch", "kdb"])

    def test_feature_separators_are_those_of_cargo(self):
        self._stage(self._line("default,heap-canary,kdb,test-mode,trace"))
        for f in ("test-mode kdb", "test-mode, kdb", " kdb,,test-mode "):
            self.assertTrue(self._start(f)[0], f)

    def _build(self, embedded):
        """Run _build() with a stub toolchain; build N embeds embedded[N].
        Returns (result, number of kernel builds, stderr)."""
        qh, root = self.qh, self.root
        self.wt.KERNEL_TARGET = "t.json"
        self.wt.KERNEL_ELF = root / "build" / "kernel.elf"
        self.wt.BOOT_EFI_SRC = root / "build" / "boot.efi"
        self.wt.BOOT_EFI_SRC.write_bytes(b"efi")
        self.wt.BOOT_EFI_DST = root / "build/esp/EFI/BOOT/BOOTX64.EFI"
        (self.tmp / "sysroot").mkdir(exist_ok=True)
        (self.tmp / "sysroot" / "llvm-objcopy").touch()
        real, builds = subprocess.run, []

        def run(cmd, **kw):
            if cmd[0] == "cargo" and "astryx-kernel" in cmd:
                self.wt.KERNEL_ELF.write_text(embedded[len(builds)] or "old")
                builds.append((root / "kernel" / "build.rs").stat().st_mtime)
            elif "objcopy" in cmd[0]:
                shutil.copy(cmd[-2], cmd[-1])
            elif cmd[0] != "cargo":
                return real(cmd, **kw)
            return subprocess.CompletedProcess(cmd, 0)
        build_rs = root / "kernel" / "build.rs"
        os.utime(build_rs, (1, 1))
        err = io.StringIO()
        with mock.patch.object(qh, "_get_watch_test", lambda: self.wt), \
                mock.patch.object(qh.subprocess, "run", run), \
                mock.patch.object(qh.subprocess, "check_output",
                                  lambda *a, **k: str(self.tmp / "sysroot")), \
                contextlib.redirect_stderr(err):
            ok = qh._build("test-mode")
        if len(builds) == 2:
            self.assertGreater(builds[1], builds[0])   # build.rs was touched
        return ok, len(builds), err.getvalue()

    def test_build_repairs_or_refuses_a_stale_identity(self):
        (self.root / "kernel" / "build.rs").write_text("")
        _git(self.root, "add", "-A")
        _git(self.root, "commit", "-q", "-m", "build.rs")
        stale = self._line()
        (self.root / "kernel" / "src" / "main.rs").write_text("// edit\n")
        good = self._line()
        self.assertEqual(self._build([good])[:2], (True, 1))
        self.assertEqual(self._build([stale, good])[:2], (True, 2))
        self.assertEqual(self.qh._staged_build(self.kernel)["line"], good)
        # A kernel without the line has nothing that could be stale.
        self.assertEqual(self._build([None])[:2], (True, 1))
        # A kernel whose identity stays wrong is not staged.
        self._stage(good)
        ok, n, err = self._build([stale, stale])
        self.assertEqual((ok, n), (False, 2))
        self.assertIn("still", err)
        self.assertEqual(self.qh._staged_build(self.kernel)["line"], good)

    def test_real_feature_names_survive_the_env_var_spelling(self):
        # build.rs maps CARGO_FEATURE_A_B back to "a-b".
        import tomllib
        names = tomllib.loads((SCRIPTS.parent / "kernel" / "Cargo.toml")
                              .read_text())["features"]
        self.assertEqual([n for n in names if "_" in n], [])
        self.assertEqual(len({n.lower() for n in names}), len(names))

    def test_booted_build_in_status_wait_and_events(self):
        qh, line = self.qh, self._line()
        self._stage(line)
        log = self.hdir / "s.serial.log"
        sess = {"sid": "s", "pid": 0, "serial_log": str(log),
                "staged_build": qh._staged_build(self.kernel)}
        (self.hdir / "s.json").write_text(json.dumps(sess))

        def call(fn, **kw):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                fn(types.SimpleNamespace(sid="s", **kw))
            return json.loads(out.getvalue())

        log.write_text("booting\n")
        self.assertFalse(qh._emit_booted_build("s", str(log)))
        r = call(qh.cmd_status)
        self.assertIsNone(r["booted_build"])
        self.assertIsNone(r["build_match"])

        log.write_text(line + "\nready\n")
        self.assertTrue(qh._emit_booted_build("s", str(log)))
        self.assertIs(call(qh.cmd_status)["build_match"], True)
        r = call(qh.cmd_wait, regex="ready", ms=500)
        self.assertEqual((r["matched"], r["build_match"]), (True, True))

        log.write_text(self._line("default,kdb") + "\n")
        self.assertTrue(qh._emit_booted_build("s", str(log)))
        self.assertIs(call(qh.cmd_status)["build_match"], False)
        ev = [json.loads(x) for x in
              (self.hdir / "s.events.jsonl").read_text().splitlines()]
        self.assertEqual([(e["event"], e["build_match"]) for e in ev],
                         [("booted_build", True), ("booted_build", False),
                          ("error", False)])
        self.assertEqual(ev[-1]["error"], "booted_build_mismatch")

    def test_ci_run_reports_the_refusal_as_its_own_json(self):
        self._stage(self._line("default,kdb"))
        out = io.StringIO()
        args = types.SimpleNamespace(
            features="test-mode", timeout_ms=1000, allow_fail="",
            no_build=True, no_kvm=True, min_total=0, expected_skip=None)
        with mock.patch.object(self.qh, "_get_watch_test", lambda: self.wt), \
                contextlib.redirect_stdout(out), \
                contextlib.redirect_stderr(io.StringIO()):
            rc = self.qh.cmd_ci_run(args)
        r = json.loads(out.getvalue())
        self.assertEqual((rc, r["ok"], r["refused"]),
                         (1, False, "features-mismatch"))

    def _ci_run(self, booted_line):
        """ci-run over a complete, passing serial log that starts with
        `booted_line`.  Returns (rc, result JSON, stderr)."""
        qh = self.qh
        self._stage(self._line())
        log = self.hdir / "c.serial.log"
        log.write_text(booted_line + "\n" + suite(total=3))

        def start(_args):
            (self.hdir / "c.json").write_text(json.dumps(
                {"sid": "c", "pid": 0, "serial_log": str(log),
                 "staged_build": qh._staged_build(self.kernel)}))
        out, err = io.StringIO(), io.StringIO()
        args = types.SimpleNamespace(
            features="test-mode", timeout_ms=1000, allow_fail="",
            no_build=True, no_kvm=True, min_total=0, expected_skip=None)
        with mock.patch.object(qh, "cmd_start", start), \
                mock.patch.object(qh, "cmd_stop", lambda a: None), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = qh.cmd_ci_run(args)
        (self.hdir / "c.json").unlink()
        return rc, json.loads(out.getvalue()), err.getvalue()

    def test_ci_run_says_why_the_booted_kernel_was_not_accepted(self):
        rc, r, _ = self._ci_run(self._line())
        self.assertEqual((rc, r["ok"], r["build_error"]), (0, True, None), r)
        for line, error in (
                (self._line("default,kdb"), "booted_build_mismatch"),
                ("[BUILD] comm garbled", "booted_build_unreadable")):
            rc, r, err = self._ci_run(line)
            self.assertEqual((rc, r["ok"], r["build_error"]),
                             (1, False, error))
            self.assertEqual(r["verdict"]["verdict"], "PASS")
            self.assertIn(error, err.splitlines()[-1])

    def _soak(self, results):
        """soak over canned ci-run results; returns (rc, JSON, trials run)."""
        self._stage(self._line())
        self.wt.KERNEL_BIN = self.kernel
        todo = list(results)

        def ci_run(_args):
            r = todo.pop(0)
            print(json.dumps(r))
            return 0 if r["ok"] else 1
        out = io.StringIO()
        args = types.SimpleNamespace(
            features="test-mode", trials=len(results), no_build=True,
            min_total=0)
        with mock.patch.object(self.qh, "cmd_ci_run", ci_run), \
                mock.patch.object(self.qh, "_get_watch_test", lambda: self.wt), \
                contextlib.redirect_stdout(out), \
                contextlib.redirect_stderr(io.StringIO()):
            rc = self.qh.cmd_soak(args)
        return rc, json.loads(out.getvalue()), len(results) - len(todo)

    def test_soak_never_mixes_two_kernels(self):
        line = self._line()
        same = {"ok": True, "staged_build": {"line": line}}
        failed = {"ok": False, "staged_build": {"line": line},
                  "real_failures": ["t"]}
        other = {"ok": True, "staged_build": {
            "line": line.replace("dirty=0", "dirty=1")}}

        rc, r, ran = self._soak([same, same])
        self.assertEqual((rc, r["ok"], ran, r["error"]), (0, True, 2, None))
        # The changed kernel's trial is not evidence, even as the last one.
        rc, r, ran = self._soak([same, other])
        self.assertEqual((rc, r["ok"], r["trials_ok"], r["error"]),
                         (1, False, 1, "staged_build_changed"))
        rc, r, ran = self._soak([failed, other, same])
        self.assertEqual((rc, ran, r["trials_counted"]), (1, 2, 1))
        self.assertEqual(r["consistent_fail"], [{"name": "t", "trials": 1}])
        self.assertEqual(r["flaky_tests"], [])
        # Also when the kernel was replaced before the first trial.
        self.assertEqual(self._soak([other, other])[2], 1)

    def test_soak_stops_at_the_first_refusal(self):
        rc, r, ran = self._soak(
            [{"ok": False, "refused": "features-mismatch"}] * 3)
        self.assertEqual((rc, ran, r["error"]), (1, 1, "features-mismatch"))


if __name__ == "__main__":
    unittest.main()
