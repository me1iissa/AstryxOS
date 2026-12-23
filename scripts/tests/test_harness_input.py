#!/usr/bin/env python3
"""
Host-side unit tests for the parts of qemu-harness.py that act like a person
(key, mouse, screenshot, send, steps), for `gate`, and for `start` when QEMU
cannot run.  A small fake QEMU stands in for the guest; standard library only.

    python3 -m unittest discover -s scripts/tests -v
"""
import contextlib
import importlib.util
import json
import os
import shutil
import signal
import socket
import string
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

SCRIPTS = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(SCRIPTS))
import astryx_qemu  # noqa: E402
import harness_gate as hg  # noqa: E402
import harness_input as hi  # noqa: E402


class FakeQmp:
    """Records commands; `replies` maps a command to its reply."""

    def __init__(self, absolute=True, **replies):
        self.sent = []
        self.replies = {"query-mice": {"return": [
            {"name": "other", "absolute": not absolute, "current": False},
            {"name": "dev", "absolute": absolute, "current": True}]}, **replies}

    def execute(self, command, arguments=None):
        self.sent.append((command, arguments))
        if command == "screendump":
            Path(arguments["filename"]).write_bytes(b"P6\n# made up\n1920 1080\n255\n")
        reply = self.replies.get(command, {"return": {}})
        return reply(arguments) if callable(reply) else reply

    def events(self):
        out = []
        for command, args in self.sent:
            if command == "input-send-event":
                for e in args["events"]:
                    d = e["data"]
                    out.append((d["axis"], d["value"]) if "axis" in d
                               else (d["button"], d["down"]))
        return out


class Keys(unittest.TestCase):
    def test_every_printable_character_has_the_right_keys(self):
        # The US layout, written out independently of the table under test.
        rows = {"`1234567890-=": "~!@#$%^&*()_+", "[]\\;',./": "{}|:\"<>?"}
        shifted = {u: p for plain, up in rows.items() for p, u in zip(plain, up)}
        shifted.update(zip(string.ascii_uppercase, string.ascii_lowercase))
        for ch in string.printable[:95]:
            (keys,) = hi.text_chords(ch)
            self.assertEqual(keys[0] == "shift", ch in shifted, ch)
            self.assertEqual(keys[-1:], hi.text_chords(shifted.get(ch, ch))[0], ch)
            self.assertIn(keys[-1], hi.QKEYS)
        self.assertEqual(hi.text_chords("a_/\n\t"), [
            ["a"], ["shift", "minus"], ["slash"], ["ret"], ["tab"]])
        self.assertEqual(hi.text_chords(' ~"|0'), [
            ["spc"], ["shift", "grave_accent"], ["shift", "apostrophe"],
            ["shift", "backslash"], ["0"]])

    def test_character_without_a_key_is_an_error(self):
        for ch in ("\u00e9", "\u00b2", "\x03"):     # not ASCII digits or letters
            with self.assertRaises(hi.InputError):
                hi.text_chords(ch)

    def test_chords_and_aliases(self):
        self.assertEqual(hi.parse_chord("ctrl-c"), ["ctrl", "c"])
        self.assertEqual(hi.parse_chord("Alt-Tab"), ["alt", "tab"])
        self.assertEqual(hi.parse_chord("Enter"), ["ret"])
        self.assertEqual(hi.parse_chord("ctrl-alt-del"), ["ctrl", "alt", "delete"])
        for bad in ("", "ctrl-", "nosuch", "ctrl-nosuch", "/"):
            with self.assertRaises(hi.InputError):
                hi.parse_chord(bad)

    def test_press_sends_one_chord_at_a_time_and_waits(self):
        q, t0 = FakeQmp(), time.monotonic()
        self.assertEqual(hi.press(q, [["ctrl", "c"], ["ret"]], 10, 15), 2)
        self.assertGreaterEqual(time.monotonic() - t0, 0.05)
        self.assertEqual(q.sent[0], ("send-key", {"hold-time": 10, "keys": [
            {"type": "qcode", "data": "ctrl"}, {"type": "qcode", "data": "c"}]}))

    def test_refusal_by_qemu_is_an_error(self):
        q = FakeQmp(**{"send-key": {"error": {"desc": "no"}}})
        with self.assertRaisesRegex(hi.InputError, "send-key: no"):
            hi.press(q, [["a"]], 1, 0)

    def test_paused_guest_is_an_error(self):
        q = FakeQmp(**{"query-status": {"return": {"running": False, "status": "paused"}}})
        with self.assertRaisesRegex(hi.InputError, "paused"):
            hi.require_running(q)


class Pointer(unittest.TestCase):
    def test_absolute_pixels_survive_a_truncating_guest(self):
        for size in (640, 768, 1080, 1920):
            for px in range(size):
                self.assertEqual(hi.to_abs(px, size) * (size - 1) // hi.ABS_MAX, px)

    def test_absolute_move_and_double_click(self):
        q = FakeQmp()
        r = hi.pointer(q, {"move": [1919, 0], "click": "left", "double": True}, 0)
        self.assertEqual((r["pointer"], r["device"], r["screen"]),
                         ("absolute", "dev", [1920, 1080]))
        self.assertEqual(q.events(), [("x", 0x7FFF), ("y", 0)]
                         + [("left", True), ("left", False)] * 2)

    def test_relative_drag_adds_up_and_releases(self):
        q = FakeQmp(absolute=False)
        r = hi.pointer(q, {"drag": [-33, 7]}, 0)
        self.assertEqual((r["pointer"], r["screen"]), ("relative", None))
        ev = q.events()
        self.assertEqual((ev[0], ev[-1]), (("left", True), ("left", False)))
        self.assertEqual([sum(v for a, v in ev[1:-1] if a == axis) for axis in "xy"],
                         [-33, 7])

    def test_absolute_drag_ends_at_the_target(self):
        q = FakeQmp()
        hi.pointer(q, {"move": [10, 10], "drag": [500, 400]}, 0)
        self.assertEqual(q.events()[-3:], [("x", hi.to_abs(500, 1920)),
                                           ("y", hi.to_abs(400, 1080)), ("left", False)])

    def test_button_is_released_when_a_drag_fails(self):
        def refuse_moves(args):
            bad = args["events"][0]["type"] == "rel"
            return {"error": {"desc": "no"}} if bad else {"return": {}}
        q = FakeQmp(absolute=False, **{"input-send-event": refuse_moves})
        with self.assertRaises(hi.InputError):
            hi.pointer(q, {"drag": [5, 5]}, 0)
        self.assertEqual(q.events()[-1], ("left", False))

    def test_wheel_direction(self):
        q = FakeQmp()
        hi.pointer(q, {"wheel": -2}, 0)
        self.assertEqual(q.events(), [("wheel-down", True), ("wheel-down", False)] * 2)

    def test_bad_requests_send_nothing(self):
        for act in ({}, {"move": [1]}, {"move": [1.5, 2]}, {"click": "fourth"},
                    {"double": True}, {"wheel": True}, {"jump": 1},
                    {"move": [1920, 5]}, {"move": [-1, 5]}, {"drag": [5, 5]}):
            q = FakeQmp()
            with self.assertRaises(hi.InputError, msg=act):
                hi.pointer(q, act, 0)
            self.assertEqual(q.events(), [], act)


class Serial(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.path = str(Path(d.name) / "s")

    def serve(self, take):
        """A serial port that reads `take` bytes and then stops reading."""
        srv = socket.socket(socket.AF_UNIX)
        self.addCleanup(srv.close)
        srv.bind(self.path)
        srv.listen()
        got = []

        def run():
            c = srv.accept()[0]
            self.addCleanup(c.close)
            while len(got) < take:
                b = c.recv(1)
                if not b:
                    break
                got.append(b)
                c.sendall(b)       # the guest's echo
        t = threading.Thread(target=run, daemon=True)
        t.start()
        return got, t

    def test_all_bytes_arrive_in_order(self):
        got, t = self.serve(4)
        self.assertEqual(hi.serial_send(self.path, b"ab\x03\n", 1, 2000), 4)
        t.join(2)
        self.assertEqual(b"".join(got), b"ab\x03\n")

    def test_bytes_nobody_reads_are_an_error(self):
        self.serve(2)
        with self.assertRaisesRegex(hi.InputError, "not reading"):
            hi.serial_send(self.path, b"abcd", 0, 300)

    def test_no_channel_is_an_error(self):
        with self.assertRaises(hi.InputError):
            hi.serial_send(self.path, b"a", 0, 300)

    def test_nothing_to_send_is_an_error(self):
        self.serve(1)
        with self.assertRaisesRegex(hi.InputError, "nothing"):
            hi.serial_send(self.path, b"", 0, 300)

    def test_escapes(self):
        self.assertEqual(hi.decode_escapes(r"a\x03\n\r\t\e\0\\n\xff"),
                         b"a\x03\n\r\t\x1b\0\\n\xff")
        self.assertEqual(hi.decode_escapes("\u00e9"), "\u00e9".encode())
        for bad in (r"\q", "\\", r"\x1", r"\xzz"):
            with self.assertRaises(hi.InputError, msg=bad):
                hi.decode_escapes(bad)


class Steps(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.log = Path(d.name) / "log"
        self.log.write_text("ready\n$ ")

    def add(self, text):
        with self.log.open("a") as f:
            f.write(text)

    def test_short_and_long_forms(self):
        self.assertEqual(hi.parse_step("line:ls: x"),
                         {"do": "text", "value": "ls: x", "enter": True})
        self.assertEqual(hi.parse_step("shot:a.png"),
                         {"do": "screenshot", "value": "a.png"})
        self.assertEqual(hi.parse_step("sleep:0.5"), {"do": "sleep", "value": 0.5})
        self.assertEqual(
            hi.parse_step({"wait": "x", "timeout_ms": 5, "name": "n"}),
            {"do": "wait", "value": "x", "timeout_ms": 5, "name": "n"})

    def test_bad_steps(self):
        for bad in ("ls", "press:a", "sleep:long", "sleep:-1", "sleep:nan",
                    "wait:(", "key:nosuch", "text:\u00e9", "shot:", "mouse:1", 7, {},
                    {"text": "a", "key": "b"}, {"text": 1}, {"text": "a", "entre": True},
                    {"text": "a", "enter": 1}, {"wait": "x", "timeout_ms": True},
                    {"key": []}, {"key": "a", "repeat": -1},
                    {"key": [1]}, {"key": ["a", None]}, {"key": "a", "repeat": 0},
                    "text:", {"text": "", "enter": False},
                    {"send": "", "newline": False},
                    {"send": "\\q", "escapes": True}, {"mouse": {}}):
            with self.assertRaises(hi.InputError, msg=repr(bad)):
                hi.parse_step(bad)

    def test_enter_or_newline_alone_is_something_to_do(self):
        for good in ("line:", {"text": "", "enter": True}, "send:"):
            hi.parse_step(good)

    def test_scenario_documents(self):
        s = hi.load_scenario('["key:a", {"sleep": 1}]')
        self.assertEqual((s["name"], s["start"], len(s["steps"])), ("", {}, 2))
        for bad in ("", "{}", "[]", '{"steps": []}', '{"steps": ["key:a"], "stesp": 1}',
                    '{"steps": ["key:a"], "start": []}', '["shot:a", "shot:a"]'):
            with self.assertRaises(hi.InputError, msg=bad):
                hi.load_scenario(bad)

    def test_scenarios_in_the_repository_are_valid(self):
        files = sorted((SCRIPTS / "scenarios").glob("*.json"))
        self.assertTrue(files)
        for f in files:
            hg.check_scenario(hi.load_scenario(f.read_text()))

    def test_wait_ignores_what_was_there_before_the_input(self):
        c = hi.LogCursor(str(self.log))
        self.assertEqual(c.wait("ready", 0), "ready")
        self.add("exited 0\n")
        c.before_input()
        with self.assertRaisesRegex(hi.InputError, "no match"):
            c.wait("exited 0", 0)
        self.assertEqual(c.wait("exited 0", 0, from_start=True), "$ exited 0")

    def test_wait_sees_everything_since_the_first_input(self):
        c = hi.LogCursor(str(self.log))
        c.before_input()
        self.add("done\n")
        c.before_input()          # a second key press before the wait
        self.assertEqual(c.wait("done", 0), "done")
        with self.assertRaises(hi.InputError):
            c.wait("done", 0)     # one line answers one wait

    def test_wait_matches_a_prompt_without_a_newline(self):
        self.assertEqual(hi.LogCursor(str(self.log)).wait(r"^\$ $", 0), "$ ")

    def test_wait_across_chunks(self):
        with mock.patch.object(hi.LogCursor, "CHUNK", 7):
            self.add("a long line without end, then\nneedle\n")
            self.assertEqual(hi.LogCursor(str(self.log)).wait("^needle$", 0), "needle")

    def test_wait_ends_when_the_guest_is_gone(self):
        t0 = time.monotonic()
        with self.assertRaisesRegex(hi.InputError, "exited"):
            hi.LogCursor(str(self.log), lambda: False).wait("never", 60000)
        self.assertLess(time.monotonic() - t0, 5)

    def play(self, docs, **kw):
        did = []

        def act(step):
            did.append(step["value"])
            if step["value"] == "b":
                raise hi.InputError("refused")
        steps = [hi.parse_step(d) for d in docs]
        r = hi.run_steps(steps, dict.fromkeys(hi.STEP_VERBS, act),
                         hi.LogCursor(str(self.log)), **kw)
        return r, did

    def test_failure_skips_the_rest(self):
        r, did = self.play(["wait:ready", "key:a", "key:b", "key:c"])
        self.assertEqual((r["ok"], r["failed_step"], did), (False, 3, ["a", "b"]))
        self.assertEqual([s["ok"] for s in r["steps"]], [True, True, False, False])
        self.assertEqual(r["steps"][2]["error"], "refused")
        self.assertTrue(r["steps"][3]["skipped"])

    def test_keep_going_still_fails(self):
        r, did = self.play(["key:b", "key:c"], keep_going=True)
        self.assertEqual((r["ok"], r["failed_step"], did), (False, 1, ["b", "c"]))


class GateRules(unittest.TestCase):
    def test_start_options(self):
        self.assertEqual(hg.start_argv({"vga": "vmware", "tablet": True, "ff_gui": False}),
                         ["--vga=vmware", "--tablet"])
        for bad in ({"extra_arg": "-hda"}, {"tablet": "yes"}, {"snapshottable": True},
                    {"data_img": "x"}, {"features": 1}):
            with self.assertRaises(hi.InputError, msg=bad):
                hg.start_argv(bad)

    def test_scenario_rules(self):
        for bad in ('["shot:/a.png"]', '["shot:../a.png"]', '["send:x"]'):
            with self.assertRaises(hi.InputError, msg=bad):
                hg.check_scenario(hi.load_scenario(bad))
        hg.check_scenario(hi.load_scenario(
            '{"start": {"serial_input": true}, "steps": ["send:x", "shot:d/a.png"]}'))

    def test_counting(self):
        steps = [hi.parse_step("key:a"), hi.parse_step({"key": "b", "name": "two"})]
        ok, no = {"ok": True}, {"ok": False}
        boots = [{"smp": 1, "ok": True, "steps": [ok, ok]},
                 {"smp": 1, "ok": False, "steps": [ok, no]},
                 {"smp": 1, "ok": False, "error": "start: no"},
                 {"smp": 2, "ok": True, "steps": [ok, ok]},
                 {"smp": 2, "ok": False, "not_run": True}]
        t = hg.tally(boots, steps, [1, 2], 3)
        self.assertEqual([(t[c]["pass"], t[c]["of"], t[c]["ran"]) for c in "12"],
                         [(1, 3, 3), (1, 3, 1)])
        self.assertEqual([s["pass"] for s in t["1"]["steps"]], [2, 1])
        self.assertEqual(t["1"]["steps"][1]["name"], "two")

    def test_a_changed_kernel_is_noticed(self):
        g = hg.Gate([], {"start": {}}, Path("."), 1, [1], 1, [], "/nonexistent")
        self.assertTrue(g.same_kernel({"staged_build": {"line": "A"}}))
        self.assertTrue(g.same_kernel({"staged_build": {"line": "A"}}))
        self.assertFalse(g.same_kernel({"staged_build": {"line": "B"}}))


    def test_how_a_guest_may_end(self):
        up = {"running": True, "exit_cause": "running"}
        gone = {"running": False, "exit_cause": "unknown_exit"}
        for status, good in (
                (up, True), (gone, False), ({}, False),
                ({**gone, "exit_cause": "suite_finished:passed"}, True),
                ({**gone, "exit_cause": "suite_finished:failed"}, False),
                ({**gone, "exit_cause": "runner_finished:BBDEMO"}, True),
                ({**gone, "exit_cause": "firefox_exited_clean:code=0"}, True),
                ({**gone, "exit_cause": "firefox_crashed:relaunches=5"}, False),
                ({**up, "terminal_cause": "livelock-autoreap"}, False),
                ({**up, "guest_halted_cause": "panic"}, False)):
            self.assertEqual(hg.bad_end(status) == "", good, status)

    def test_an_error_in_one_boot_leaves_the_others(self):
        class Broken(hg.Gate):
            def call(self, args, timeout, killable=False, home=""):
                n = Path(home).name[-1]
                if n == "2":
                    raise OSError(28, "No space left on device")
                if n == "3" and args[0] == "steps":
                    raise RuntimeError("surprise")
                return 0, {"start": {"sid": "s"}, "steps": {"ok": True, "steps": []},
                           "status": {"running": True}}.get(args[0], {}), ""
        with tempfile.TemporaryDirectory() as d:
            private = Path(d) / "private"
            private.mkdir()
            with mock.patch.object(hg, "sweep", return_value=[]) as sweep:
                r = Broken([], {"name": "", "start": {}, "steps": []}, Path(d), 4,
                           [1], 1, [], str(private)).run(build=False)
            self.assertFalse(private.exists())
        # Each boot's own folder, also after an error, and at the end all.
        self.assertEqual([c.args[0] for c in sweep.call_args_list],
                         [f"{private}/1-{n}/" for n in (1, 2, 3, 4)] + [str(private)])
        self.assertEqual((r["ok"], r["by_smp"]["1"]["pass"], r["by_smp"]["1"]["ran"]),
                         (False, 2, 4))
        self.assertEqual([b["ok"] for b in r["boots"]], [True, False, False, True])
        self.assertIn("No space", r["boots"][1]["error"])
        self.assertIn("surprise", r["boots"][2]["error"])

    def test_whose_processes_a_sweep_may_kill(self):
        with tempfile.TemporaryDirectory() as d:
            pids = []
            # Two boots, and a build, which uses the gate's directory itself.
            for home in (f"{d}/1-1/", f"{d}/1-10/", d):
                p = subprocess.Popen(["cat"], stdin=subprocess.PIPE, bufsize=0,
                                     stdout=subprocess.PIPE,
                                     env={**os.environ, "ASTRYX_HARNESS_DIR": home})
                for undo in (p.wait, p.kill, p.stdout.close, p.stdin.close):
                    self.addCleanup(undo)
                p.stdin.write(b"x")
                self.assertEqual(p.stdout.read(1), b"x")        # it is up
                pids.append(p.pid)
            self.assertEqual(hg.processes_of(f"{d}/1-1/"), pids[:1])
            self.assertEqual(hg.processes_of(d), sorted(pids[:2]))

    def test_sweep_survives_a_guest_that_is_already_gone(self):
        p = subprocess.Popen(["true"])
        p.wait()
        with mock.patch.object(hg, "processes_of", side_effect=[[p.pid], []]):
            self.assertEqual(hg.sweep("/nonexistent"), [])


class QemuArguments(unittest.TestCase):
    def build(self, **kw):
        with mock.patch.dict(os.environ):
            os.environ.pop("ASTRYX_VNC", None)
            return astryx_qemu.build_qemu_cmd("", "", "/x/log", ovmf_code="c",
                                              ovmf_vars="v", esp_dir="e", kvm=False, **kw)

    def test_defaults_are_unchanged(self):
        cmd = self.build()
        self.assertIn("file,id=ser0,path=/x/log,append=off", cmd)
        self.assertTrue(any(a.startswith("isa-debug-exit") for a in cmd))
        self.assertNotIn("-vga", cmd)
        self.assertFalse(any("tablet" in a for a in cmd))

    def test_new_options(self):
        cmd = self.build(serial_input_sock="/x/s", debug_exit=False,
                         vga="vmware", tablet=True)
        self.assertIn("socket,id=ser0,path=/x/s,server=on,wait=off,"
                      "logfile=/x/log,logappend=off", cmd)
        self.assertFalse(any(a.startswith("isa-debug-exit") for a in cmd))
        self.assertEqual(cmd[cmd.index("-vga") + 1], "vmware")
        self.assertEqual(sum("virtio-tablet" in a for a in cmd), 1)


class Harness(unittest.TestCase):
    """The commands themselves, in a throw-away checkout with a fake QEMU."""

    def setUp(self):
        d = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(d.cleanup)
        tmp = Path(d.name).resolve()
        self.root, self.hdir, self.box = tmp / "r", tmp / "h", tmp / "q"
        for p in (self.root / "scripts", self.root / "ci", self.box, tmp / "bin",
                  self.root / "build/esp/EFI/astryx", self.root / "build/esp/EFI/BOOT"):
            p.mkdir(parents=True)
        for name in ("qemu-harness", "watch-test", "astryx_qemu", "ci_verdict",
                     "harness_input", "harness_gate", "qga_client"):
            text = (SCRIPTS / f"{name}.py").read_text()
            (self.root / f"scripts/{name}.py").write_text(
                text.replace("/usr/share/OVMF", str(tmp)))
        for f in ("OVMF_CODE_4M.fd", "OVMF_VARS_4M.fd", "r/build/data.img",
                  "r/build/esp/EFI/astryx/kernel.bin", "r/build/esp/EFI/BOOT/BOOTX64.EFI"):
            (tmp / f).write_bytes(b"x")
        shutil.copy(SCRIPTS / "tests/fake_qemu.py", tmp / "bin/qemu-system-x86_64")
        self.env = {**os.environ, "ASTRYX_HARNESS_DIR": str(self.hdir),
                    "PATH": f"{tmp / 'bin'}:{os.environ['PATH']}",
                    "FAKE_QEMU_DIR": str(self.box)}
        self.addCleanup(self.kill_guests)

    def alive(self):
        return [int(p.name.split("-")[1]) for p in self.box.glob("alive-*")]

    def kill_guests(self):
        for pid in self.alive():
            with contextlib.suppress(ProcessLookupError):
                os.kill(pid, signal.SIGKILL)

    def argv(self, *args):
        return [sys.executable, str(self.root / "scripts/qemu-harness.py"),
                *map(str, args)]

    def run_(self, *args, **env):
        p = subprocess.run(self.argv(*args), env={**self.env, **env},
                           capture_output=True, text=True, timeout=120)
        try:
            return p.returncode, json.loads(p.stdout)
        except ValueError:
            self.fail(f"{args}: no JSON: {p.stdout!r} {p.stderr[-2000:]}")

    def start(self, *args, **env):
        return self.run_("start", "--no-build", "--no-regen-data-img", "--no-kvm",
                         *args, **env)

    def module(self):
        spec = importlib.util.spec_from_file_location(
            "qemu_harness_input_test", self.root / "scripts/qemu-harness.py")
        qh = importlib.util.module_from_spec(spec)
        with mock.patch.dict(os.environ, self.env):
            spec.loader.exec_module(qh)
        return qh

    # ── start ──

    def test_start_fails_on_a_taken_host_port(self):
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            s.listen()
            port = s.getsockname()[1]
            for opt in ("--ssh-host-port", "--http-host-port", "--kdb-host-port",
                        "--gdb-port"):
                rc, r = self.start(opt, port)
                self.assertEqual((rc, r["ok"], r["reason"], r["ports_in_use"]),
                                 (1, False, "host_port_in_use", [port]), opt)
                self.assertNotIn("sid", r)
        self.assertEqual(list(self.hdir.glob("*.json")), [])

    def test_start_fails_when_qemu_exits(self):
        rc, r = self.start(FAKE_QEMU_MODE="refuse")
        self.assertEqual((rc, r["ok"], r["reason"], r["exit_code"]),
                         (1, False, "qemu_exited", 1))
        self.assertIn("no such luck", r["error"])
        self.assertEqual(self.run_("list")[1], [])
        self.assertEqual(list(self.hdir.glob("*.esp")), [])

    def test_derived_port_skips_a_taken_one(self):
        qh = self.module()
        with mock.patch.object(qh, "_port_is_free", lambda p: p not in (105, 106)):
            self.assertEqual(qh._derive_port(100, 10, "5"), 107)
            self.assertEqual(qh._derive_port(100, 10, "4"), 104)

    def test_protected_image_cannot_be_given_writable(self):
        img = self.root / "build/data.img"
        (self.root / "link").symlink_to(img)
        os.link(img, self.root / "hard,link")
        for opt, value in (
                ("-drive", f"file={img},format=raw"), ("-hdb", img),
                ("-drive", "file=build/data.img,format=raw,if=none,id=z"),
                ("-drive", "file=build/data.img,snapshot=on,snapshot=off"),
                ("-drive", "format=raw,file=file:build/../build/data.img"),
                ("-drive", "file=hard,,link,format=raw"), ("-hdb", "link"),
                ("-blockdev", '{"driver": "file", "filename": "build/data.img"}')):
            rc, r = self.start("--protect-data-img", f"--extra-arg={opt}",
                               f"--extra-arg={value}")
            self.assertEqual((rc, r.get("reason")), (1, "data_img_writable"), value)
        self.assertEqual(list(self.box.iterdir()), [])     # nothing was launched
        rc, r = self.start("--protect-data-img", "--extra-arg=-drive",
                           "--extra-arg=file=build/data.img,if=none,readonly=on")
        self.assertEqual(rc, 0, r)
        self.run_("stop", r["sid"])

    def test_interrupted_start_leaves_a_session_that_can_be_stopped(self):
        p = subprocess.Popen(self.argv("start", "--no-build", "--no-regen-data-img",
                                       "--no-kvm"),
                             env={**self.env, "FAKE_QEMU_MODE": "hang"},
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.addCleanup(p.kill)
        # Once QEMU is up, `start` waits 20 s for its answer; the session has
        # to be there before that wait ends.
        for seen, limit in ((self.alive, 60),
                            (lambda: list(self.hdir.glob("*.json")), 10)):
            deadline = time.monotonic() + limit
            while not seen() and time.monotonic() < deadline:
                time.sleep(0.05)
        p.terminate()
        self.assertEqual(p.wait(), -signal.SIGTERM)
        (sess,) = self.run_("list")[1]
        self.assertEqual((sess["running"], [sess["pid"]]), (True, self.alive()))
        self.assertEqual(self.run_("stop", sess["sid"])[0], 0)
        self.assertEqual(self.alive(), [])

    # ── one guest ──

    def test_type_look_and_stop(self):
        rc, r = self.start("--kdb-host-port", 0)
        self.assertEqual((rc, r["qemu_ready"]), (0, True))
        sid, png = r["sid"], self.hdir / "a.png"
        self.assertEqual(self.run_("key", sid, "a", "--text", "b", "--enter",
                                   "--hold-ms", 1, "--gap-ms", 0, "--repeat", 2),
                         (0, {"ok": True, "pressed": 6}))
        rc, r = self.run_("grep", sid, "typed")
        self.assertEqual(r, ["typed: ab", "typed: ab"])
        for name in ("screenshot", "screendump"):
            rc, r = self.run_(name, sid, png)
            self.assertEqual((rc, r["width"], r["height"]), (0, 4, 2))
            self.assertEqual(png.read_bytes()[:4], b"\x89PNG")
        rc, r = self.run_("send", sid, "x")
        self.assertEqual((rc, r["ok"]), (1, False))
        self.assertIn("--serial-input", r["error"])
        rc, r = self.run_("steps", sid, "wait:ready", "line:hi", "wait:typed: hi")
        self.assertEqual((rc, r["ok"], r["steps"][2]["line"]), (0, True, "typed: hi"))
        rc, r = self.run_("steps", sid, "line:quit", "wait:never")
        self.assertEqual((rc, r["ok"]), (1, False))
        self.assertEqual(self.run_("stop", sid)[0], 0)

    def test_bad_requests_fail_with_json(self):
        sid = self.start()[1]["sid"]
        for args in (["key", sid], ["key", sid, "nosuch"], ["key", sid, "a", "--repeat", 0],
                     ["mouse", sid], ["mouse", sid, "--double"], ["steps", sid],
                     ["steps", sid, "nonsense"], ["steps", sid, "--file", "/nonexistent"],
                     ["key", "nosid", "a"], ["send", "nosid", "a"]):
            rc, r = self.run_(*args)
            self.assertEqual((rc, "error" in r), (1, True), args)
        self.assertEqual(self.run_("grep", sid, "typed")[1], [])
        self.run_("stop", sid)

    # ── gate ──

    def scenario(self, steps, **start):
        f = self.root / "s.json"
        f.write_text(json.dumps({"start": start, "steps": steps}))
        return ["gate", f, "--no-build", "--no-kvm", "--out", self.root / "out"]

    def guests(self):
        return [json.loads(p.read_text()) for p in self.box.glob("argv-*")]

    def test_gate_counts_per_cpu_count_and_step(self):
        rc, r = self.run_(*self.scenario(
            ["wait:ready", "shot:a.png",
             {"wait": "cpu count 1", "from_start": True, "timeout_ms": 100}]),
            "--boots", 2, "--jobs", 2)
        self.assertEqual((rc, r["ok"], r["guests_left"], self.alive()), (1, False, [], []))
        self.assertEqual({c: (v["pass"], v["of"]) for c, v in r["by_smp"].items()},
                         {"1": (2, 2), "2": (0, 2)})
        self.assertEqual([s["pass"] for s in r["by_smp"]["2"]["steps"]], [2, 2, 0],
                         [b.get("error") for b in r["boots"]])
        guests = self.guests()
        self.assertEqual(len(guests), 4)
        self.assertLessEqual(max(g["alive"] for g in guests), 2)
        img = str(self.root / "build/data.img")
        for g in guests:
            self.assertTrue(all("snapshot=on" in a for a in g["argv"] if img in a))
        self.assertEqual(Path(img).read_bytes(), b"x")
        for name in ("a.png", "serial.log", "boot.json"):
            self.assertTrue((self.root / "out/smp2-boot2" / name).stat().st_size, name)
        self.assertEqual(json.loads((self.root / "out/result.json").read_text()), r)
        self.assertEqual(list(self.hdir.glob("gate-*")), [])
        # The same folder again would mix two runs.
        self.assertEqual(self.run_(*self.scenario(["key:a"]))[0], 1)
        self.assertEqual(len(self.guests()), 4)

    def test_gate_fails_a_boot_whose_kernel_halted(self):
        rc, r = self.run_(*self.scenario(["line:crash", "wait:Code"]),
                          "--boots", 1, "--smp", 1)
        self.assertEqual((rc, r["by_smp"]["1"]["pass"], r["boots"][0]["failed_step"]),
                         (1, 0, None))
        self.assertEqual(r["boots"][0]["guest_halted_cause"], "bugcheck:0xdead0001")

    def test_gate_fails_a_boot_whose_guest_vanished(self):
        rc, r = self.run_(*self.scenario(["line:vanish", "sleep:2"]),
                          "--boots", 1, "--smp", 1)
        (boot,) = r["boots"]
        self.assertEqual((rc, r["by_smp"]["1"]["pass"], boot["failed_step"],
                          boot["running"]), (1, 0, None, False))
        self.assertIn("unknown_exit", boot["error"])

    def test_gate_stops_the_guest_of_a_start_that_never_ends(self):
        f = self.root / "scripts/harness_gate.py"
        text = f.read_text()
        self.assertIn("= 300, 60, 3600", text)
        f.write_text(text.replace("= 300, 60, 3600", "= 10, 60, 3600"))
        rc, r = self.run_(*self.scenario(["key:a"]), "--boots", 2, "--smp", 1,
                          FAKE_QEMU_MODE="hang")
        self.assertEqual((rc, r["guests_left"], self.alive()), (1, [], []))
        self.assertIn("no answer within 10 s", r["boots"][0]["error"])
        # The first guest was gone before the second one started.
        self.assertEqual([g["alive"] for g in self.guests()], [1, 1])

    def test_gate_reports_a_guest_that_does_not_start(self):
        rc, r = self.run_(*self.scenario(["key:a"]), "--boots", 1, "--smp", 1,
                          FAKE_QEMU_MODE="refuse")
        self.assertEqual((rc, r["ok"]), (1, False))
        self.assertIn("no such luck", r["boots"][0]["error"])

    def test_gate_ends_the_helpers_of_its_boots(self):
        # Helpers that write to the session directory all the time, and make
        # it again if it is gone.  They give up by themselves after 20 s.
        f = self.root / "scripts/qemu-harness.py"
        text = f.read_text()
        self.assertEqual(text.count("\nimport argparse\n"), 1)
        f.write_text(text.replace("\nimport argparse\n", """
import os, pathlib, sys, time
if sys.argv[1] in ("_watch", "_ff_variant_verify"):
    pathlib.Path(os.environ["FAKE_QEMU_DIR"], "helper" + sys.argv[1]).touch()
    home, end = pathlib.Path(os.environ["ASTRYX_HARNESS_DIR"]), time.time() + 20
    while time.time() < end:
        home.mkdir(parents=True, exist_ok=True)
        (home / "late").touch()
        time.sleep(0.001)
    sys.exit()
import argparse
"""))
        rc, r = self.run_(*self.scenario(["wait:ready", "sleep:1"]),
                          "--boots", 1, "--smp", 1)
        self.assertEqual((rc, r["ok"], r["guests_left"]), (0, True, []))
        self.assertEqual(sorted(p.name for p in self.box.glob("helper*")),
                         ["helper_ff_variant_verify", "helper_watch"])
        for _ in range(2):
            self.assertEqual(list(self.hdir.glob("gate-*")), [])
            time.sleep(1)

    def test_a_late_helper_does_not_bring_the_directory_back(self):
        for helper in ("_watch", "_ff_variant_verify"):
            p = subprocess.run(self.argv(helper, "s1"), env=self.env,
                               capture_output=True, text=True, timeout=60)
            self.assertEqual((p.returncode, p.stderr), (0, ""), helper)
            self.assertFalse(self.hdir.exists(), helper)

    def test_gate_will_not_start_a_guest_that_could_write_the_image(self):
        f = self.root / "scripts/astryx_qemu.py"
        f.write_text(f.read_text().replace("snapshot=on", "snapshot=off"))
        rc, r = self.run_(*self.scenario(["key:a"]), "--boots", 1, "--smp", 1)
        self.assertEqual((rc, r["ok"], self.guests()), (1, False, []))
        self.assertIn("could write", r["boots"][0]["error"])

    def interrupt(self, sig, mode):
        p = subprocess.Popen(self.argv(*self.scenario([{"sleep": 300}]),
                                       "--boots", 2, "--smp", "1,2", "--jobs", 2),
                             env={**self.env, "FAKE_QEMU_MODE": mode}, text=True,
                             stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        self.addCleanup(p.stdout.close)
        self.addCleanup(p.kill)
        deadline = time.monotonic() + 60
        while len(self.alive()) < 2 and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertEqual(len(self.alive()), 2)
        if not mode:
            time.sleep(2)           # into the steps
        p.send_signal(sig)
        r = json.loads(p.communicate(timeout=60)[0])
        self.assertEqual(p.returncode, 128 + sig)
        self.assertEqual((r["ok"], r["interrupted"], r["guests_left"]), (False, True, []))
        self.assertEqual(self.alive(), [])
        self.assertEqual(len(self.guests()), 2)      # and no new one was started
        self.assertEqual(list(self.hdir.glob("gate-*")), [])

    def test_gate_stops_its_guests_when_interrupted_in_the_steps(self):
        self.interrupt(signal.SIGINT, "")

    def test_gate_stops_its_guests_when_interrupted_in_start(self):
        self.interrupt(signal.SIGTERM, "slow")

    # ── the session file ──

    def test_a_session_is_never_seen_half_written(self):
        qh, seen = self.module(), []
        path = self.hdir / "s1.json"

        class Reader(dict):
            """Reads the file, as another command would, while it is written."""
            def items(self):
                seen.append(json.loads(path.read_text()))
                return super().items()
        qh._save_session({"sid": "s1", "n": 1})
        with path.open() as already_open:
            qh._save_session(Reader(sid="s1", n=2))
            self.assertEqual(json.load(already_open), {"sid": "s1", "n": 1})
        self.assertEqual([s["n"] for s in seen], [1])
        # The same for a change made by the watcher.
        qh._change_session("s1", lambda s: s.update(more=Reader(a=1)))
        self.assertEqual([s["n"] for s in seen], [1, 2])
        self.assertEqual(json.loads(path.read_text()),
                         {"sid": "s1", "n": 2, "more": {"a": 1}})
        self.assertEqual([p.name for p in self.hdir.glob("s1*")], ["s1.json"])

    def test_the_watcher_changes_only_its_own_fields(self):
        qh = self.module()
        qh._save_session({"sid": "s1", "serial_log": "x"})
        det = qh.LivelockDetector(reap_sc=1, reap_secs=1)
        threads = [threading.Thread(target=f) for f in (
            lambda: [qh._ll_persist_suspected("s1", False, det, None)
                     for _ in range(50)],
            lambda: [qh._change_session("s1", lambda s: s.update(
                count=s.get("count", 0) + 1)) for _ in range(50)],
            lambda: [qh._change_session("s1", lambda s: s.update(
                count=s.get("count", 0) + 1)) for _ in range(50)])]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        sess = json.loads((self.hdir / "s1.json").read_text())
        self.assertEqual((sess["serial_log"], sess["count"],
                          sess["livelock_suspected"]), ("x", 100, False))

    def test_a_stopped_session_does_not_come_back(self):
        qh = self.module()
        det = qh.LivelockDetector(reap_sc=1, reap_secs=1)
        qh._ll_persist_suspected("gone", False, det, None)
        qh._stamp_qemu_exit("gone", str(self.root / "log"))
        self.assertIsNone(qh._change_session("gone", lambda s: None))
        self.assertEqual(list(self.hdir.glob("gone.json*")), [])

    # ── reports ──

    def test_exit_cause(self):
        qh, log = self.module(), self.root / "log"
        crash = "[FFTEST] FF crashed (exit=-11) at sc=1 \u2014 relaunching (retry 1/5)\n"
        run = "[FFTEST] Launching /ff ...\n"
        for text, cause, info in (
            ("[BBDEMO] applet ok\n[BBDEMO] DONE\n", "runner_finished:BBDEMO", None),
            ("[GUITEST] DONE frames=60\n", "runner_finished:GUITEST", None),
            ("[TEST SUITE] \u2713 ALL TESTS PASSED\n", "suite_finished:passed", None),
            ("[TEST SUITE] \u2717 1 TESTS FAILED\n", "suite_finished:failed", None),
            ("[BBDEMO] DONE\n*** AETHER\nBUGCHECK 0xdead0004\n", "bugcheck:0xdead0004", None),
            ("[BBDEMO] applet ok\n", "unknown_exit", None),
            (run + crash + run + "[FFTEST] Firefox crashed after 9 ticks \u2014 relaunch "
             "budget exhausted (5/5)\n[FFTEST] DONE\n", "firefox_crashed:relaunches=5",
             {"ff_launches": 2, "ff_crashes": 2}),
            (run + "[FFTEST] Timeout after 300000 ticks \u2014 Firefox still running\n"
             "[FFTEST] DONE\n", "firefox_timeout", {"ff_launches": 1, "ff_crashes": 0}),
            (run + crash + run + "[GATE] ff-exit-clean code=0\n[FFTEST] DONE\n",
             "firefox_exited_clean:code=0", {"ff_launches": 2, "ff_crashes": 1}),
            ("[FFTEST] DONE\n", "firefox_exited_clean", None),
        ):
            log.write_text(text)
            self.assertEqual(qh._classify_exit_cause(str(log), False), cause)
            self.assertEqual(qh._exit_info(str(log), False), info, cause)
        self.assertEqual(qh._classify_exit_cause(str(log), True), "running")

    def test_programs_an_image_needs(self):
        qh = self.module()
        r = qh._resolve_demo_binary_flags(["busybox-test"], {})
        self.assertEqual((r["flags"], r["env"], r["sources"]["--busybox"]),
                         (["--busybox"], {"ASTRYXOS_BUSYBOX": "1"}, "feature"))
        r = qh._resolve_demo_binary_flags(["wget-test", "busybox-test"], {})
        self.assertEqual(r["flags"], ["--busybox"])
        r = qh._resolve_demo_binary_flags(["oracle-test"], {})
        self.assertEqual((r["flags"], r["sources"]["--oracle"]), (["--oracle"], "feature"))
        self.assertEqual(qh._resolve_demo_binary_flags(["test-mode"], {})["flags"], [])

    def test_crashed_out_browser_is_not_a_clean_exit(self):
        log = self.root / "log"
        self.hdir.mkdir()
        (self.hdir / "s1.json").write_text(json.dumps(
            {"sid": "s1", "pid": 0, "serial_log": str(log),
             "features": "firefox-test-core"}))
        gave_up = ("[FFTEST] Firefox crashed after 9 ticks \u2014 relaunch budget "
                   "exhausted (5/5)\n")
        opened = "[FF/open-ret] pid=1 path=/a/libxul.so ret=3\n"
        for text, clean in ((gave_up, False), ("", True)):
            log.write_text(opened + text + "[FFTEST] DONE\n")
            self.assertIs(self.run_("results", "s1")[1]["firefox"]["clean_exit"], clean)

    def test_qmp_command_to_a_qemu_that_goes_away_fails(self):
        a, b = socket.socketpair()
        qmp = self.module().QMP("unused")
        qmp._s = a
        t = threading.Thread(target=lambda: (b.recv(4096), b.close()))
        t.start()
        self.assertIn("error", qmp.execute("send-key"))
        t.join()
        qmp.close()


if __name__ == "__main__":
    unittest.main()
