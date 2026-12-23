"""
harness_gate.py: play one scenario over many fresh boots and count.

The work behind `qemu-harness.py gate`.  Every guest is driven through the
harness's own commands (start, steps, status, stop) run as child processes in
a private ASTRYX_HARNESS_DIR, so a gate cannot touch another caller's sessions
and can find everything it started by that directory's name.
"""
import concurrent.futures
import contextlib
import json
import os
import shutil
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

import harness_input as hi

# Scenario "start" keys and their types: the `start` options that make sense
# for a fresh, disposable guest.  Options that could write a disk image or
# take a fixed host port (one per guest) are left out on purpose.
START_KEYS = {
    "features": str, "trace": bool, "vga": str, "tablet": bool,
    "serial_input": bool, "no_debug_exit": bool, "no_livelock_reap": bool,
    "ff_url": str, "ff_gui": bool, "firefox_variant": str, "cpu": str,
    "session": str,
}
START_TIMEOUT_S, STOP_TIMEOUT_S, BUILD_TIMEOUT_S = 300, 60, 3600
# exit_cause of a guest that ended as it should.
GOOD_ENDS = ("suite_finished:passed", "runner_finished:", "firefox_exited_clean")
_SOCKET_PATH_MAX = 107          # sun_path, unix(7)


class Cancelled(Exception):
    pass


def start_argv(start: dict) -> list:
    """The `start` arguments a scenario asks for."""
    argv = []
    for key, value in start.items():
        if key not in START_KEYS or type(value) is not START_KEYS[key]:
            raise hi.InputError(
                f"scenario: start.{key} is not one of "
                f"{', '.join(START_KEYS)}, or has the wrong type")
        opt = "--" + key.replace("_", "-")
        if value is True:
            argv.append(opt)
        elif value is not False:
            argv.append(f"{opt}={value}")
    return argv


def check_scenario(scenario: dict) -> None:
    """Rules that only matter when many boots play the same scenario."""
    start_argv(scenario["start"])
    for s in scenario["steps"]:
        path = Path(s["value"]) if s["do"] == "screenshot" else None
        if path and (path.is_absolute() or ".." in path.parts):
            raise hi.InputError(f"scenario: screenshot {str(path)!r} must be a "
                                "name inside the boot's own output folder")
        if s["do"] == "send" and not scenario["start"].get("serial_input"):
            raise hi.InputError("scenario: a send step needs "
                                '"start": {"serial_input": true}')


def tally(boots: list, steps: list, smps: list, n: int) -> dict:
    """k of n per CPU count, for whole boots and for every step.  `of` is the
    number asked for: a boot that never ran is not a pass."""
    out = {}
    for smp in smps:
        mine = [b for b in boots if b["smp"] == smp]
        per_step = []
        for i, s in enumerate(steps):
            done = [b["steps"][i] for b in mine if len(b.get("steps", [])) > i]
            per_step.append({"step": i + 1, "do": s["do"], "value": s["value"],
                             **({"name": s["name"]} if "name" in s else {}),
                             "pass": sum(r["ok"] is True for r in done), "of": n})
        out[str(smp)] = {"pass": sum(b["ok"] is True for b in mine), "of": n,
                         "ran": sum(not b.get("not_run") for b in mine),
                         "steps": per_step}
    return out


def processes_of(private_dir: str) -> list:
    """Pids of this user's processes that belong to the boots below
    `private_dir`: QEMUs whose command line names it, and all that inherited a
    boot's harness directory.  The latter finds the helpers `start` leaves
    running in the background (`_watch`, `_ff_variant_verify`), whatever they
    have got to; a build uses `private_dir` itself and is not meant."""
    home = b"ASTRYX_HARNESS_DIR=" + os.fsencode(os.path.join(private_dir, ""))
    found = []
    for p in Path("/proc").glob("[0-9]*"):
        try:
            argv = (p / "cmdline").read_bytes().split(b"\0")
        except OSError:
            continue
        env = []
        with contextlib.suppress(OSError):      # not ours to read, or just gone
            env = (p / "environ").read_bytes().split(b"\0")
        # argv[1] too: QEMU may be a wrapper script run by an interpreter.
        if any(v.startswith(home) for v in env) or (
                any(os.path.basename(a).startswith(b"qemu-system") for a in argv[:2])
                and any(os.fsencode(private_dir) in a for a in argv)):
            found.append(int(p.name))
    return sorted(found)


def sweep(private_dir: str, timeout: float = 5.0) -> list:
    """Kill the guests and helpers of `private_dir` and wait until they are
    gone; returns those that would not go."""
    deadline = time.monotonic() + timeout
    while True:
        left = processes_of(private_dir)
        if not left or time.monotonic() >= deadline:
            return left
        for pid in left:
            # It may exit between the look and the signal.
            with contextlib.suppress(ProcessLookupError, PermissionError):
                os.kill(pid, signal.SIGKILL)
        time.sleep(0.1)


def bad_end(status: dict) -> str:
    """Why the guest's state after the last step is not a pass, or ""."""
    cause = str(status.get("exit_cause"))
    if "running" not in status:
        return "status: no answer"
    if status.get("guest_halted_cause"):
        return f"the kernel halted: {status['guest_halted_cause']}"
    if status.get("terminal_cause") == "livelock-autoreap":
        return "the livelock guard stopped the guest"
    if not status["running"] and not cause.startswith(GOOD_ENDS):
        return f"the guest exited: {cause}"
    return ""


class Gate:
    def __init__(self, harness: list, scenario: dict, out: Path, boots: int,
                 smps: list, jobs: int, start_args: list, private: str):
        self.harness, self.scenario, self.out = harness, scenario, out
        self.boots, self.smps, self.jobs = boots, smps, jobs
        self.start_args = start_argv(scenario["start"]) + start_args
        self.private = private      # an empty directory of ours; run() removes it
        self.lock = threading.Lock()
        self.signal = 0
        self.killable = set()
        self.kernel = None

    def call(self, args: list, timeout: float, killable: bool = False,
             home: str = "") -> tuple:
        """(exit code, last line of output as JSON or {}, stderr) of one
        harness command.  Children get their own process group: a Ctrl-C at
        the terminal reaches only the gate, which then stops guests in order.
        A `start` is not killable, or its guest could be left behind.  `home`
        is the harness directory it uses."""
        env = {k: v for k, v in os.environ.items() if k != "ASTRYX_VNC"}
        env["ASTRYX_HARNESS_DIR"] = home or self.private
        with self.lock:
            if self.signal and args[0] != "stop":
                raise Cancelled()
            p = subprocess.Popen(self.harness + args, env=env, text=True,
                                 stdin=subprocess.DEVNULL,
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                 start_new_session=True)
            if killable:
                self.killable.add(p)
        try:
            out, err = p.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            os.killpg(p.pid, signal.SIGKILL)
            out, err = p.communicate()
            err += f"\n{args[0]}: no answer within {timeout:.0f} s"
        finally:
            with self.lock:
                self.killable.discard(p)
        try:
            reply = json.loads(out.strip().splitlines()[-1])
        except (IndexError, ValueError):
            reply = {}
        return p.returncode, reply if isinstance(reply, dict) else {}, err

    def same_kernel(self, reply: dict) -> bool:
        """Every boot must run the kernel the first one ran."""
        line = (reply.get("staged_build") or {}).get("line")
        with self.lock:
            self.kernel = self.kernel or line
            return line == self.kernel

    def home(self, smp: int, n: int) -> str:
        """One boot's own harness directory; everything in it is that boot's."""
        return os.path.join(self.private, f"{smp}-{n}", "")

    def boot(self, smp: int, n: int) -> dict:
        """Play the scenario on one guest.  Always returns a record: whatever
        goes wrong in one boot is that boot's error."""
        folder, home = self.out / f"smp{smp}-boot{n}", self.home(smp, n)
        rec = {"smp": smp, "boot": n, "ok": False, "dir": str(folder)}
        for work in (self.play, self.clean_up):
            try:
                work(rec, folder, home)
            except Cancelled:
                rec.update(ok=False, error="interrupted")
                if "sid" not in rec:
                    rec["not_run"] = True
            except Exception as e:
                rec["ok"] = False
                rec.setdefault("error", f"{type(e).__name__}: {e}")
        print(f"[gate] smp={smp} boot {n}/{self.boots}: "
              f"{'pass' if rec['ok'] else 'FAIL'}"
              f"{' (' + str(rec['error']) + ')' if rec.get('error') else ''}",
              file=sys.stderr)
        return rec

    def play(self, rec: dict, folder: Path, home: str) -> None:
        _, st, err = self.call(
            ["start", "--no-build", "--no-regen-data-img",
             "--protect-data-img", "--smp", str(rec["smp"])] + self.start_args,
            START_TIMEOUT_S, home=home)
        folder.mkdir()
        sid = st.get("sid")
        if not sid:
            rec["error"] = "start: " + (st.get("error") or err.strip()[-400:])
            return
        rec["sid"] = sid
        if not self.same_kernel(st):
            rec["error"] = "the staged kernel changed during the gate"
            return
        _, played, err = self.call(
            ["steps", sid, "--file", str(self.out / "scenario.json"),
             "--out-dir", str(folder)],
            hi.worst_case_s(self.scenario["steps"]) + 120, killable=True, home=home)
        rec["steps"] = played.get("steps", [])
        rec["failed_step"] = played.get("failed_step")
        if "ok" not in played:
            rec["error"] = "steps: " + err.strip()[-400:]
        elif rec["failed_step"]:
            rec["error"] = (f"step {rec['failed_step']}: "
                            + rec["steps"][rec["failed_step"] - 1]["error"])
        _, status, _ = self.call(["status", sid], STOP_TIMEOUT_S, home=home)
        for key in ("running", "exit_cause", "guest_halted_cause", "terminal_cause"):
            rec[key] = status.get(key)
        # A guest that played every step and then died is not a pass.
        end = bad_end(status)
        if end:
            rec.setdefault("error", end)
        rec["ok"] = played.get("ok") is True and not end

    def clean_up(self, rec: dict, folder: Path, home: str) -> None:
        """Stop the boot's guest, also one whose `start` never answered, and
        its helpers, which could write to `home` while or after run() removes
        it; then keep its logs."""
        try:
            for p in Path(home).glob("*.json"):
                if "." not in p.stem:            # <sid>.json, not <sid>.kdb.json
                    self.call(["stop", p.stem], STOP_TIMEOUT_S, home=home)
        finally:
            sweep(home)
        if folder.is_dir():
            for name in ("serial.log", "qemu.stderr", "events.jsonl"):
                for src in Path(home).glob(f"*.{name}"):
                    shutil.copyfile(src, folder / name)
            (folder / "boot.json").write_text(json.dumps(rec, indent=1) + "\n")

    def run(self, build: bool) -> dict:
        """Build once, then boot; always ends with no guest of ours running."""
        old = {s: signal.signal(s, lambda num, _: setattr(self, "signal", num))
               for s in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)}
        boots, error, left = [], None, []
        try:
            if len(self.home(max(self.smps), self.boots)
                   + "0123456789ab.serial.sock") > _SOCKET_PATH_MAX:
                raise hi.InputError(f"{self.private}: path too long for a "
                                    "socket; set ASTRYX_HARNESS_DIR to a shorter one")
            with concurrent.futures.ThreadPoolExecutor(self.jobs) as pool:
                todo = [pool.submit(self.build)] if build else []
                self.wait(todo)
                if todo:
                    todo[0].result()
                todo = [pool.submit(self.boot, smp, n)
                        for n in range(1, self.boots + 1) for smp in self.smps]
                self.wait(todo)
                boots = [f.result() for f in todo]
        except Cancelled:
            pass
        except Exception as e:
            error = str(e) or type(e).__name__
        finally:
            left = sweep(self.private)              # normally none
            if not left:
                shutil.rmtree(self.private, ignore_errors=True)
            for s, handler in old.items():
                signal.signal(s, handler)
        boots.sort(key=lambda b: (b["smp"], b["boot"]))
        by_smp = tally(boots, self.scenario["steps"], self.smps, self.boots)
        return {
            "ok": not error and not self.signal and not left
                  and all(v["pass"] == v["of"] for v in by_smp.values()),
            "scenario": self.scenario["name"], "by_smp": by_smp,
            "boots": [{k: v for k, v in b.items() if k != "steps"} for b in boots],
            "error": error, "interrupted": bool(self.signal),
            "signal": self.signal or None, "guests_left": left,
            "kernel": self.kernel, "out": str(self.out)}

    def build(self) -> None:
        feats = [a for a in self.start_args
                 if a.startswith("--features=") or a == "--trace"]
        code, reply, err = self.call(["start", "--build-only"] + feats,
                                     BUILD_TIMEOUT_S, killable=True)
        if code or not reply.get("ok"):
            raise hi.InputError("build failed: " + err.strip()[-400:])
        self.same_kernel(reply)

    def wait(self, futures: list) -> None:
        """Wait for the work; on a signal, end what may be ended early."""
        while concurrent.futures.wait(futures, timeout=0.2).not_done:
            if self.signal:
                with self.lock:
                    for p in self.killable:
                        if p.returncode is None:
                            with contextlib.suppress(ProcessLookupError):
                                os.killpg(p.pid, signal.SIGKILL)
