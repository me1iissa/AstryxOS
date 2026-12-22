"""
harness_input.py: act like a person at a guest, for qemu-harness.py.

Key names and text-to-key translation, pointer actions, writing to the guest's
serial port, and the list-of-steps scenario format that `steps` and `gate`
play.  Nothing here knows about sessions: callers pass a connected QMP client
(anything with execute(command, arguments) -> reply), a log path or a socket
path.  docs/HARNESS.md, "Acting like a person", describes the format.

QMP commands used: send-key, input-send-event, query-mice, query-status and
screendump (https://www.qemu.org/docs/master/interop/qemu-qmp-ref.html).
"""
import array
import fcntl
import json
import re
import select
import socket
import tempfile
import termios
import time

# QKeyCode, as listed by QEMU's own `query-qmp-schema`.  Checked here so that
# a typing mistake is reported before the first key is pressed, not half-way.
QKEYS = frozenset("""
shift shift_r alt alt_r ctrl ctrl_r menu esc 1 2 3 4 5 6 7 8 9 0 minus equal
backspace tab q w e r t y u i o p bracket_left bracket_right ret a s d f g h j
k l semicolon apostrophe grave_accent backslash z x c v b n m comma dot slash
asterisk spc caps_lock f1 f2 f3 f4 f5 f6 f7 f8 f9 f10 f11 f12 num_lock
scroll_lock kp_divide kp_multiply kp_subtract kp_add kp_enter kp_decimal sysrq
kp_0 kp_1 kp_2 kp_3 kp_4 kp_5 kp_6 kp_7 kp_8 kp_9 less print home pgup pgdn end
left up down right insert delete help meta_l meta_r compose pause
""".split())
KEY_ALIASES = {
    "enter": "ret", "return": "ret", "space": "spc", "escape": "esc",
    "del": "delete", "ins": "insert", "pageup": "pgup", "pagedown": "pgdn",
    "control": "ctrl", "super": "meta_l", "meta": "meta_l", "win": "meta_l",
    "bksp": "backspace",
}
# US layout.
_PLAIN = {" ": "spc", "\n": "ret", "\t": "tab", "-": "minus", "=": "equal",
          "[": "bracket_left", "]": "bracket_right", ";": "semicolon",
          "'": "apostrophe", "`": "grave_accent", "\\": "backslash",
          ",": "comma", ".": "dot", "/": "slash"}
_SHIFTED = dict(zip('~!@#$%^&*()_+{}|:"<>?', "`1234567890-=[]\\;',./"))

BUTTONS = ("left", "middle", "right")
ABS_MAX = 0x7FFF         # range of an absolute axis in input-send-event
HOLD_MS, GAP_MS = 20, 30
WAIT_MS, SEND_MS = 30000, 5000


class InputError(Exception):
    """The request is wrong, or the guest did not take it.  `reply` is QEMU's
    answer when QEMU is what refused."""

    def __init__(self, message: str, reply=None):
        super().__init__(message)
        self.reply = reply


# ── Keyboard ─────────────────────────────────────────────────────────────────

def parse_chord(spec: str) -> list:
    """'ctrl-c' -> ['ctrl', 'c'].  One key or several held together."""
    keys = []
    for part in spec.split("-"):
        name = part.lower()
        name = KEY_ALIASES.get(name, name)
        if name not in QKEYS:
            raise InputError(
                f"unknown key {part!r} in {spec!r} (use QEMU key names joined "
                "with '-', such as ret, esc, up, f4, minus, ctrl-c, alt-tab)")
        keys.append(name)
    return keys


def text_chords(text: str) -> list:
    """The key presses that type `text` on a US keyboard."""
    chords = []
    for ch in text:
        base = _SHIFTED.get(ch, ch)
        if "A" <= ch <= "Z":
            chords.append(["shift", ch.lower()])
        elif base in _PLAIN or (base.isascii() and base.isalnum()):
            key = _PLAIN.get(base, base)
            chords.append(["shift", key] if ch in _SHIFTED else [key])
        else:
            raise InputError(f"no key on a US keyboard types {ch!r}")
    return chords


def execute(qmp, command: str, arguments=None) -> object:
    reply = qmp.execute(command, arguments)
    if "error" in reply:
        err = reply["error"]
        raise InputError(f"{command}: "
                         f"{err.get('desc', err) if isinstance(err, dict) else err}",
                         reply)
    return reply.get("return")


def require_running(qmp) -> None:
    """QEMU drops input events while the guest is paused, and says nothing."""
    state = execute(qmp, "query-status") or {}
    if not state.get("running"):
        raise InputError(f"the guest is not running ({state.get('status')})")


def press(qmp, chords: list, hold_ms: int = HOLD_MS, gap_ms: int = GAP_MS) -> int:
    """Press each chord in turn.  Waits out hold + gap after each one, so the
    guest sees one key at a time and the emulated keyboard's queue never
    fills."""
    for keys in chords:
        execute(qmp, "send-key", {
            "keys": [{"type": "qcode", "data": k} for k in keys],
            "hold-time": max(1, hold_ms)})
        time.sleep((max(1, hold_ms) + gap_ms) / 1000.0)
    return len(chords)


# ── Pointer ──────────────────────────────────────────────────────────────────

def ppm_size(ppm: bytes) -> tuple:
    """(width, height) from the header of a binary PPM picture."""
    m = re.match(rb"P6\s+(?:#[^\n]*\n\s*)*(\d+)\s+(\d+)\s", ppm[:512])
    if not m:
        raise InputError("QEMU returned no picture (has the guest a display adapter?)")
    return int(m.group(1)), int(m.group(2))


def screen_size(qmp) -> tuple:
    with tempfile.NamedTemporaryFile(suffix=".ppm") as tmp:
        execute(qmp, "screendump", {"filename": tmp.name})
        with open(tmp.name, "rb") as f:
            return ppm_size(f.read(512))


def to_abs(pixel: int, size: int) -> int:
    """Pixel -> axis value.  Rounded up, so that a guest which scales back
    with a truncating division lands on the same pixel."""
    return min(ABS_MAX, -(-pixel * ABS_MAX // max(1, size - 1)))


def check_mouse(act: dict) -> dict:
    """Validate a pointer action; see `pointer` for the keys."""
    unknown = set(act) - {"move", "click", "double", "drag", "wheel"}
    if unknown:
        raise InputError(f"mouse: unknown key(s) {sorted(unknown)}")
    for key in ("move", "drag"):
        v = act.get(key)
        if v is not None and not (isinstance(v, (list, tuple)) and len(v) == 2
                                  and all(type(n) is int for n in v)):
            raise InputError(f"mouse: {key} must be two whole numbers")
    if act.get("click") is not None and act["click"] not in BUTTONS:
        raise InputError(f"mouse: click must be one of {', '.join(BUTTONS)}")
    if act.get("double") and not act.get("click"):
        raise InputError("mouse: double needs click")
    if type(act.get("wheel") or 0) is not int:
        raise InputError("mouse: wheel must be a whole number")
    if not any(act.get(k) for k in ("move", "click", "drag", "wheel")):
        raise InputError("mouse: nothing to do (give move, click, drag or wheel)")
    return act


def pointer(qmp, act: dict, gap_ms: int = GAP_MS) -> dict:
    """
    Do, in this order, whichever of these `act` holds:
      move [x, y]   click left|middle|right (twice with double)
      drag [x, y]   press left, move there, release
      wheel n       n notches, positive = up

    With an absolute device x and y are screen pixels.  With a relative one
    they are a movement (positive = right, down).  `pointer` in the reply says
    which it was.
    """
    check_mouse(act)
    # The first entry query-mice marks as current is the device that
    # input-send-event delivers movements to.
    current = next((m for m in execute(qmp, "query-mice") or []
                    if m.get("current")), {})
    absolute = bool(current.get("absolute"))
    move, drag = act.get("move"), act.get("drag")
    size = screen_size(qmp) if absolute else None
    if absolute:
        if drag and not move:
            raise InputError("mouse: with an absolute pointer drag needs move "
                             "(where to start)")
        for x, y in filter(None, (move, drag)):
            if not (0 <= x < size[0] and 0 <= y < size[1]):
                raise InputError(f"mouse: ({x}, {y}) is outside the "
                                 f"{size[0]}x{size[1]} screen")
    sent = 0

    def events(evs):
        nonlocal sent
        execute(qmp, "input-send-event", {"events": evs})
        sent += 1
        time.sleep(gap_ms / 1000.0)

    def go(x, y):
        if absolute:
            x, y = to_abs(x, size[0]), to_abs(y, size[1])
        events([{"type": "abs" if absolute else "rel",
                 "data": {"axis": a, "value": v}} for a, v in (("x", x), ("y", y))])

    def button(name, down):
        events([{"type": "btn", "data": {"button": name, "down": down}}])

    if move:
        go(*move)
    for _ in range((2 if act.get("double") else 1) if act.get("click") else 0):
        button(act["click"], True)
        button(act["click"], False)
    if drag:
        start, n = (move if absolute else (0, 0)), 10
        path = [[s + (d - s) * i // n for s, d in zip(start, drag)]
                for i in range(n + 1)]
        button("left", True)
        try:
            for prev, here in zip(path, path[1:]):
                go(*(here if absolute else [h - p for h, p in zip(here, prev)]))
        finally:
            button("left", False)
    wheel = act.get("wheel") or 0
    for _ in range(abs(wheel)):
        for down in (True, False):
            button("wheel-up" if wheel > 0 else "wheel-down", down)
    return {"pointer": "absolute" if absolute else "relative",
            "device": current.get("name"),
            "screen": list(size) if size else None, "events_sent": sent}


# ── Serial port ──────────────────────────────────────────────────────────────

_ESCAPES = {"n": b"\n", "r": b"\r", "t": b"\t", "e": b"\x1b", "0": b"\0",
            "\\": b"\\"}


def decode_escapes(text: str) -> bytes:
    r"""\n \r \t \e \0 \\ and \xNN; anything else after a backslash is an error."""
    def one(m):
        code = m.group(1)
        if code[:1] == "x" and len(code) == 3:
            return bytes([int(code[1:], 16)]).decode("latin-1")
        if code in _ESCAPES:
            return _ESCAPES[code].decode("latin-1")
        raise InputError(f"unknown escape \\{code}")
    # Work on the UTF-8 bytes (as latin-1), so \xNN means one byte.
    raw = text.encode().decode("latin-1")
    return re.sub(r"\\(x[0-9a-fA-F]{2}|.|$)", one, raw, flags=re.S).encode("latin-1")


def serial_send(sock_path: str, data: bytes, byte_ms: int = 5,
                timeout_ms: int = SEND_MS) -> int:
    """
    Write `data` to the serial port behind `sock_path` and wait until the
    port has taken all of it.  The emulated UART accepts a byte only when its
    receive FIFO has room, so bytes the guest never reads stay in this socket
    (and would be lost on close): that is an error, not a success.  Taken by
    the port does not mean read by a program.
    """
    if not data:
        raise InputError("nothing to send")
    left = array.array("i", [0])
    deadline = time.monotonic() + timeout_ms / 1000.0 + len(data) * byte_ms / 1000.0

    def drain():     # what the guest prints; the serial log has its own copy
        while select.select([s], [], [], 0)[0]:
            if not s.recv(65536):
                raise InputError("QEMU closed the serial channel")

    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(timeout_ms / 1000.0)
            s.connect(sock_path)
            for b in data:
                s.sendall(bytes([b]))
                time.sleep(byte_ms / 1000.0)
                drain()
            while True:
                fcntl.ioctl(s, termios.TIOCOUTQ, left)
                if left[0] == 0:
                    return len(data)
                if time.monotonic() > deadline:
                    raise InputError("the guest is not reading its serial port: "
                                     "some bytes were not delivered")
                time.sleep(0.02)
                drain()
    except OSError as e:
        raise InputError(f"serial channel {sock_path}: {e.strerror or e}")


# ── Steps ────────────────────────────────────────────────────────────────────

_NUM = (int, float)
# verb: (type of its value, {option: type})
STEP_VERBS = {
    "text": (str, {"enter": bool, "hold_ms": int, "gap_ms": int}),
    "key": ((str, list), {"repeat": int, "hold_ms": int, "gap_ms": int}),
    "mouse": (dict, {"gap_ms": int}),
    "send": (str, {"newline": bool, "escapes": bool, "byte_ms": int,
                   "timeout_ms": int}),
    "wait": (str, {"timeout_ms": int, "from_start": bool}),
    "sleep": (_NUM, {}),
    "screenshot": (str, {}),
}
_INPUT_VERBS = ("text", "key", "mouse", "send")
_SHORT = {"shot": "screenshot", "line": "text"}


def _is(value, kinds) -> bool:
    kinds = kinds if isinstance(kinds, tuple) else (kinds,)
    return type(value) in kinds      # exact: True is not an int here


def parse_step(step) -> dict:
    """
    Check one step and return it as {"do": verb, "value": ..., options...}.

    A step is an object with one verb, {"wait": "regex", "timeout_ms": 5000},
    or the short form "verb:value".  In the short form `line:` is `text:` plus
    Enter, and `shot:` is `screenshot:`.
    """
    if isinstance(step, str):
        verb, colon, value = step.partition(":")
        name = _SHORT.get(verb, verb)
        if not colon or name not in STEP_VERBS or name == "mouse":
            raise InputError(f"step {step!r}: expected text: line: key: wait: "
                             "sleep: shot: or send:")
        if name == "sleep":
            try:
                value = float(value)
            except ValueError:
                raise InputError(f"step {step!r}: sleep needs a number of seconds")
        step = {name: value, **({"enter": True} if verb == "line" else {})}
    if not isinstance(step, dict):
        raise InputError(f"step {step!r}: expected an object or a string")
    verbs = [k for k in step if k in STEP_VERBS]
    if len(verbs) != 1:
        raise InputError(f"step {step!r}: expected exactly one of "
                         f"{', '.join(STEP_VERBS)}")
    verb = verbs[0]
    kind, options = STEP_VERBS[verb]
    value, options = step[verb], {**options, "name": str}
    for key, v in step.items():
        if key != verb and key not in options:
            raise InputError(f"step {step!r}: {verb} has no option {key!r}")
        if not _is(v, kind if key == verb else options[key]):
            raise InputError(f"step {step!r}: wrong type for {key!r}")
        if _is(v, _NUM) and not 0 <= v < 1e9:
            raise InputError(f"step {step!r}: {key!r} is out of range")
    # A step that would do nothing is a mistake in the scenario, not a pass.
    if verb == "text":
        if not text_chords(value) and not step.get("enter"):
            raise InputError(f"step {step!r}: types nothing")
    elif verb == "key":
        if not value or step.get("repeat", 1) < 1:
            raise InputError(f"step {step!r}: presses no key")
        for spec in value if isinstance(value, list) else [value]:
            if not isinstance(spec, str):
                raise InputError(f"step {step!r}: key {spec!r} must be a string")
            parse_chord(spec)
    elif verb == "mouse":
        check_mouse(value)
    elif verb == "send":
        if not value and not step.get("newline", True):
            raise InputError(f"step {step!r}: sends nothing")
        if step.get("escapes"):
            decode_escapes(value)
    elif verb == "wait":
        try:
            re.compile(value)
        except re.error as e:
            raise InputError(f"step {step!r}: bad regular expression: {e}")
    elif verb == "screenshot" and not value:
        raise InputError("screenshot: needs a file name")
    return {"do": verb, "value": value,
            **{k: v for k, v in step.items() if k != verb}}


def load_scenario(text: str) -> dict:
    """
    Parse a scenario: a JSON list of steps, or an object
    {"name": ..., "start": {...}, "steps": [...]} whose "start" gives the
    `gate` command its `start` options.
    """
    try:
        doc = json.loads(text)
    except ValueError as e:
        raise InputError(f"scenario is not JSON: {e}")
    if isinstance(doc, list):
        doc = {"steps": doc}
    if not isinstance(doc, dict) or set(doc) - {"name", "start", "steps"}:
        raise InputError("scenario: expected a list of steps, or an object "
                         "with name, start and steps")
    steps = doc.get("steps")
    if not isinstance(steps, list) or not steps:
        raise InputError("scenario: steps must be a list that is not empty")
    if not isinstance(doc.get("start", {}), dict):
        raise InputError("scenario: start must be an object")
    steps = [parse_step(s) for s in steps]
    shots = [s["value"] for s in steps if s["do"] == "screenshot"]
    if len(shots) != len(set(shots)):
        raise InputError("scenario: two screenshots have the same file name")
    return {"name": doc.get("name", ""), "start": doc.get("start", {}),
            "steps": steps}


def worst_case_s(steps: list) -> float:
    """Upper bound on how long playing `steps` can take, without the time the
    host needs to run the commands."""
    total = 0.0
    for s in steps:
        if s["do"] == "sleep":
            total += s["value"]
        elif s["do"] == "wait":
            total += s.get("timeout_ms", WAIT_MS) / 1000.0
        elif s["do"] == "send":
            total += (s.get("timeout_ms", SEND_MS)
                      + 4 * len(s["value"]) * s.get("byte_ms", 5)) / 1000.0
        elif s["do"] in ("text", "key"):
            n = (len(s["value"]) + 1) * s.get("repeat", 1)
            total += n * (s.get("hold_ms", HOLD_MS) + s.get("gap_ms", GAP_MS) + 50) / 1000.0
        else:
            total += 15
    return total


class LogCursor:
    """
    Which part of the serial log the next `wait` looks at.

    The first wait sees the whole log.  A later one sees what follows the line
    the previous wait matched, and nothing older than the first input step
    since then: text from before a command was typed cannot stand in for that
    command's output.
    """
    CHUNK = 1 << 20

    def __init__(self, path: str, alive=lambda: True):
        self.path, self.alive = path, alive
        self.pos, self.marked = 0, False

    def before_input(self) -> None:
        if not self.marked:
            self.marked = True
            with open(self.path, "rb") as f:
                self.pos = max(self.pos, f.seek(0, 2))

    def wait(self, regex: str, timeout_ms: int, from_start: bool = False) -> str:
        rx, pos = re.compile(regex), 0 if from_start else self.pos
        deadline, gone = time.monotonic() + timeout_ms / 1000.0, False
        while True:
            with open(self.path, "rb") as f:
                f.seek(pos)
                data = f.read(self.CHUNK)
            lines = data.split(b"\n")
            for i, raw in enumerate(lines):
                line, last = raw.decode(errors="replace").rstrip("\r"), i == len(lines) - 1
                if (raw or not last) and rx.search(line):
                    self.pos, self.marked = pos + len(raw) + (not last), False
                    return line
                if not last:
                    pos += len(raw) + 1
            if len(data) == self.CHUNK:
                pos += len(data) if len(lines) == 1 else 0
                continue
            if gone:
                raise InputError("the guest exited before the text appeared")
            if time.monotonic() >= deadline:
                raise InputError(f"no match within {timeout_ms} ms")
            gone = not self.alive()       # then read once more
            if not gone:
                time.sleep(0.1)


def run_steps(steps: list, actions: dict, cursor: LogCursor,
              keep_going: bool = False) -> dict:
    """Play parsed steps.  `actions[verb](step)` does one and returns extra
    fields for the transcript; `wait` and `sleep` are done here.  After a
    failure the rest is skipped (ok false, skipped true) unless keep_going."""
    out, failed = [], None
    for n, step in enumerate(steps, 1):
        verb = step["do"]
        rec = {"step": n, "do": verb, "value": step["value"], "ok": False}
        if "name" in step:
            rec["name"] = step["name"]
        out.append(rec)
        if failed and not keep_going:
            rec["skipped"] = True
            continue
        t0 = time.monotonic()
        try:
            if verb == "wait":
                rec["line"] = cursor.wait(step["value"],
                                          step.get("timeout_ms", WAIT_MS),
                                          step.get("from_start", False))
            elif verb == "sleep":
                time.sleep(step["value"])
            else:
                if verb in _INPUT_VERBS:
                    cursor.before_input()
                rec.update(actions[verb](step) or {})
            rec["ok"] = True
        except (InputError, OSError, ValueError) as e:
            rec["error"] = str(e) or type(e).__name__
            failed = failed or n
        rec["ms"] = int((time.monotonic() - t0) * 1000)
    return {"ok": failed is None, "failed_step": failed, "steps": out}
