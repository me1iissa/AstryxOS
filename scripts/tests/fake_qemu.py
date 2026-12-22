#!/usr/bin/env python3
"""
Stand-in for qemu-system-x86_64 in test_harness_input.py: enough of a guest to
start, type at, photograph and stop.  It prints "cpu count N" and "ready" on
its serial port, echoes a typed line back as "typed: ...", halts like a
crashed kernel when the line is "crash", exits when the line is "quit", and
half a second later, without a word, when it is "vanish".

FAKE_QEMU_DIR  records one argv file per guest, and how many ran at once
FAKE_QEMU_MODE "refuse" = exit at once with a message; "slow" = answer QMP late;
               "hang" = never answer it
"""
import json
import os
import signal
import socket
import sys
import threading
import time
from pathlib import Path

argv, box = sys.argv[1:], Path(os.environ["FAKE_QEMU_DIR"])
mode = os.environ.get("FAKE_QEMU_MODE", "")
alive = box / f"alive-{os.getpid()}"


def opt(name):
    return argv[argv.index(name) + 1]


def leave(*_):
    alive.unlink(missing_ok=True)
    os._exit(0)


signal.signal(signal.SIGTERM, leave)
alive.touch()
n = len(list(box.glob("alive-*")))
(box / f"argv-{os.getpid()}.json").write_text(json.dumps({"argv": argv, "alive": n}))
if mode == "refuse":
    print("qemu-system-x86_64: no such luck", file=sys.stderr)
    alive.unlink()
    sys.exit(1)

chardev = dict(p.split("=", 1) for p in opt("-chardev").split(",") if "=" in p)
log = open(chardev.get("logfile") or chardev["path"], "a", buffering=1)
log.write(f"cpu count {opt('-smp')}\nready\n")
if mode in ("slow", "hang"):
    time.sleep(3 if mode == "slow" else 600)
srv = socket.socket(socket.AF_UNIX)
srv.bind(opt("-qmp").split(":", 1)[1].split(",")[0])
srv.listen()
typed = ""
while True:
    conn = srv.accept()[0]
    f = conn.makefile("rw")
    try:
        print('{"QMP": {}}', file=f, flush=True)
        for ln in f:
            req = json.loads(ln)
            cmd, args, ret = req["execute"], req.get("arguments", {}), {}
            if cmd == "query-status":
                ret = {"running": True, "status": "running"}
            elif cmd == "screendump":
                Path(args["filename"]).write_bytes(b"P6\n4 2\n255\n" + bytes(24))
            elif cmd == "send-key":
                keys = [k["data"] for k in args["keys"]]
                if keys != ["ret"]:
                    typed += keys[-1].upper() if len(keys) > 1 else keys[-1]
                else:
                    log.write(f"typed: {typed}\n")
                    if typed == "crash":
                        log.write("*** AETHER KERNEL BUGCHECK ***\nCode: 0xdead0001\n")
                    if typed == "quit":
                        leave()
                    if typed == "vanish":
                        threading.Timer(0.5, leave).start()
                    typed = ""
            print(json.dumps({"return": ret}), file=f, flush=True)
    except (OSError, ValueError):
        pass
    finally:
        conn.close()
