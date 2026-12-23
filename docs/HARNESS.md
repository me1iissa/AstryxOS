# qemu-harness.py — Reference

## Overview

`scripts/qemu-harness.py` is a persistent, structured QEMU session manager
for AstryxOS. It solves a specific problem: the test watchdog (`watch-test.py`)
is excellent at CI-style pass/fail runs but gives no way to inspect a live
kernel, set breakpoints, or capture a crash snapshot programmatically.

The harness fills that gap. It wraps QEMU in a long-lived session, exposes
every interaction as a subcommand that prints JSON to stdout, and provides a
second tier of GDB Remote Serial Protocol integration for register reads,
memory inspection, breakpoints, and single-stepping. Every output is
machine-parseable, which makes it suitable for agentic debuggers as well as
human use.

Session state is stored under `~/.astryx-harness/<sid>.json`. Events (panics,
idle notices) are appended to `~/.astryx-harness/<sid>.events.jsonl`. A
background watcher process monitors the serial log for panic keywords and
auto-saves a QEMU snapshot on the first panic it detects.

The harness does not replace `watch-test.py` for CI. Use `watch-test.py` for
any automated pass/fail check; use the harness when you need to interact with a
running kernel.

---

## Canonical machine definition

Every AstryxOS launcher — `run-test.sh`, `run-firefox-test.sh`,
`run-gui-test.sh`, `watch-test.py`, and this harness — composes its
`qemu-system-x86_64` argv through a single builder in
`scripts/astryx_qemu.py`. Previously each launcher assembled its own
command, which drifted: one used `ide-hd` for the data disk while two
others used `virtio-blk-pci`, and Firefox mode used `-cpu host` while
unit tests used `-cpu qemu64,+rdtscp`. Tests that depended on those
differences produced silently different results from one launcher to
the next.

`astryx_qemu.build_qemu_cmd()` takes a `mode` (`"test"` | `"firefox-test"`
| `"gui-test"`) plus explicit kwargs and returns the full argv as a
list. The per-mode differences (memory, CPU model, display) are all
visible in that one file.

Canonical choices:

- **Data disk bus**: `virtio-blk-pci` in every mode. Test 13 (ATA PIO)
  probes the IDE controller via raw I/O ports, which QEMU `-machine pc`
  exposes regardless of where the data image is attached — so moving
  the data disk off IDE does not regress it.
- **CPU**: `-cpu host` when `/dev/kvm` is present and for Firefox mode
  (which needs real-hardware CPUID). `-cpu qemu64,+rdtscp,+sse4_2`
  under TCG — the minimum feature set the kernel relies on.
- **Memory**: 1 GiB for `test` and `gui-test`, 2 GiB for `firefox-test`.
- **SMP**: 2 vCPUs everywhere (the stable configuration).

To extend the machine definition, edit `astryx_qemu.py`. Do not
re-introduce an inline QEMU argv in any launcher.

Bash wrappers invoke the builder via its CLI front-end:

```bash
readarray -t QEMU_CMD < <(python3 scripts/astryx_qemu.py build \
    --mode test --serial-path BUILD/serial.log \
    --data-img BUILD/data.img --ovmf-code OVMF_CODE.fd \
    --ovmf-vars OVMF_VARS.fd --esp-dir BUILD/esp)
```

Each argv token prints on its own line, so `readarray` reconstructs
the array exactly — including any token that contains spaces.

---

## Tier 1 — Session management

These subcommands work on any session, with or without a GDB port.

### `start`

Launch a new QEMU session. Builds the kernel unless `--no-build` is given.
Returns a JSON object with the session ID (`sid`), QEMU PID, path to the serial
log, and the GDB port (0 if not requested).

```bash
python3 scripts/qemu-harness.py start
# {"sid": "abc123def456", "pid": 98765, "serial_log": "/home/user/.astryx-harness/abc123def456.serial.log", "gdb_port": 0}
```

**`--features` is pass-through.**  Whatever string you supply is handed
to `cargo build --features` verbatim; nothing is injected silently.
Three canonical invocations cover the common cases:

```bash
# Default desktop kernel (no tests, no tracing)
python3 scripts/qemu-harness.py start

# In-kernel test-runner with kdb introspection
python3 scripts/qemu-harness.py start --features "test-mode,kdb"

# Firefox launch with live kdb + syscall/PF tracing
python3 scripts/qemu-harness.py start \
    --features "firefox-test,kdb,syscall-trace,pf-trace"
```

Options:

- `--no-build` — skip cargo build; use the existing `kernel.bin` from a
  previous build.  When `--features` is also given and the staged kernel
  was built with a different feature set, `start` refuses before QEMU is
  launched (exit 1, JSON with `refused: "features-mismatch"` naming both
  sets).  A staged kernel built from a different commit or source tree
  than the checkout has now is reported (`staged_matches_tree: false`,
  one line on stderr) and still boots.
- `--strict-build` — with `--no-build`, also refuse when the staged
  kernel was built from a different commit or source tree, or when that
  cannot be determined.
- `--features FLAGS` — kernel feature flags, separated by commas or
  spaces, passed verbatim to cargo.  Empty string (the default) builds
  the default desktop kernel with no `--features` flag.
- `--gdb-port PORT` — attach QEMU's built-in GDB stub to TCP port PORT.
  Required to use any Tier 2 subcommand.
- `--gdb-wait` — start QEMU frozen (`-S`); the kernel will not execute until a
  debugger sends `continue`. Implies `--gdb-port`.
- `--kdb-host-port PORT` — host port for the guest's kdb server.  Without
  it, the first free port from a sid-derived start in 9990..10989.
- `--vga std|vmware|cirrus|virtio` — display adapter, without a window or
  the `ASTRYX_VNC` variable.  The desktop is made for `vmware`.
- `--tablet` — give the guest an absolute pointer, so that `mouse` takes
  screen pixels.
- `--serial-input` — make the serial port two-way, for `send`.
- `--no-debug-exit` — leave out QEMU's `isa-debug-exit` device.  Demo
  kernels end by writing its port, which stops QEMU; without the device
  that write does nothing and the guest stays up, for example to take a
  picture.  The CPU that ran the demo does no more work, so on one CPU kdb
  no longer answers.  No effect on a kernel that ends in another way.
- `--no-livelock-reap` — keep a session that the livelock guard would stop.
  The guard acts when pid 1's system-call count grows past
  `--livelock-reap-sc` (default 50,000,000) while the deepest Firefox gate
  has not moved for `--livelock-reap-secs` (default 180).  Use the option
  for a long desktop session.
- `--protect-data-img` — refuse to launch if a QEMU argument names the data
  image, by any path or link, other than as a `snapshot=on` or `readonly=on`
  drive.

`start` returns once QEMU has set itself up (`qemu_ready: true`).  If a host
port that the session needs is taken, or QEMU exits while starting, it prints
`{"ok": false, "reason": "host_port_in_use" | "qemu_exited", "ports_in_use":
[...], "error": ...}` with QEMU's own message where there is one, exits 1 and
leaves no session behind.

The kernel prints one `[BUILD] commit=... dirty=... tree=... features=...
profile=...` line at boot.  `status`, `wait` and the event stream report it
as `booted_build`, with `build_match` saying whether it is the kernel that
was staged when the session started.

### `stop`

Terminate a session by SID. Sends SIGTERM, waits 3 seconds, then sends
SIGKILL if necessary. The serial log and events file are preserved for
post-mortem analysis. Idempotent — safe to call even if the session is
already dead.

```bash
python3 scripts/qemu-harness.py stop abc123def456
# {"ok": true}
```

### `list`

List all active sessions. Dead sessions are pruned from the state directory.

```bash
python3 scripts/qemu-harness.py list
# [{"sid": "abc123def456", "pid": 98765, "started_at": 1745000000.0, "features": "test-mode", "running": true}]
```

### `status`

Return status for one session: running state, serial log size in bytes, uptime
in seconds.

```bash
python3 scripts/qemu-harness.py status abc123def456
# {"running": true, "sid": "abc123def456", "pid": 98765, "serial_log_size": 14720, "uptime_s": 12.4, "features": "test-mode", "exit_cause": "running"}
```

### `wait`

Block until a regular expression matches a line in the session's serial log,
or until a timeout expires. Scans from the beginning of the log, so lines
produced before `wait` was called are not missed.

```bash
python3 scripts/qemu-harness.py wait abc123def456 "kernel ready" --ms 15000
# {"matched": true, "line": "[BOOT] kernel ready", "line_no": 47}
```

On timeout: `{"matched": false, "reason": "timeout"}`.

`--ms N` sets the timeout in milliseconds (default 30000).

### `grep`

Search the entire serial log for all lines matching a regex. Returns the last
N matches (default 50, configurable with `--tail N`).

```bash
python3 scripts/qemu-harness.py grep abc123def456 "PANIC|page fault"
# ["[KERNEL] page fault at 0x0000000000000008 rip=0xffff800001234567"]
```

### `tail`

Return the last N bytes of the serial log as a list of lines. Useful for a
quick look at what the kernel printed recently. `--since LINE` starts from
a specific line number (useful for incremental polling).

```bash
python3 scripts/qemu-harness.py tail abc123def456 --bytes 2048
# {"lines": ["[TEST] test_fat32_write ... PASS", ...], "total_lines": 312, "returned": 18}
```

### `send`

Write bytes to the guest's serial port.  The session must have been started
with `--serial-input`; without it, or when the guest does not take the bytes
within `--timeout-ms`, the reply is `{"ok": false, "error": ...}` and the exit
code is 1.

```bash
python3 scripts/qemu-harness.py send abc123def456 "ls /"
# {"ok": true, "sent": 5}
python3 scripts/qemu-harness.py send abc123def456 --escapes --no-newline '\x03'
```

A newline is added unless `--no-newline` is given.  `--escapes` decodes
`\n \r \t \e \0 \\ \xNN`; `--byte-ms` sets the pause after each byte.

`ok` means that the serial port took every byte, not that a program read it.
What reads the port today is the kernel's own shell, at the `astryx/>` prompt.
The desktop does not, and it is not yet a terminal for Linux programs: for
those, type with `key`.

### `events`

Show the structured event log for a session. Events include panic detections
(with auto-snapshot names) and idle notifications. `--follow` streams new
events as they arrive.

```bash
python3 scripts/qemu-harness.py events abc123def456
# [{"event": "panic", "pattern": "page fault", "line": "...", "snapshot": "abc123def456-panic", "ts": 1745000012.3}]
```

### `snap`

Save or restore a QEMU VM snapshot via QMP.

```bash
# Save
python3 scripts/qemu-harness.py snap abc123def456 save before-execve
# {"ok": true, "name": "before-execve", "op": "save"}

# Restore
python3 scripts/qemu-harness.py snap abc123def456 load before-execve
# {"ok": true, "name": "before-execve", "op": "load"}
```

### `prune`

Delete all per-session state files (`<sid>.json`, `<sid>.serial.log`,
`<sid>.events.jsonl`, `<sid>.qmp.sock`, `<sid>.OVMF_VARS.fd`) for sessions
whose process is no longer alive AND whose most recent artefact is older
than `--ttl` days (default 7). Orphan files that have no matching
`<sid>.json` are included in the sweep. Per-file I/O or permission errors
are silently ignored so one bad file does not abort the whole run.

Returns a JSON object with the sids that were pruned, the count of
sessions kept (live or within TTL), and the total bytes freed.

```bash
python3 scripts/qemu-harness.py prune --ttl 7
# {"pruned": ["dead1", "dead2"], "kept": 3, "freed_bytes": 15482103}

# Aggressive sweep (everything dead, regardless of age)
python3 scripts/qemu-harness.py prune --ttl 0
```

### `results`

Summarise per-test pass/fail outcomes and Firefox diagnostics from the
session's serial log. The kernel test runner emits one
`[TEST-JSON] {...}` line per `test_pass!` / `test_fail!` / `test_skip!`
invocation (`result` is `pass`, `fail` or `skip`; `skipped` counts the
`skip` records);
Firefox-mode runs additionally emit `[FF/open]`, `[FF/open-ret]`, `[SC]`,
`[SC-RET]`, and `[FFTEST] ...` markers that feed a `firefox` sub-object.

Output shape:

```json
{
  "exit_cause": "firefox_exited_clean",
  "total_ticks": 10761,
  "test_results": {
    "total": 175,
    "passed": 173,
    "failed": 2,
    "skipped": 0,
    "duration_ticks": 4521,
    "tests": [
      {"name": "Musl hello", "result": "pass", "elapsed_ticks": 1234},
      {"name": "FAT32 write", "result": "fail", "elapsed_ticks": 500}
    ]
  },
  "firefox": {
    "libs_loaded":  ["libnspr4", "libplc4", "libc"],
    "failed_opens": [{"path": "/etc/firefox.conf", "errno": -2}],
    "last_syscall": {"pid": 1, "tid": 1, "nr": 231, "rip": "0x7eff...",
                     "args": ["0x1", "0x0", "0x0"]},
    "exit_code":  1,
    "exit_ticks": 10761,
    "clean_exit": true
  }
}
```

`libs_loaded` is deduped by ELF soname stem (everything up to `.so`).
`failed_opens` surfaces every `[FF/open-ret]` with `ret < 0` so you can
trace which paths the loader couldn't resolve — the common case is
`errno=-2` (ENOENT) for missing library search paths. `firefox` is
`null` on non-firefox-test runs. `exit_cause` is computed with the same
heuristic as `status` (see below).

`elapsed_ticks` per test is the APIC tick delta between consecutive
reports. `duration_ticks` is the sum across all recorded tests. Tests
that ran but produced no `[TEST-JSON]` emission (pre-macros or output
lost before a crash) do not appear.

These counts are per record, not per test: a test can emit several records.
The kernel's own per-test totals are on the summary line
(`Test Results: P/T passed, S skipped`, failed = T - P - S), and every failed
or skipped test also gets one `[TEST-OUTCOME] {...}` line from the suite
ledger in `kernel/src/test_runner.rs`, listing its fail and skip record
names (`fail_names`, `skip_names`); a test that returns false without
naming itself is named there by the runner.  `scripts/ci_verdict.py` judges
the run from those, gating failures on `ci/allow-fail.json` and skips on
`ci/expected-skip.json`.

```bash
python3 scripts/qemu-harness.py results abc123def456 \
  | python3 -c 'import sys,json; o=json.load(sys.stdin); \
                tr=o["test_results"]; \
                print(f"{tr[\"passed\"]}/{tr[\"total\"]} passed")'
# 173/175 passed
```

---

## Acting like a person

Each command is one call that prints JSON and exits 1 on failure.  Keys and
pointer events go through QEMU's `send-key` and `input-send-event` (QEMU QMP
reference); a paused guest is reported as an error, because QEMU drops input
events then.

### `key`

```bash
python3 scripts/qemu-harness.py key <sid> ret
python3 scripts/qemu-harness.py key <sid> ctrl-c alt-tab
python3 scripts/qemu-harness.py key <sid> --text 'echo "Hi" | cat' --enter
# {"ok": true, "pressed": 18}
```

Key names are QEMU's (`QKeyCode`), plus common aliases such as `enter`,
`space` and `del`; `-` joins keys that are held together.  `--text` types a
string on a US layout, with Shift where a character needs it; a character
without a key is an error and nothing is typed.  The order is KEYs, `--text`,
`--enter`; `--repeat N` does it all N times.  `--hold-ms` and `--gap-ms` set
how long a key is held and the pause after it.

### `mouse`

```bash
python3 scripts/qemu-harness.py mouse <sid> --move 598 664 --click left
# {"ok": true, "pointer": "absolute", "device": "QEMU Virtio Tablet", "screen": [1920, 1080], "events_sent": 3}
python3 scripts/qemu-harness.py mouse <sid> --move 1400 36 --drag 1300 640
python3 scripts/qemu-harness.py mouse <sid> --click left --double
python3 scripts/qemu-harness.py mouse <sid> --wheel -2
```

With an absolute pointer (`start --tablet`) X and Y are screen pixels, and a
place outside the screen is an error.  With the PS/2 mouse alone they are a
movement, positive to the right and down.  `pointer` in the reply says which.

### `screenshot`

`screenshot <sid> <file.png>` saves the guest's screen; the reply has `width`
and `height`.  `screendump` is the older name of the same command.

### `steps` and the scenario format

```bash
python3 scripts/qemu-harness.py steps <sid> 'line:help' sleep:1 shot:/tmp/help.png
python3 scripts/qemu-harness.py steps <sid> --file scripts/scenarios/shell-hello.json --out-dir /tmp/run
```

On the command line a step is `text:STR`, `line:STR` (text and Enter),
`key:KEY`, `wait:REGEX`, `sleep:SECONDS`, `shot:PNG` or `send:STR`.  A file
holds a JSON list of steps, or an object:

```json
{
  "name": "shell-hello",
  "start": {"vga": "vmware", "session": "kernel"},
  "steps": [
    {"wait": "\\[SESSION\\] kernel shell on the console", "timeout_ms": 120000, "name": "boot"},
    {"text": "exec /disk/bin/hello", "enter": true},
    {"wait": "exit_group\\(0\\)"},
    {"screenshot": "after.png"}
  ]
}
```

| Step | Value | Options |
|---|---|---|
| `text` | string to type | `enter`, `hold_ms`, `gap_ms` |
| `key` | a key, or a list | `repeat`, `hold_ms`, `gap_ms` |
| `mouse` | object: `move`, `click`, `double`, `drag`, `wheel` | `gap_ms` |
| `send` | string for the serial port | `escapes`, `newline`, `byte_ms`, `timeout_ms` |
| `wait` | regular expression, one line of the serial log | `timeout_ms` (30000), `from_start` |
| `sleep` | seconds | |
| `screenshot` | file name | |

Every step may have a `name`.  Short forms are allowed in a file too.  A
misspelt option or a step that would do nothing is an error, and every step
is checked before the first runs.

The first `wait` looks at the whole log.  A later one looks only at what came
after the previous match, and never at text older than the first input step
since then, so output from before a command cannot pass for its result.
`from_start` looks at the whole log again.

The reply is a transcript: `ok`, `failed_step`, and for each step `ok`, `ms`,
the matched `line` or the `error`.  After a failure the rest is `skipped`
unless `--keep-going` is given.

### `gate`

```bash
python3 scripts/qemu-harness.py gate scripts/scenarios/shell-hello.json \
    --boots 3 --smp 1,2 --jobs 2 --out /tmp/gate1
# {"ok": true, "by_smp": {"1": {"pass": 3, "of": 3, "steps": [...]}, "2": {...}}, ...}
```

Plays the scenario on N fresh boots for each CPU count, with at most `--jobs`
guests at once.  It builds the kernel once (`--no-build` boots the staged one)
and fails a boot whose staged kernel is not the one the first boot had.  A
boot passes when every step passed and, after the last step, the guest is
still up or has ended in a known good way: `exit_cause` is
`suite_finished:passed`, `runner_finished:*` or `firefox_exited_clean*`.  A
kernel that halted, a guest that vanished and a livelock stop are failures.
An error on the host fails that boot only, with the reason in `error`.  The
scenario's `start` object chooses the guest: `features`, `trace`, `vga`,
`tablet`, `serial_input`, `no_debug_exit`, `no_livelock_reap`, `ff_url`,
`ff_gui`, `firefox_variant`, `cpu`, `session`.

`--out` must be new or empty.  It receives `scenario.json`, `result.json` and
one folder per boot (`smp1-boot1/`, ...) with `serial.log`, `boot.json` (the
transcript), `events.jsonl`, `qemu.stderr` and the pictures.

Sessions live in a private harness directory, so other sessions are not
touched.  The data image is never rebuilt, and a guest that could write it is
not launched.  On SIGINT, SIGTERM or SIGHUP the gate stops its guests, still
prints the result (`interrupted: true`) and exits with 128 + the signal
number.  After each boot it also ends the background helpers of that session,
so that nothing writes to the private directory once it is removed.
`guests_left` lists guests and helpers that could not be stopped; it should be
empty.

---

## Diagnostics — syscall traces and exit classification

Three correlated signals make kernel-side application debugging
(especially Firefox porting) tractable without spelunking through the
serial log by hand.

**`[SC]` / `[SC-RET]` — paired syscall traces.** With the
`syscall-trace` feature enabled the Linux subsystem emits one
self-contained line at dispatch entry and another at dispatch exit:

```
[SC] pid=28 tid=28 nr=2 rip=0x7ffe12340120 a1=0x7fff... a2=0x0 a3=0x0
[SC-RET] pid=28 tid=28 nr=2 ret=0x3
```

`ret` is hex-formatted so negative errno values (e.g. `-2` → 
`0xfffffffffffffffe`) remain grep-friendly. The trace reflects the
actual value the caller observes in RAX; it is emitted after the
handler runs but before the register frame is written. A handful of
syscall handlers take non-expression `return` paths inside their match
arm block; those do not fire `[SC-RET]`, which is why the entry/exit
pair is not 1:1 in every direction.

**`[FF/open-ret]` — paired `open(2)` traces for Firefox.** When the
`firefox-test` or `test-mode` feature is enabled and the caller is PID
1 or 28, each `open()` emits both `[FF/open] pid=P path=PATH` before
resolution and `[FF/open-ret] pid=P path=PATH ret=N` after. `ret` is
decimal for readability (`-2` = ENOENT, `-13` = EACCES, non-negative =
fd). Pair these with `[SC-RET]` to distinguish "kernel returned an
error" from "libc translated it".

**`status.exit_cause` / `results.exit_cause`.** Both subcommands now
classify the session's terminal state from a 256 KiB tail of the
serial log, in this priority order:

| Cause | Trigger |
|---|---|
| `bugcheck:0xNNNN`        | `BUGCHECK 0xNNNN` |
| `scheduler_deadlock`     | `SCHEDULER_DEADLOCK` |
| `panic`                  | `PANIC:` or `panicked at` |
| `firefox_crashed:relaunches=N` | `[FFTEST] Firefox crashed ... budget exhausted (N/M)` |
| `firefox_timeout`        | `[FFTEST] Timeout after` |
| `firefox_exited_clean:code=C` | `[GATE] ff-exit-clean code=C` |
| `firefox_exited_clean`   | `[FFTEST] DONE` |
| `firefox_exited:ticks=N` | `[FFTEST] Firefox exited after N ticks` |
| `suite_finished:passed`, `suite_finished:failed` | `[TEST SUITE] ✓` or `✗` |
| `runner_finished:NAME`   | `[NAME] DONE`, the end of a demo kernel's runner; read the log for its result |
| `running`                | QEMU process still alive (the log is not read) |
| `unknown_exit`           | none of the above, process gone |

`exit_info` next to it is `{ff_launches, ff_crashes}` over the whole log, or
null while running and for a kernel that launched no browser.  A clean
`exit_cause` with `ff_crashes` above 0 means that a relaunch succeeded.

Common invocations:

```bash
# Full syscall trace with returns, last 50 lines:
python3 scripts/qemu-harness.py grep <sid> '^\[SC(-RET)?\]' --tail 50

# What did Firefox's last failing open look like?
python3 scripts/qemu-harness.py results <sid> | jq '.firefox.failed_opens[-1]'

# Which shared libraries did Firefox successfully load?
python3 scripts/qemu-harness.py results <sid> | jq '.firefox.libs_loaded'

# Why did QEMU exit?
python3 scripts/qemu-harness.py status <sid> | jq '.exit_cause'
```

---

## Tier 2 — GDB stub integration

Tier 2 subcommands require that the session was started with `--gdb-port PORT`.
They connect directly to QEMU's built-in GDB Remote Serial Protocol stub over
TCP without spawning a separate `gdb` process.

### `regs`

Read all x86_64 general-purpose registers plus EFLAGS and segment selectors
from the guest at its current execution point. Returns a JSON dict keyed by
register name, values formatted as hex strings.

```bash
python3 scripts/qemu-harness.py regs abc123def456
# {"ok": true, "regs": {"rax": "0x0", "rbx": "0xffff800001a3c000", ..., "rip": "0xffff800001234abc", "eflags": "0x246"}}
```

If the session is not paused, registers reflect the last vcpu state seen by
the GDB stub. Use `pause` first for a consistent snapshot.

### `mem`

Read up to 4096 bytes of guest memory starting at the given address. The
address may be a hex literal (`0xffff800001234000`) or decimal. Returns raw
bytes as a hex string.

```bash
python3 scripts/qemu-harness.py mem abc123def456 0xffff800001234000 64
# {"ok": true, "addr": "0xffff800001234000", "bytes": "4d5a...", "len": 64}
```

### `sym`

Resolve a kernel symbol name to its address and type by parsing the kernel ELF
directly. Does not require a live GDB connection.

```bash
python3 scripts/qemu-harness.py sym abc123def456 kernel_main
# {"ok": true, "name": "kernel_main", "addr": "0xffff800000100000", "size": 2048, "type": "func"}
```

### `bp`

Manage software breakpoints via GDB Z0/z0 packets. Breakpoint addresses are
persisted in the session JSON so `list` always reflects current state.

```bash
# Add a breakpoint at a hex address
python3 scripts/qemu-harness.py bp abc123def456 add 0xffff800001234abc
# {"ok": true, "op": "add", "addr": "0xffff800001234abc"}

# Remove it
python3 scripts/qemu-harness.py bp abc123def456 del 0xffff800001234abc

# List current breakpoints
python3 scripts/qemu-harness.py bp abc123def456 list
# {"ok": true, "breakpoints": []}
```

### `step`

Single-step one instruction via GDB `vCont;s`. Returns the stop-reply and the
new RIP after the step.

```bash
python3 scripts/qemu-harness.py step abc123def456
# {"ok": true, "stop_reply": "S05", "rip": "0xffff800001234abf"}
```

### `cont`

Continue execution via GDB `vCont;c`. Returns immediately — the kernel is now
running. Use `wait` to detect when it stops again (e.g. at a breakpoint).

```bash
python3 scripts/qemu-harness.py cont abc123def456
# {"ok": true, "note": "kernel running", "reply": "<sent: vCont;c>"}
```

### `pause`

Freeze all vCPUs via QMP `stop`. Required before reading registers for a
consistent snapshot.

```bash
python3 scripts/qemu-harness.py pause abc123def456
# {"ok": true, "note": "QEMU paused"}
```

### `resume`

Unfreeze all vCPUs via QMP `cont`. The mirror of `pause`.

```bash
python3 scripts/qemu-harness.py resume abc123def456
# {"ok": true, "note": "QEMU resumed"}
```

---

## Data image — Firefox variant selection

The test data disk (`build/data.img`, 2 GiB FAT32) is built by
`scripts/create-data-disk.sh`. Two orthogonal env vars control which Firefox
build is staged:

| Env var | Values | Purpose |
|---|---|---|
| `ASTRYXOS_FIREFOX_VARIANT` | `glibc` (default), `musl` | C library + binary source |
| `ASTRYXOS_FIREFOX_PACKAGE` | `firefox-esr` (default), `firefox` | Alpine package, musl variant only |

`ASTRYXOS_FIREFOX_PACKAGE` is silently ignored under
`ASTRYXOS_FIREFOX_VARIANT=glibc` — the glibc track always uses the
Mozilla-official ESR 115 tarball staged at `/disk/opt/firefox/firefox-bin`.

### Variants

- `glibc` (default) — populates `/disk/opt/firefox/firefox-bin` from a
  glibc-linked Firefox. The kernel test runner falls back here when no
  musl variant is staged.
- `musl` — populates `/disk/usr/lib/<install-dir>/firefox-bin` from an
  Alpine musl-linked Firefox. `<install-dir>` is `firefox-esr` for the ESR
  package and `firefox` for the current package; both directories match
  the DT_RUNPATH baked into the corresponding Mozilla DSOs per ELF gABI
  §5.4. The kernel test runner *prefers* the musl path when present
  (selection via `vfs::stat` in `kernel/src/main.rs`).

### Packages (musl variant)

- `firefox-esr` (default) — Alpine community/firefox-esr 115.x. Mature ESR
  binary; the historical reproducer for the F3-saga gate at sc=1233. Alpine
  does **not** ship a `-dbg` subpackage for ESR; libxul attribution flows
  through Mozilla tecken's PUBLIC-symbol corpus (~8,600 entries, no FUNC).
- `firefox` — Alpine community/firefox 132.x. Current stable release;
  carries the `firefox-dbg` companion with a real `.debug` file
  (~46 MiB `libxul.so.debug`, ~420k symbols including FUNC + minimal
  DWARF). `addr2line`, `nm`, and `gdb` resolve C++ function names natively
  via the binary's `.gnu_debuglink` section — no Mozilla tecken
  indirection. Use when an investigation needs to *name* the libxul
  function at a captured RIP.

> Switching `ASTRYXOS_FIREFOX_PACKAGE` changes the reproducer identity:
> firefox-132 metrics will NOT match the firefox-esr sc=1233 plateau. The
> staging pipeline detects package-switch automatically via the
> `/disk/opt/firefox/.variant` sentinel and re-stages cleanly without
> requiring `--force`.

### Examples

```bash
# Glibc variant (default — Mozilla-official ESR 115)
bash scripts/create-data-disk.sh --force

# Musl variant, firefox-esr 115.x (historical F3-saga reproducer)
ASTRYXOS_FIREFOX_VARIANT=musl bash scripts/create-data-disk.sh --force

# Musl variant, firefox 132.x — required for libxul C++ name attribution
ASTRYXOS_FIREFOX_VARIANT=musl \
  ASTRYXOS_FIREFOX_PACKAGE=firefox \
    bash scripts/create-data-disk.sh --force
```

Verify staging by inspecting the FAT image:

```bash
mdir -i build/data.img '::/usr/lib/firefox-esr/firefox-bin'  # musl + firefox-esr
mdir -i build/data.img '::/usr/lib/firefox/firefox-bin'      # musl + firefox-132
mdir -i build/data.img '::/opt/firefox/firefox-bin'          # glibc, OR musl mirror
```

The musl path is required for any investigation that exercises the musl
dynamic linker (`ld-musl-x86_64.so.1`) or musl libc paths. A run with only the
glibc variant staged will silently boot the glibc binary, which has a different
crash signature class (W215 page-aliasing residual on libxul cold-start dlopen,
not the F3 stack-frame-identity gate).

---

## Data image — debug-symbol companions (musl variant)

When attributing captured RIPs to named functions (`addr2line`,
`rip-trace-resolve`, ad-hoc `nm` lookups, K-class hardware-watchpoint fires)
the stripped Alpine binaries in `/disk/lib/` and `/disk/usr/lib/` carry only
`.dynsym` — which names exported symbols but not internal functions and
provides no line-number information. Setting `ASTRYXOS_FIREFOX_DEBUG` opts the
build into staging Alpine's `-dbg` companion packages alongside the stripped
binaries in the standard `/usr/lib/debug/<absolute-path>/<basename>.debug`
layout, so binutils tools find them automatically via the binaries'
`.gnu_debuglink` sections.

```bash
# musl-only (default opt-in; ~2.8 MiB on data.img)
ASTRYXOS_FIREFOX_VARIANT=musl ASTRYXOS_FIREFOX_DEBUG=musl \
    bash scripts/create-data-disk.sh --force

# full GTK stack (~54 MiB on data.img)
ASTRYXOS_FIREFOX_VARIANT=musl ASTRYXOS_FIREFOX_DEBUG=1 \
    bash scripts/create-data-disk.sh --force

# explicit off (default, unchanged from prior behaviour)
ASTRYXOS_FIREFOX_VARIANT=musl bash scripts/create-data-disk.sh --force
```

Coverage matrix (Alpine v3.20, x86_64):

| `ASTRYXOS_FIREFOX_DEBUG` | `ASTRYXOS_FIREFOX_PACKAGE` | data.img Δ | Covers |
|---|---|---|---|
| unset / `0` (off, default) | (any) | 0 | — |
| `musl` | `firefox-esr` (default) | ~2.8 MiB | `ld-musl-x86_64.so.1`, `libc.musl-x86_64.so.1` (musl-dbg) |
| `1` / `full` | `firefox-esr` (default) | ~54 MiB | + libglib/gobject/gio, libgdk_pixbuf, libcairo, libgtk-3/libgdk-3 |
| `1` / `full` | `firefox` | ~100 MiB | as above, + `libxul.so.debug` (~46 MiB, real FUNC + minimal DWARF) |

### libxul attribution paths

`libxul.so` is the load-bearing Mozilla DSO; attributing a captured RIP back
to a function name requires per-package handling:

- **firefox-esr (default)** — Alpine does not ship a `-dbg` subpackage for
  firefox-esr. Coverage is provided by
  `scripts/inject-libxul-symbols.sh --musl`, which `create-data-disk.sh`
  invokes automatically when `ASTRYXOS_FIREFOX_DEBUG` is set in this mode.
  The script derives a Breakpad GUID from the libxul `NT_GNU_BUILD_ID` note
  and fetches the matching `.sym.gz` from Mozilla's tecken symbol server
  (Alpine uploads symbols there), so VMAs match the staged Alpine libxul
  byte-for-byte. Coverage is PUBLIC-only (Alpine builds without DWARF):
  ~8,600 entry-point names sufficient to attribute a sampled RIP to the
  nearest exported function. File and line numbers are NOT recoverable.

- **firefox (132.x)** — Alpine *does* ship `firefox-dbg`, so
  `install-firefox-musl-debug.sh` stages the real `.debug` companion at
  `/disk/usr/lib/debug/usr/lib/firefox/libxul.so.debug` (~46 MiB,
  containing full `.symtab` with FUNC records and minimal DWARF, ~420k
  symbols). `addr2line` / `nm` / `gdb` resolve C++ names natively via the
  binary's `.gnu_debuglink` section — no Mozilla tecken indirection.
  `create-data-disk.sh` SKIPS the tecken injection in this mode (it would
  be a no-op anyway; the firefox-dbg `.symtab` is strictly superior).

The companion files land at `/usr/lib/debug/<path>` on the guest filesystem.
For host-side resolution use a temporary verification root (the install
script does this internally for its own end-to-end check):

```bash
# Host-side: addr2line a RIP in the staged musl ld-musl
VERIFY="$(mktemp -d)"
ln -sf "$(pwd)/build/disk/lib/ld-musl-x86_64.so.1"                "${VERIFY}/ld-musl-x86_64.so.1"
ln -sf "$(pwd)/build/disk/usr/lib/debug/lib/ld-musl-x86_64.so.1.debug" \
       "${VERIFY}/ld-musl-x86_64.so.1.debug"
addr2line --inlines --functions --demangle \
    -e "${VERIFY}/ld-musl-x86_64.so.1" 0x5e880
# → __unmapself
rm -rf "${VERIFY}"
```

The opt-in is silently ignored under `ASTRYXOS_FIREFOX_VARIANT=glibc` — Alpine
-dbg packages are companions to Alpine binaries; the glibc Firefox debug-symbol
track is owned by `scripts/inject-libxul-symbols.sh` (Mozilla Breakpad `.sym`
injection into `libxul.so` as a `.symtab`).

---

## Use cases

### Debugging a kernel hang

The kernel stops printing output but QEMU is still running. The watchdog would
report an idle timeout; the harness lets you inspect the live state.

```bash
# Start with GDB port
python3 scripts/qemu-harness.py start --gdb-port 1234
# Let it run until it hangs, then:
python3 scripts/qemu-harness.py pause $SID
python3 scripts/qemu-harness.py regs $SID
# Check RIP — is it in a spin-lock? Read memory around that address:
python3 scripts/qemu-harness.py mem $SID $RIP 128
# Save snapshot for later analysis
python3 scripts/qemu-harness.py snap $SID save hang-snapshot
python3 scripts/qemu-harness.py stop $SID
```

### Investigating a Ring-3 segfault

A user-space process faults. The kernel prints a `SIGSEGV` or `page fault`
line. You want to know the exact register state at the fault.

```bash
python3 scripts/qemu-harness.py start --gdb-port 1234
python3 scripts/qemu-harness.py wait $SID "page fault" --ms 30000
# Kernel printed the fault; pause and read registers
python3 scripts/qemu-harness.py pause $SID
python3 scripts/qemu-harness.py regs $SID
# Check the faulting address in rcr2 (kernel prints it in the fault message)
python3 scripts/qemu-harness.py grep $SID "fault"
```

### Single-stepping a new syscall

You added a syscall and want to trace the first few instructions.

```bash
python3 scripts/qemu-harness.py start --gdb-port 1234 --gdb-wait
# QEMU starts frozen. Resolve the syscall handler symbol:
python3 scripts/qemu-harness.py sym $SID sys_new_call
# {"addr": "0xffff800001abc000", ...}
python3 scripts/qemu-harness.py bp $SID add 0xffff800001abc000
python3 scripts/qemu-harness.py cont $SID
# Wait for the breakpoint to trigger
python3 scripts/qemu-harness.py wait $SID "S05" --ms 10000
# Step through
python3 scripts/qemu-harness.py step $SID
python3 scripts/qemu-harness.py regs $SID
```

---

## Kernel feature flags used by the test suite

- **`test-mode`** — replaces the interactive shell with the automated test
  runner.  Always enabled for any CI or `watch-test.py` run.
- **`network-tests`** *(opt-in)* — re-enables the four soft-pass external
  network tests (Test 5 ping `8.8.8.8`, Test 6 DNS, Test 32 IPv6 DNS,
  Test 33 IPv6 ping).  These are off by default because QEMU's SLIRP
  backend drops external ICMP without `CAP_NET_ADMIN` on the host and the
  tests used to silently return `true` in that case.  Build with
  `--features "test-mode network-tests"` when validating the live
  network stack on a host that has `net.ipv4.ping_group_range`
  configured permissively.
- **`gui-test`**, **`firefox-test`** — see the respective launcher scripts.
- **`syscall-trace`** *(opt-in, Tier 0)* — emits one self-contained line per
  Linux syscall entry on the serial console.  Line format (stable,
  regex-parseable in one pass):

  ```
  [SC] pid=<n> tid=<n> nr=<n> rip=<0x…> a1=<0x…> a2=<0x…> a3=<0x…>
  ```

  `nr` is the Linux syscall number (RAX on entry), `rip` is the user-mode
  RIP of the `syscall` instruction (captured by the per-CPU `syscall_entry`
  stash), `a1`/`a2`/`a3` are the first three argument registers
  (RDI/RSI/RDX).  Arg count stops at 3 to keep volume manageable;
  correlate with `docs/LINUX_SYSCALL_COVERAGE.md` when you need a4–a6.
- **`pf-trace`** *(opt-in, Tier 0)* — emits one self-contained line per page
  fault (before VMA resolution, so every fault is visible, not only the
  unresolved ones).  Line format:

  ```
  [PF] cr2=<0x…> rip=<0x…> code=<0x…> pid=<n> tid=<n>
  ```

  `code` is the x86_64 PF error code (bit 0=present, 1=write, 2=user,
  4=ifetch).  `pid` is resolved via a *try-lock* on THREAD_TABLE; if the
  lock is contended (e.g. the fault raced with thread-table edits on
  another CPU) the trace emits `pid=0` rather than block — the trace is
  diagnostic-only.
- Enable both together for Firefox/user-mode debugging:

  ```sh
  python3 scripts/qemu-harness.py start \
      --features "firefox-test,syscall-trace,pf-trace"
  # all openat(2) calls
  python3 scripts/qemu-harness.py grep <sid> '^\[SC\] .*nr=257'
  # every user-mode #PF with its faulting RIP
  python3 scripts/qemu-harness.py grep <sid> '^\[PF\] '
  ```

  Both traces are off in the default and `test-mode` builds; enabling them
  adds no cost when disabled (cfg-gated emissions).

## kdb — in-kernel JSON introspection server (Tier 1)

Read-only kernel debugger listening on TCP port 9999 inside the guest.
One JSON request per connection, one JSON response, close — no REPL, no
keep-alive.  Enable with `--features kdb` alongside `test-mode`; every
code path is `#[cfg(feature = "kdb")]` so default builds are byte-
identical to the pre-kdb artefact.

```sh
python3 scripts/qemu-harness.py start --features "test-mode,kdb"
# → {"sid":"...","kdb_host_port":9990+(sid_hash%1000), ...}
```

SID hash → host port in 9990..10989, forwarded via SLIRP hostfwd to
guest `10.0.2.15:9999`.

| op             | args                   | returns                                               |
|----------------|------------------------|-------------------------------------------------------|
| `ping`         | —                      | `{"pong":true,"uptime_ticks":N}`                      |
| `proc-list`    | —                      | `{"procs":[{pid,ppid,state,name,rip,threads,…}]}`     |
| `proc`         | `<pid>`                | `{pid,state,threads:[…],vmas:[…],open_fds:{…}}`       |
| `vfs-mounts`   | —                      | `{"mounts":[{mountpoint,fstype,root_inode}]}`         |
| `dmesg`        | `[tail=100]`           | `{"lines":[…]}` — tail of the 64 KiB ring             |
| `syms`         | `<name>` or `0x<addr>` | `{name,addr,…}` — small kernel-resident table         |
| `mem`          | `<addr> <len≤4096>`    | `{addr,len,hex}` — kernel higher-half only            |
| `trace-status` | —                      | `{syscall_trace:bool,pf_trace:bool,build:"kdb"}`      |

```sh
SID=<sid-from-start>
python3 scripts/qemu-harness.py kdb $SID ping
python3 scripts/qemu-harness.py kdb $SID proc-list
python3 scripts/qemu-harness.py kdb $SID proc 1
python3 scripts/qemu-harness.py kdb $SID mem 0xffff800000100000 64
```

**Read-only guarantees.**  Memory/CPU mutation, pausing, single-step,
and breakpoint management live in Tier 2 (`--gdb-port`).  `mem` refuses
user-space addresses (we can't pick the right CR3), walks every 4 KiB
page through `virt_to_phys` so an unmapped region returns
`{"error":"unmapped page at …"}` rather than faulting in ring 0, and
caps length at 4096 B per call.

**Session mirror.**  `~/.astryx-harness/<sid>.kdb.json` caches the last
response per op + a call counter so repeat callers can see the last
observed state without another round-trip.

