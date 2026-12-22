#!/usr/bin/env bash
# ci-kernel-smoke.sh — run the headless test suite through watch-test.py with
# bounded, ACCOUNTED retries.  Used by the kernel-smoke, kernel-smoke-smp2 and
# calibrate jobs in .github/workflows/build.yml.
#
#   scripts/ci-kernel-smoke.sh --attempts N --allow-fail REGEX --out-dir DIR \
#                              [--expected-skip PATH] [--label TEXT] \
#                              [--expect-commit HASH] [--expect-feature NAME]...
#
# ASTRYX_SMP (environment, required) is the guest's vCPU count.  It is also
# passed to the watcher as --expect-cpus: a suite that ran on any other number
# of CPUs fails (rc=1), so a two-vCPU run that lost its second CPU is no pass.
# --expect-commit / --expect-feature are passed to the watcher: a log from any
# other kernel is incomplete (rc=6), never a pass or a test failure.
# --expected-skip (default ci/expected-skip.json) is passed to the watcher: a
# [SKIP] whose name is not on the list fails the attempt (rc=1); a listed
# skip that did not occur is reported as a '::warning::' annotation.
#
# Retry policy (exit codes from scripts/ci_verdict.py):
#   0         pass                      -> stop, exit 0
#   1         real test failure         -> stop, exit 1 (never retried)
#   2,3,4,5,6 hung/timeout/crash/build/incomplete -> retry while attempts remain
#   other     (signal, interpreter error) -> stop, exit with it
#
# Accounting: every attempt is recorded — one row in $GITHUB_STEP_SUMMARY (when
# set), one JSON line in DIR/attempts.jsonl, and DIR/attemptN.serial.log +
# DIR/attemptN.verdict.json are kept.  A pass that needed a retry emits a
# '::warning::' annotation.  'first_try_pass=true|false' is written to
# $GITHUB_OUTPUT (when set) so the workflow uploads DIR whenever the run was
# not a clean first-try pass.
set -uo pipefail

ATTEMPTS=1 ALLOW="" OUT="build/ci-smoke" LABEL="kernel smoke"
SKIPS="ci/expected-skip.json"
IDENT=()
while [ $# -gt 0 ]; do
  case "$1" in
    --attempts)   ATTEMPTS="$2"; shift 2 ;;
    --allow-fail) ALLOW="$2"; shift 2 ;;
    --out-dir)    OUT="$2"; shift 2 ;;
    --label)      LABEL="$2"; shift 2 ;;
    --expected-skip) SKIPS="$2"; shift 2 ;;
    --expect-commit|--expect-feature) IDENT+=("$1" "$2"); shift 2 ;;
    *) echo "usage: $0 --attempts N --allow-fail REGEX --out-dir DIR [--expected-skip PATH] [--label TEXT] [--expect-commit HASH] [--expect-feature NAME]..." >&2
       exit 64 ;;
  esac
done
case "$ATTEMPTS" in ''|*[!0-9]*|0) echo "--attempts must be a positive integer" >&2; exit 64 ;; esac
case "${ASTRYX_SMP:-}" in ''|*[!0-9]*|0) echo "ASTRYX_SMP must be set to the vCPU count" >&2; exit 64 ;; esac

mkdir -p "$OUT"
SUMMARY="${GITHUB_STEP_SUMMARY:-/dev/null}"
OUTPUT="${GITHUB_OUTPUT:-/dev/null}"
# Every exit below goes through finish(), so the key is written exactly once.
finish() { echo "first_try_pass=$1" >> "$OUTPUT"; exit "$2"; }

{
  echo "### $LABEL — attempts (SMP=$ASTRYX_SMP)"
  echo ""
  echo "| attempt | exit | verdict | passed/total | reason |"
  echo "|---|---|---|---|---|"
} >> "$SUMMARY"

history=""
rc=1
for a in $(seq 1 "$ATTEMPTS"); do
  echo "[ci] $LABEL attempt $a/$ATTEMPTS"
  vj="$OUT/attempt$a.verdict.json"
  rm -f "$vj" build/test-serial.log
  python3 scripts/watch-test.py --no-build --hard-timeout 900 \
    --allow-fail "$ALLOW" --expected-skip "$SKIPS" --verdict-json "$vj" \
    --expect-cpus "$ASTRYX_SMP" \
    ${IDENT[@]+"${IDENT[@]}"}
  rc=$?
  [ -f build/test-serial.log ] && cp build/test-serial.log "$OUT/attempt$a.serial.log"

  # One-line facts from the verdict JSON (absent if the watcher died early).
  row=$(python3 - "$vj" "$a" "$rc" <<'PY'
import json, sys
path, a, rc = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
try:
    v = json.load(open(path))
except (OSError, ValueError):
    v = {"verdict": "NO-VERDICT", "reason": "watcher wrote no verdict JSON"}
pt = (f"{v.get('passed')}/{v.get('total')}" if v.get("total") is not None
      else "-")
rec = {"attempt": a, "exit_code": rc, "verdict": v.get("verdict"),
       "passed": v.get("passed"), "total": v.get("total"),
       "unexpected": v.get("unexpected", []), "reason": v.get("reason")}
print(json.dumps(rec))
reason = str(v.get("reason", "")).replace("|", "/")[:160]
for w in v.get("warnings") or []:
    print(f"::warning title=attempt {a}::{w}", file=sys.stderr)
print(f"| {a} | {rc} | {v.get('verdict')} | {pt} | {reason} |")
PY
)
  echo "$row" | head -1 >> "$OUT/attempts.jsonl"
  echo "$row" | tail -1 >> "$SUMMARY"
  history="$history a$a=rc$rc"

  if [ "$rc" -eq 0 ]; then
    if [ "$a" -eq 1 ]; then
      echo "[ci] $LABEL passed on the first attempt"
      finish true 0
    else
      echo "::warning title=$LABEL passed only after a retry::passed on attempt $a/$ATTEMPTS;${history}. Logs and verdicts of every attempt are in the uploaded artifact."
    fi
    finish false 0
  fi
  if [ "$rc" -eq 1 ]; then
    echo "[ci] attempt $a: real test failure (rc=1) — not retrying, this gates."
    finish false 1
  fi
  case "$rc" in
    2|3|4|5|6)
      echo "[ci] attempt $a: rc=$rc (2=hung 3=timeout 4=crash 5=build 6=incomplete)" ;;
    *)
      echo "[ci] attempt $a: unexpected watcher status $rc — not retrying."
      finish false "$rc" ;;
  esac
done
echo "::error title=$LABEL failed::no passing attempt in $ATTEMPTS;${history}"
finish false "$rc"
