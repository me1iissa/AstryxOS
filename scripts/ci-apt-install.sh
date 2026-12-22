#!/usr/bin/env bash
# ci-apt-install.sh — install distribution packages on a CI runner without
# letting a stalled download hold the job.
#
#   scripts/ci-apt-install.sh PACKAGE...
#
# Failure mode this prevents: apt-get(8) has no overall deadline, so a fetch
# that stops making progress holds the job until the job's own limit and the
# test suite never runs.  A short deadline per phase is no answer: a slow mirror
# can need more than ten minutes and still deliver.  So a phase (apt-get update,
# apt-get install) is ended when it stops progressing, and the script as a whole
# when its budget is used up.
#
# Stalled: for CI_APT_STALL seconds neither CI_APT_MIN_BYTES more bytes under
# apt's list and archive directories (with their partial/ subdirectories) nor a
# new line of output.  Output counts because unpacking downloads nothing.  A
# package step that is silent for longer is killed on every attempt, however
# healthy it is: if a package needs that, raise CI_APT_STALL.
#
# A stalled or failed phase is tried again.  apt keeps what it has fetched and
# resumes a partial file, so the attempts add up for a download.
#
# Environment (whole seconds unless noted):
#   CI_APT_BUDGET        limit for the whole script                  (600)
#   CI_APT_STALL         window without progress that ends a phase   (90)
#   CI_APT_MIN_BYTES     bytes in that window that count as progress (1048576)
#   CI_APT_ATTEMPTS      attempts                                    (3)
#   CI_APT_KILL_AFTER    SIGTERM to SIGKILL                          (5)
#   CI_APT_RETRY_DELAY   pause before a retry, may be 0              (5)
#   CI_APT_POLL          time between two looks, sleep(1) syntax     (1)
#   CI_APT_LISTS_DIR     (/var/lib/apt/lists)
#   CI_APT_ARCHIVES_DIR  (/var/cache/apt/archives)
#   CI_APT_SUDO          privilege wrapper, may be empty             (sudo -n)
#
# The script ends at most CI_APT_KILL_AFTER and a poll or two after its budget;
# the calling step's timeout-minutes must be larger (test_ci_apt_install.py).
#
# Exit codes: 0 installed, 1 not installed (the last line names the phase and
# the reason: stall, budget or rc=N), 2 usage error.
set -euo pipefail

if [ $# -eq 0 ]; then
  echo "usage: $0 PACKAGE..." >&2
  exit 2
fi

: "${CI_APT_BUDGET:=600}" "${CI_APT_STALL:=90}" "${CI_APT_MIN_BYTES:=1048576}"
: "${CI_APT_ATTEMPTS:=3}" "${CI_APT_KILL_AFTER:=5}" "${CI_APT_RETRY_DELAY:=5}"
: "${CI_APT_POLL:=1}" "${CI_APT_LISTS_DIR:=/var/lib/apt/lists}"
: "${CI_APT_ARCHIVES_DIR:=/var/cache/apt/archives}" "${CI_APT_SUDO=sudo -n}"

# Everything below runs under the privilege wrapper, not only apt-get: the
# partial/ directories are readable by root and _apt alone, and an unprivileged
# process may not signal a root one (kill(2)).  sudo resets the environment, so
# the settings are passed on by name.
if [ "$1" != --elevated ]; then
  settings=()
  for v in "${!CI_APT_@}"; do settings+=("$v=${!v}"); done
  read -ra wrapper <<< "$CI_APT_SUDO"
  exec "${wrapper[@]}" env "${settings[@]}" bash "$0" --elevated "$@"
fi
shift

for v in CI_APT_BUDGET CI_APT_STALL CI_APT_MIN_BYTES CI_APT_ATTEMPTS CI_APT_KILL_AFTER; do
  if ! [[ ${!v} =~ ^[1-9][0-9]*$ ]]; then
    echo "[ci-apt] $v must be a positive integer, got '${!v}'" >&2
    exit 2
  fi
done
# A wrong directory would make every slow download look like a stall.
for v in CI_APT_LISTS_DIR CI_APT_ARCHIVES_DIR; do
  if [ ! -d "${!v}" ]; then
    echo "[ci-apt] $v: no such directory: '${!v}'" >&2
    exit 2
  fi
done

# Use-Pty=0: otherwise apt gives dpkg a terminal and a session of its own, where
# stop_group does not reach it; it would run on and keep the dpkg lock.
APT=(apt-get -o Acquire::Retries=3 -o Acquire::http::Timeout=30
     -o Acquire::https::Timeout=30 -o DPkg::Lock::Timeout=30
     -o Dpkg::Use-Pty=0)
LOG=$(mktemp)
GROUP=''

# SIGTERM, then SIGKILL, to the running phase's whole process group.
stop_group() {
  local end=$((SECONDS + CI_APT_KILL_AFTER))
  [ -n "$GROUP" ] || return 0
  kill -TERM -- "-$GROUP" 2>/dev/null || return 0
  while kill -0 -- "-$GROUP" 2>/dev/null; do
    if [ "$SECONDS" -ge "$end" ]; then
      kill -KILL -- "-$GROUP" 2>/dev/null || true
      return 0
    fi
    sleep 0.2
  done
}
trap 'stop_group; rm -f "$LOG"' EXIT

stored_bytes() {   # files vanish while find walks: not an error
  { find "$CI_APT_LISTS_DIR" "$CI_APT_ARCHIVES_DIR" -type f -printf '%s\n' \
      2>/dev/null || true; } | awk '{ s += $1 } END { printf "%.0f\n", s }'
}

logged_part() { tail -c "+$(($1 + 1))" "$LOG" | head -c "$(($2 - $1))"; }

# Copy new output to stdout; count new lines and new bytes.  apt moves and
# deletes files as it goes, so only growth between two looks is added up.
look() {
  local logged size
  logged=$(stat -c %s "$LOG")
  new_lines=0
  if [ "$logged" -gt "$shown" ]; then
    logged_part "$shown" "$logged"
    new_lines=$(logged_part "$shown" "$logged" | wc -l)
    shown=$logged
  fi
  size=$(stored_bytes)
  if [ "$size" -gt "$stored" ]; then
    total=$((total + size - stored))
    window=$((window + size - stored))
  fi
  stored=$size
}

# run_phase NAME COMMAND...: returns non-zero and sets REASON on failure.
run_phase() {
  local phase=$1 start=$SECONDS since=$SECONDS rc=0 ended=''
  local shown=0 total=0 window=0 new_lines=0 stored
  shift
  PHASE=$phase
  if [ "$SECONDS" -ge "$CI_APT_BUDGET" ]; then
    REASON=budget
    return 1
  fi
  echo "[ci-apt] attempt $attempt/$CI_APT_ATTEMPTS phase=$phase" \
       "stall=${CI_APT_STALL}s min_bytes=$CI_APT_MIN_BYTES" \
       "budget_left=$((CI_APT_BUDGET - SECONDS))s"
  : > "$LOG"
  stored=$(stored_bytes)
  DEBIAN_FRONTEND=noninteractive setsid "$@" < /dev/null > "$LOG" 2>&1 &
  GROUP=$!
  while kill -0 "$GROUP" 2>/dev/null; do
    sleep "$CI_APT_POLL"
    look
    if [ "$SECONDS" -ge "$CI_APT_BUDGET" ]; then
      ended=budget
    elif [ "$new_lines" -gt 0 ] || [ "$window" -ge "$CI_APT_MIN_BYTES" ]; then
      since=$SECONDS window=0
    elif [ "$((SECONDS - since))" -ge "$CI_APT_STALL" ]; then
      ended=stall
    fi
    if [ -n "$ended" ]; then
      stop_group
      break
    fi
  done
  wait "$GROUP" || rc=$?
  GROUP=''
  local in_window="window_secs=$((SECONDS - since)) window_bytes=$window"
  look
  local spent="secs=$((SECONDS - start)) bytes=$total"
  if [ "$rc" -eq 0 ]; then
    echo "[ci-apt] phase=$phase result=ok $spent"
    return 0
  fi
  REASON=${ended:-rc=$rc}
  echo "[ci-apt] phase=$phase result=${ended:-fail rc=$rc} $spent $in_window"
  return 1
}

PHASE='' REASON='' repair=0
for ((attempt = 1; attempt <= CI_APT_ATTEMPTS; attempt++)); do
  if [ "$attempt" -gt 1 ]; then
    sleep "$CI_APT_RETRY_DELAY"
    # An install that was cut short can leave packages unpacked but not
    # configured.  If the repair fails too, the install below reports it.
    if [ "$repair" -eq 1 ]; then
      if run_phase repair dpkg --configure -a; then
        repair=0
      elif [ "$REASON" = budget ]; then
        break
      fi
    fi
  fi
  if run_phase update "${APT[@]}" update; then
    if run_phase install "${APT[@]}" install -y "$@"; then
      echo "[ci-apt] ok attempts=$attempt secs=$SECONDS"
      exit 0
    fi
    repair=1
  fi
  if [ "$REASON" = budget ]; then break; fi
done
if [ "$attempt" -gt "$CI_APT_ATTEMPTS" ]; then attempt=$CI_APT_ATTEMPTS; fi
echo "[ci-apt] failed attempts=$attempt secs=$SECONDS phase=$PHASE reason=$REASON"
exit 1
