#!/usr/bin/env bash
# ci-apt-install.sh — install distribution packages on a CI runner with a
# deadline on every phase and a bounded number of attempts.
#
#   scripts/ci-apt-install.sh PACKAGE...
#
# Failure mode this prevents: apt-get(8) has no overall deadline, so a fetch
# that stops making progress holds the job until the job's own limit and the
# test suite never runs.  Acquire::http::Timeout (apt-transport-http(1)) covers
# the connection and data timers only, so timeout(1) bounds each phase as well.
#
# Environment (whole seconds unless noted):
#   CI_APT_ATTEMPTS          attempts                               (3)
#   CI_APT_UPDATE_DEADLINE   apt-get update                         (60)
#   CI_APT_INSTALL_DEADLINE  apt-get install                        (90)
#   CI_APT_REPAIR_DEADLINE   dpkg --configure -a                    (30)
#   CI_APT_KILL_AFTER        SIGTERM to SIGKILL                     (5)
#   CI_APT_RETRY_DELAY       pause before a retry, may be 0         (5)
#   CI_APT_SUDO              privilege wrapper, may be empty        (sudo -n)
#
# Worst case with the defaults: 3*(60+5 + 90+5) + 2*(5 + 30+5) = 560 s.  The
# calling step's timeout-minutes must be larger (test_ci_apt_install.py checks).
# Both phases normally take about 20 s together.
#
# Exit codes: 0 installed, 1 every attempt failed, 2 usage error.
set -euo pipefail

if [ $# -eq 0 ]; then
  echo "usage: $0 PACKAGE..." >&2
  exit 2
fi

ATTEMPTS=${CI_APT_ATTEMPTS:-3}
UPDATE_DEADLINE=${CI_APT_UPDATE_DEADLINE:-60}
INSTALL_DEADLINE=${CI_APT_INSTALL_DEADLINE:-90}
REPAIR_DEADLINE=${CI_APT_REPAIR_DEADLINE:-30}
KILL_AFTER=${CI_APT_KILL_AFTER:-5}
RETRY_DELAY=${CI_APT_RETRY_DELAY:-5}
read -ra SUDO <<< "${CI_APT_SUDO-sudo -n}"

# timeout(1) reads 0 as "no deadline", so 0 is refused.
for v in ATTEMPTS UPDATE_DEADLINE INSTALL_DEADLINE REPAIR_DEADLINE KILL_AFTER; do
  if ! [[ ${!v} =~ ^[1-9][0-9]*$ ]]; then
    echo "[ci-apt] CI_APT_$v must be a positive integer, got '${!v}'" >&2
    exit 2
  fi
done

APT=(apt-get -o Acquire::Retries=2 -o Acquire::http::Timeout=10
     -o Acquire::https::Timeout=10 -o DPkg::Lock::Timeout=30)

# run_phase NAME DEADLINE COMMAND...: returns non-zero and sets REASON on failure.
run_phase() {
  local phase=$1 deadline=$2 rc=0 start=$SECONDS secs
  shift 2
  echo "[ci-apt] attempt $attempt/$ATTEMPTS phase=$phase deadline=${deadline}s"
  # timeout runs inside the privilege wrapper: outside it, an unprivileged
  # process may not signal a root one (kill(2)).
  "${SUDO[@]}" env DEBIAN_FRONTEND=noninteractive \
    timeout --kill-after="$KILL_AFTER" "$deadline" "$@" < /dev/null || rc=$?
  secs=$((SECONDS - start))
  if [ "$rc" -eq 0 ]; then
    echo "[ci-apt] phase=$phase result=ok after=${secs}s"
    return 0
  fi
  # 124: ended by SIGTERM at the deadline; 137: it took the SIGKILL.
  if [ "$rc" -eq 124 ] || { [ "$rc" -eq 137 ] && [ "$secs" -ge "$deadline" ]; }; then
    REASON=timeout
    echo "[ci-apt] phase=$phase result=timeout after=${secs}s"
  else
    REASON="rc=$rc"
    echo "[ci-apt] phase=$phase result=fail rc=$rc after=${secs}s"
  fi
  return 1
}

PHASE='' REASON='' repair=0
for ((attempt = 1; attempt <= ATTEMPTS; attempt++)); do
  if [ "$attempt" -gt 1 ]; then
    sleep "$RETRY_DELAY"
    # An install that was cut short can leave packages unpacked but not
    # configured.  If the repair fails too, the install below reports it.
    if [ "$repair" -eq 1 ] &&
       run_phase repair "$REPAIR_DEADLINE" dpkg --configure -a; then
      repair=0
    fi
  fi
  PHASE=update
  run_phase update "$UPDATE_DEADLINE" "${APT[@]}" update || continue
  PHASE=install
  if run_phase install "$INSTALL_DEADLINE" "${APT[@]}" install -y "$@"; then
    echo "[ci-apt] ok attempts=$attempt secs=$SECONDS"
    exit 0
  fi
  repair=1
done
echo "[ci-apt] failed attempts=$ATTEMPTS secs=$SECONDS phase=$PHASE reason=$REASON"
exit 1
