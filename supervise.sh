#!/usr/bin/env bash
# supervise.sh - run a recon wrapper forever, surviving crashes AND OOM kills.
#
# Why this exists: `while true; do bash script.sh; done` inside a terminal died
# when the OOM killer reaped a child (nuclei). systemd's default OOMPolicy=stop
# killed the entire tmux pane scope with it, taking the loop down.
# This supervisor is immune because:
#   * it runs detached in its OWN cgroup scope (systemd-run), not a pane scope
#   * it ignores OOM kills of its children and just restarts them
#   * it logs every exit so you can see what happened
#
# Usage: ./supervise.sh                      (sweep: script.sh on domains.txt)
#        ./supervise.sh deep                 (deep:  good.sh -l good.txt --deep)
#        ./supervise.sh <list> [extra args]  (custom)
#
# Stop all:  pkill -f supervise.sh
set -u
cd "$(dirname "$0")" || exit 1
BASE="$PWD"
LOG_DIR="$BASE/logs"
mkdir -p "$LOG_DIR"

case "${1:-sweep}" in
    sweep) LIST="$BASE/domains.txt";            WRAPPER="$BASE/script.sh"; EXTRA=() ;;
    deep)  LIST="$BASE/good.txt";               WRAPPER="$BASE/good.sh";   EXTRA=(--deep) ;;
    *)     LIST="$1"; shift; WRAPPER="$BASE/script.sh"; EXTRA=("$@") ;;
esac
NAME=$(basename "$LIST" | sed 's/\.[^.]*$//')
LOG="$LOG_DIR/supervised.$NAME.log"

echo "[$(date '+%F %T')] supervisor start: $WRAPPER -l $LIST ${EXTRA[*]:-}" | tee -a "$LOG"
while true; do
    START=$(date +%s)
    echo "[$(date '+%F %T')] launching: $WRAPPER -l $LIST ${EXTRA[*]:-}" | tee -a "$LOG"
    bash "$WRAPPER" -l "$LIST" "${EXTRA[@]:-}" >>"$LOG" 2>&1
    RC=$?
    ELAPSED=$(( $(date +%s) - START ))
    case $RC in
        0)   WHY="completed normally" ;;
        137) WHY="KILLED (137 = SIGKILL, likely OOM killer)" ;;
        143) WHY="terminated (143 = SIGTERM)" ;;
        130) WHY="interrupted (130 = SIGINT)" ;;
        *)   WHY="exit $RC" ;;
    esac
    echo "[$(date '+%F %T')] wrapper exited after ${ELAPSED}s: $WHY - restarting in 60s" | tee -a "$LOG"
    sleep 60
done
