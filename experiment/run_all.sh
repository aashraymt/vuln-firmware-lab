#!/bin/bash
# Usage: run_all.sh SECS   (EXP_ROOT env overrides build/exp). Resumable.
set -u
SECS=${1:?SECS}
REPO=$(cd "$(dirname "$0")/.." && pwd)
cd "$REPO"
EXP_ROOT=${EXP_ROOT:-build/exp}
mkdir -p "$EXP_ROOT"
LOG=$EXP_ROOT/campaign.log
RT=$REPO/experiment/run_trial.sh
log() { echo "$(date '+%F %T') $*" | tee -a "$LOG"; }
export EXP_ROOT

log "campaign start SECS=$SECS"
for i in $(seq 1 10); do
  if [ $((i % 2)) -eq 0 ]; then LFC=1; AFC=0; else LFC=0; AFC=1; fi
  log "pair $i: LF on core $LFC, AFL on core $AFC"
  "$RT" LF  "$i" "$LFC" "$SECS" & P1=$!
  "$RT" AFL "$i" "$AFC" "$SECS" & P2=$!
  wait $P1; r1=$?; wait $P2; r2=$?
  log "pair $i done: LF rc=$r1 AFL rc=$r2"
done
for i in 1 3; do
  log "LF-len0 trials $i and $((i+1)): cores 0 and 1"
  "$RT" LF-len0 "$i" 0 "$SECS" & P1=$!
  "$RT" LF-len0 "$((i+1))" 1 "$SECS" & P2=$!
  wait $P1; r1=$?; wait $P2; r2=$?
  log "LF-len0 $i,$((i+1)) done: rc=$r1 rc=$r2"
done
for i in 1 3; do
  log "LF-near trials $i and $((i+1)): cores 0 and 1"
  "$RT" LF-near "$i" 0 "$SECS" & P1=$!
  "$RT" LF-near "$((i+1))" 1 "$SECS" & P2=$!
  wait $P1; r1=$?; wait $P2; r2=$?
  log "LF-near $i,$((i+1)) done: rc=$r1 rc=$r2"
done
log "campaign end"
