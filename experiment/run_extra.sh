#!/bin/bash
# Usage: run_extra.sh SECS. Extra ablation LF-noshift: 4 trials, two at a time. Resumable.
set -u
SECS=${1:?SECS}
REPO=$(cd "$(dirname "$0")/.." && pwd)
cd "$REPO"
EXP_ROOT=${EXP_ROOT:-build/exp}
export EXP_ROOT
LOG=$EXP_ROOT/campaign.log
RT=$REPO/experiment/run_trial.sh
log() { echo "$(date '+%F %T') $*" | tee -a "$LOG"; }
for i in 1 3; do
  log "LF-noshift trials $i and $((i+1)): cores 0 and 1"
  "$RT" LF-noshift "$i" 0 "$SECS" & P1=$!
  "$RT" LF-noshift "$((i+1))" 1 "$SECS" & P2=$!
  wait $P1; r1=$?; wait $P2; r2=$?
  log "LF-noshift $i,$((i+1)) done: rc=$r1 rc=$r2"
done
