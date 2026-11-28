#!/bin/bash
# Usage: run_trial.sh CONFIG TRIAL CORE SECS
#   CONFIG: LF | LF-len0 | LF-near | LF-noshift | AFL.   EXP_ROOT (env) defaults to build/exp.
# Resumable: exits 0 at once if DONE exists. Binaries always come from build/exp/bin.
set -u
CONFIG=$1; TRIAL=$2; CORE=$3; SECS=$4
REPO=$(cd "$(dirname "$0")/.." && pwd)
cd "$REPO"
EXP_ROOT=${EXP_ROOT:-build/exp}
case $EXP_ROOT in /*) ;; *) EXP_ROOT=$REPO/$EXP_ROOT;; esac
BIN=$REPO/build/exp/bin
T=$EXP_ROOT/runs/$CONFIG/$TRIAL

if [ -e "$T/DONE" ]; then exit 0; fi
# Never delete a partial trial: keep it for inspection.
if [ -e "$T" ]; then mv "$T" "$T.failed.$(date +%s)"; fi
mkdir -p "$T/crashes" "$T/oracle"
cd "$T"

export ASAN_OPTIONS=detect_leaks=0:abort_on_error=1:symbolize=0
export UBSAN_OPTIONS=print_stacktrace=0:symbolize=0
export FW_ORACLE_DIR=$T/oracle

echo "$SECS" > secs.txt
date +%s.%N > start.ts
case $CONFIG in
  LF|LF-len0|LF-near|LF-noshift)
    cp -r "$REPO/fuzz/corpus" corpus
    EXTRA=()
    [ "$CONFIG" = LF-len0 ] && EXTRA=(-len_control=0)
    if [ "$CONFIG" = LF-near ]; then
      # 11th seed: "AUTH " + 63 x 'A', no newline = 68 bytes, one byte short of B1.
      { printf 'AUTH '; head -c 63 /dev/zero | tr '\0' 'A'; } > corpus/near.txt
      EXTRA=(-keep_seed=1)
    fi
    LFBIN=$BIN/lf
    # LF-noshift: ablation binary without the UBSAN shift check (see build.sh)
    [ "$CONFIG" = LF-noshift ] && LFBIN=$BIN/lf_noshift
    CORPDIR=$T/corpus
    CMD=(timeout -k 10 $((SECS+60)) taskset -c "$CORE" "$LFBIN" -fork=1 -ignore_crashes=1
         -ignore_timeouts=1 -ignore_ooms=1 -max_total_time=$SECS -max_len=4096 -timeout=1
         -rss_limit_mb=2048 -detect_leaks=0 -print_final_stats=1
         -dict="$REPO/fuzz/dict/firmware.dict"
         -artifact_prefix="$T/crashes/" "${EXTRA[@]}" "$T/corpus")
    ;;
  AFL)
    cp -r "$REPO/fuzz/corpus" seeds
    export AFL_SKIP_CPUFREQ=1 AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1 AFL_NO_UI=1 AFL_NO_AFFINITY=1
    CORPDIR=$T/afl/default/queue
    CMD=(timeout -k 10 $((SECS+60)) taskset -c "$CORE" afl-fuzz -i "$T/seeds" -o "$T/afl"
         -x "$REPO/fuzz/dict/firmware.dict" -m none -t 1000 -G 4096 -V "$SECS" -- "$BIN/afl")
    ;;
  *) echo "bad CONFIG $CONFIG" >&2; exit 2;;
esac

START=$(cat start.ts)
START_I=${START%.*}
sample() {
  # one find, one awk: largest file size and file count in the live corpus dir
  local r
  r=$(find "$CORPDIR" -maxdepth 1 -type f -printf '%s\n' 2>/dev/null | awk 'NR==1||$1>m{m=$1} END{print m+0, NR+0}')
  echo "$(( $(date +%s) - START_I )) $r" >> "$T/lens.log"
}
: > lens.log
( while true; do sample; sleep 15; done ) &
SAMP=$!

"${CMD[@]}" > fuzzer.log 2>&1 &
FPID=$!
# After ~5 s log the CPU affinity of the whole fuzzer process tree, once.
(
  sleep 5
  pids=$FPID
  frontier=$FPID
  while [ -n "$frontier" ]; do
    nxt=""
    for p in $frontier; do nxt="$nxt $(pgrep -P "$p" 2>/dev/null | tr '\n' ' ')"; done
    frontier=$(echo $nxt)
    pids="$pids $frontier"
  done
  for p in $pids; do
    [ -d /proc/$p ] && echo "$p $(cat /proc/$p/comm 2>/dev/null): $(taskset -p "$p" 2>&1)"
  done > "$T/taskset.log"
) &
TSK=$!
wait $FPID
RC=$?
kill $SAMP 2>/dev/null; wait $SAMP 2>/dev/null
wait $TSK 2>/dev/null
sample
date +%s.%N > end.ts
echo $RC > exit.status
# libFuzzer fork mode with -ignore_crashes exits with the exit code of the last crashed child
# (77, 134, ...), so for LF the success test is the "fuzzed for N seconds" line, not rc.
# If that line is missing but timeout(1) stopped the run (rc 124/137) after the full SECS of
# wall time, the trial ran its whole budget and also counts as done.
# AFL: 0 = clean end, 124/137 = hard stop by timeout.
ELAPSED_OK=$(awk -v s="$START" -v e="$(cat end.ts)" -v b="$SECS" 'BEGIN{print (e-s >= b-1) ? 1 : 0}')
OK=0
case $CONFIG in
  LF*)
    if grep -q "^INFO: fuzzed for" fuzzer.log; then OK=1
    elif { [ $RC -eq 124 ] || [ $RC -eq 137 ]; } && [ "$ELAPSED_OK" = 1 ]; then OK=1; fi;;
  *)   if [ $RC -eq 0 ] || [ $RC -eq 124 ] || [ $RC -eq 137 ]; then OK=1; fi;;
esac
if [ $OK -eq 1 ]; then
  echo ok > DONE
else
  echo "trial $CONFIG/$TRIAL failed rc=$RC (no DONE marker)" >&2
  exit 1
fi
