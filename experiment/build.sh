#!/bin/bash
# Build matched experiment binaries into build/exp/bin/. Run from anywhere.
set -eu
cd "$(dirname "$0")/.."
OUT=build/exp/bin
mkdir -p "$OUT"
FW="firmware/firmware.c firmware/commands.c"
COMMON="-g -fno-omit-frame-pointer"

# Bug oracle: plain -O1, no sanitizer, no coverage instrumentation.
clang-17 -O1 -c experiment/oracle.c -o $OUT/oracle.o
WRAP="-Wl,--wrap=cmd_auth,--wrap=cmd_cfg,--wrap=cmd_write,--wrap=cmd_log"

LFF="$COMMON -O1 -DFW_NO_MAIN -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=all"
clang-17 $LFF $FW fuzz/harness_libfuzzer.c $OUT/oracle.o $WRAP -o $OUT/lf
# Ablation only: same as lf but without the UBSAN shift check (unplanted hexdecode bug).
clang-17 $LFF -fno-sanitize=shift $FW fuzz/harness_libfuzzer.c $OUT/oracle.o $WRAP -o $OUT/lf_noshift
AFLF="$COMMON -O1 -DFW_NO_MAIN -fno-sanitize-recover=all"
AFL_USE_ASAN=1 AFL_USE_UBSAN=1 afl-clang-fast $AFLF $FW fuzz/harness_afl.c $OUT/oracle.o $WRAP -o $OUT/afl

# Verification-only builds without the oracle (edge/counter-count comparison).
clang-17 $LFF $FW fuzz/harness_libfuzzer.c -o $OUT/lf_nooracle
AFL_USE_ASAN=1 AFL_USE_UBSAN=1 afl-clang-fast $AFLF $FW fuzz/harness_afl.c -o $OUT/afl_nooracle

clang-17 $COMMON -O0 -fsanitize=address,undefined -fno-sanitize-recover=all \
    $FW -o $OUT/triage
# Triage build with the oracle, used only for checking trigger conditions.
clang-17 $COMMON -O0 -fsanitize=address,undefined -fno-sanitize-recover=all \
    $FW $OUT/oracle.o $WRAP -o $OUT/triage_oracle

clang-17 -g -O0 -fprofile-instr-generate -fcoverage-mapping $FW -o $OUT/cov

{
  echo "built: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "clang-17: $(clang-17 --version | head -1)"
  echo "afl-clang-fast: $(afl-clang-fast --version 2>&1 | head -1)"
  echo "afl-clang-fast llvm: $(afl-clang-fast --version 2>&1 | grep -i 'llvm\|clang' | tr '\n' ' ')"
  echo "afl-fuzz: $(afl-fuzz -h 2>&1 | grep -o 'afl-fuzz++[0-9a-z.]*' | head -1)"
  echo "llvm-profdata/llvm-cov: use -17 (same toolchain as cov build)"
  echo "lf flags:      clang-17 $LFF  + oracle.o $WRAP"
  echo "afl flags:     AFL_USE_ASAN=1 AFL_USE_UBSAN=1 afl-clang-fast $AFLF + oracle.o $WRAP"
  echo "oracle flags:  clang-17 -O1 -c experiment/oracle.c (no sanitizer, no coverage)"
  echo "triage_oracle: triage flags + oracle.o $WRAP (checking only)"
  echo "triage flags:  clang-17 $COMMON -O0 -fsanitize=address,undefined -fno-sanitize-recover=all"
  echo "cov flags:     clang-17 -g -O0 -fprofile-instr-generate -fcoverage-mapping"
} > $OUT/BUILDINFO.txt
cat $OUT/BUILDINFO.txt
