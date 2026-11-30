# Fuzzing notes: libFuzzer versus AFL++, and why it matters here

This page is the short narrative of what libFuzzer and AFL++ each found on this target and why; the controlled measurement behind it is in [fuzzer-comparison.md](fuzzer-comparison.md).

Both fuzzers drive the same entry point, `fw_feed()`, through thin harnesses
(`fuzz/harness_libfuzzer.c`, `fuzz/harness_afl.c`). Same code under test, same
seeds, same dictionary. So the difference in what they found is about the search
strategy, not the target.

## What each campaign found

Measured over 10 trials per fuzzer of 10 minutes on one core, with matched compiler,
sanitizers, seeds, dictionary and length limit. Full method and statistics are in
[fuzzer-comparison.md](fuzzer-comparison.md). The design follows the
recommendations of Klees et al. (2018): repeated trials, matched setups and
ground-truth bugs, with a Magma-style trigger oracle after Hazimeh et al.
(2020). Full citations are in [references.md](references.md).

| Bug | libFuzzer triggered | AFL++ triggered |
|-----|-----------|-------|
| 1, stack overflow, `cmd_auth`      | 0/10  | 10/10, median 2.7 s |
| 2, integer into heap, `cmd_write`  | 10/10 | 10/10 |
| 3, off by one, `cmd_cfg`           | 10/10 | 10/10 |
| 4, format string, `cmd_log`        | 10/10 | 10/10 |
| bonus, UBSAN negative shift, `hexdecode` | every trial | every trial |

Raw crash files are not a fair score. libFuzzer saved a median of 19,490 per trial,
because it keeps every crashing input. AFL++ saved 29, because it keeps a crash only
when it adds a new edge to its crash bitmap. That rule also made AFL++ discard real
bugs: it triggered bug 1 in 10/10 trials but saved a reproducing file in only 6/10.

## Why libFuzzer stalled on the stack overflow

Reaching `cmd_auth` needs just `AUTH x`, and growing the argument from 46 bytes (the
longest seed) to the 64 that overflow `token[64]` adds no new coverage. That makes the
length schedule the deciding factor. libFuzzer's `-len_control` raises its mutation
length cap only after about `100 * log2(cap)` executions with no new coverage.

In `-fork` mode every job is a fresh process that starts the schedule over. On this
target a job lasts a median of 33 executions before a crash ends it, so the cap never
gets from 46 to 69 bytes. libFuzzer's largest corpus input stayed at exactly 46 bytes
in every trial.

The ablations confirm it:

- With `-len_control=0`, libFuzzer triggers bug 1 in 4/4 trials, in under a second.
- With a seed one byte short of the bug, it still fails 4/4 trials. One cap raise needs
  about 600 quiet executions, and 98.7% of its jobs are shorter than that.

`-max_len` is not the limiter; it was already 4096. Details and source citations are
in [fuzzer-comparison.md](fuzzer-comparison.md).

## Why AFL++ found it

AFL++'s havoc and splice stages mutate length aggressively and independently of
coverage: inserting repeated bytes, splicing two queue entries, extending blocks.
Its largest queue entry was a median of 260 bytes after 15 s, and it tripped the
overflow at a median of 2.7 s.
Different search strategy, different reachable bug set.

## The lesson, and the Evo-Fuzz tie in

No single fuzzer is complete. Coverage guidance is powerful for branch structured
logic and weak for size structured bugs. Blind length mutation is the opposite.
Running both over the same harness is not redundancy, it is coverage of each
other's blind spots.

This is the natural next experiment for Evo-Fuzz, my earlier Python fuzzer. Its
evolutionary input generation is a third strategy, and the interesting question
is whether a fitness function that rewards input length and buffer pressure, not
just coverage, closes the exact gap that stalled libFuzzer on BUG 1. The stack
overflow here is a concrete, reproducible benchmark for that question.

## Reproduce

```bash
make fuzz-libfuzzer SECS=120 JOBS=6   # watch it find bugs 2, 3, 4
make triage                           # bucket the crashes
make fuzz-afl SECS=120                # watch it additionally find bug 1
# classify AFL crashes:
for c in build/afl_out/default/crashes/id:*; do ./build/target_asan < "$c"; done
```

The same harness over the hardened handlers finds nothing in the same budget.
That contrast, two dozen crashes versus 0, is the subject of [hardening.md](hardening.md).

## Related docs

Previous: [NX and ROP](nx-and-rop.md). Next: [fuzzer comparison](fuzzer-comparison.md). Also [BUG 1](bug-01-stack-overflow.md), [hardening](hardening.md) and [references](references.md).
