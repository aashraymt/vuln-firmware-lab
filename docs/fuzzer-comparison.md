# libFuzzer vs AFL++: a controlled comparison on this target

I ran 32 fuzzing trials of 10 minutes each on one core: 10 libFuzzer, 10 AFL++, and 12
ablation runs. Both fuzzers triggered bugs 2, 3 and 4 in every trial. AFL++ triggered
the 64-byte stack overflow (bug 1) in 10/10 trials, at a median of 2.7 s. libFuzzer
triggered it in 0/10. The ablations trace that miss to one condition in libFuzzer's
length schedule.

This page covers the method, the numbers, and that condition. The raw per-trial data
and the scripts are in `experiment/`.

## The question

In earlier ad hoc runs libFuzzer kept finding bugs 2, 3 and 4 and never bug 1. One run
of each fuzzer cannot tell "slower" from "never", or a real difference from luck. So I
re-ran the comparison the way a fuzzing evaluation should be run (Klees et al.
2018, "Evaluating Fuzz Testing"):

- matched setups,
- repeated trials,
- bugs counted against ground truth instead of "unique crashes",
- a statistical test with an effect size,
- an ablation for any causal claim.

Full citations for the works named on this page are in [references.md](references.md).

## Setup

Both fuzzers (libFuzzer and AFL++, Fioraldi et al. 2020) used the same values for everything I could hold equal:

| Parameter | Both fuzzers |
|---|---|
| Compiler | clang 17.0.6 (afl-clang-fast is built on LLVM 17) |
| Flags | `-g -O1 -fno-omit-frame-pointer` |
| Sanitizers | ASAN + UBSAN, `-fno-sanitize-recover=all` |
| Harness | the repo's `fuzz/harness_libfuzzer.c` and `fuzz/harness_afl.c` |
| Seeds | the 10 files in `fuzz/corpus/`, fresh copy per trial |
| Dictionary | `fuzz/dict/firmware.dict` |
| Max input length | 4096 bytes (`FW_MAX_LINE`) |
| Per-input timeout | 1 s |
| Budget | 600 s per trial, one core pinned with `taskset` |

One libFuzzer trial and one AFL++ trial ran side by side, one per core. The core
assignment swapped every pair. libFuzzer ran in fork mode
(`-fork=1 -ignore_crashes=1`), so a crash does not end the campaign.

Differences that remain, listed so nobody has to find them:

- libFuzzer runs fork mode and AFL++ runs persistent mode.
- libFuzzer has comparison tracing; AFL++ ran edge coverage only, without CmpLog.
- AFL++ builds UBSAN in trap mode; libFuzzer uses the UBSAN runtime. The checks are the same, only the reporting differs.
- AFL++ adds its own `-funroll-loops`.
- libFuzzer has a 2048 MB RSS limit; AFL++ has none.
- AFL++'s times include about 2 s of start-up calibration.

## Counting bugs, not crashes

Raw crash counts are not comparable between these two fuzzers. libFuzzer saved a median
of 19,490 crash files per trial and AFL++ saved 29. libFuzzer keeps every input that
crashes, named by content hash. AFL++ keeps a crash only if it adds a new edge to its
crash bitmap.

That AFL++ rule also hides bugs. A bug 1 input follows edges that earlier crashes
already covered, because the overflow happens inside the ASAN `strcpy` interceptor,
which has no edges of its own. So AFL++ often triggers bug 1 and throws the input away.

To count what each fuzzer actually reached, I added a Magma-style trigger oracle
(Hazimeh et al. 2020; `experiment/oracle.c`):

- It wraps the four handlers at link time (`-Wl,--wrap`) and records the first input
  that meets each bug's exact trigger condition. For example, bug 1 is
  `strlen(arg) >= 64` going into `strcpy(token[64], ...)`.
- It is compiled without coverage instrumentation, so it adds no edges or counters.
  I checked that with `afl-showmap` and libFuzzer's counter count.

I report two metrics:

- **triggered:** the oracle fired.
- **saved:** a crash file that reproduces as that bug under one shared ASAN+UBSAN triage
  binary.

Crash files are bucketed by sanitizer class and first firmware frame. With about
20,000 files per libFuzzer trial, a full ASAN replay would take hours. Instead, an
in-process classifier labels every file, and ASAN confirms the earliest files for each
label plus a random sample. On the smoke runs this gave the same per-bug save times as
the full replay, with 99.98% agreement.

## Results

Ten trials per fuzzer, 600 s each, one core. Times are seconds to first find, with
"not found" censored at 600 s. Mann-Whitney U (Mann and Whitney 1947) is two-sided and exact, by complete
enumeration of every split. A12 (Vargha and Delaney 2000; recommended for randomized
algorithms by Arcuri and Briand 2011) is the probability that an AFL++ trial finds the bug
sooner than a libFuzzer trial. Holm correction (Holm 1979) is applied across the four bugs.

**Triggered**

| Bug | libFuzzer | AFL++ | libFuzzer median [IQR] | AFL++ median [IQR] | Fisher p (Holm) | A12 |
|---|---|---|---|---|---|---|
| 1 stack overflow, `cmd_auth` | 0/10 | 10/10 | >600 | 2.67 [2.53, 3.50] | 4.3e-5 | 1.00 |
| 2 int to heap overflow, `cmd_write` | 10/10 | 10/10 | 0.08 [0.07, 0.10] | 2.06 [2.06, 2.07] | 1.0 | 0.00 |
| 3 off by one, `cmd_cfg` | 10/10 | 10/10 | 6.0 [3.2, 16.0] | 2.4 [2.1, 4.0] | 1.0 | 0.74 |
| 4 format string, `cmd_log` | 10/10 | 10/10 | 0.41 [0.13, 0.92] | 2.14 [2.06, 2.19] | 1.0 | 0.00 |

**Saved (reproducing crash file)**

| Bug | libFuzzer | AFL++ | Fisher p (Holm) |
|---|---|---|---|
| 1 | 0/10 | 6/10 | 0.033 |
| 2 | 10/10 | 10/10 | 1.0 |
| 3 | 10/10 | 10/10 | 1.0 |
| 4 | 10/10 | 3/10 | 0.012 |

How to read the two tables:

- **Bug 1:** the only difference in what each fuzzer reached. Mann-Whitney on the
  censored times also gives exact p = 1.1e-5.
- **Bugs 2 and 4:** libFuzzer is ahead by about two seconds, which is AFL++'s start-up
  calibration. I do not read that as a ranking.
- **Bug 3:** the difference is not significant (Mann-Whitney p about 0.07).
- **Saved metric:** it shows AFL++'s crash deduplication losing real bugs. Bug 1 was
  triggered in 10/10 trials and saved in only 6/10. Bug 4 was triggered in 10/10 and
  saved in 3/10. Some bug 4 triggers are non-crashing conversions like `%x`, so part
  of that gap is expected.

Throughput: AFL++ ran a median of 9.1 million executions per trial and libFuzzer 1.6
million. libFuzzer also started a median of about 20,800 fork jobs per trial, each a
new process.

## The check libFuzzer cannot get past

There is no branch in front of bug 1. `cmd_auth` calls `strcpy(token, arg)` into a
64-byte buffer with no length check. The only requirement is an argument of 64 or more
bytes, a line of 69 bytes. The longest seed is 46 bytes. Going from 46 to 69 bytes earns
no coverage either: the per-byte loop counter in `fw_feed` sits in libFuzzer's 32 to 127
hit-count bucket the whole way.

So what matters is how libFuzzer decides to try longer inputs. With the default
`-len_control=100`, it caps mutation length at the largest corpus input
(`FuzzerLoop.cpp:873-874`, LLVM 17.0.6). It raises the cap only when this condition
holds (`FuzzerLoop.cpp:892-894`):

```c
if (TmpMaxMutationLen < MaxMutationLen &&
    TotalNumberOfRuns - LastCorpusUpdateRun >
        Options.LenControl * Log(TmpMaxMutationLen)) {
```

The cap grows by `Log(cap)` bytes, and only after `100 * Log(cap)` executions with no
new coverage. Going from 46 to 69 bytes takes about 2,600 such executions in a row.

In a single long-running process that is a second or two. In fork mode it never
happens:

- Every job is a fresh child process (`FuzzerFork.cpp`, `CreateNewJob`), and the length
  schedule starts over in each one.
- Jobs on this target are short. Across 209,018 libFuzzer jobs the median job ran 33
  executions, and 99.9% ran fewer than 2,600.
- Every one of them ended in a crash. In 72 to 84% of the job-ending crashes, depending
  on the trial, the cause was an unplanted UBSAN negative shift in `hexdecode`.

The cap therefore never reaches 69 bytes. In every sample of every libFuzzer trial, the
largest input in its corpus was exactly 46 bytes, the longest seed. AFL++'s largest
input was a median of 260 bytes after 15 s and 532 bytes at the end; its havoc stage
inserts blocks with no length schedule.

Three ablations, each with 4 trials of 600 s on one core, test that explanation:

| Configuration | What changed | Bug 1 triggered | Largest corpus input |
|---|---|---|---|
| libFuzzer (baseline) | nothing | 0/10 | 46 B |
| LF-len0 | `-len_control=0`: no length schedule | 4/4, median 0.19 s | 4083 B |
| LF-near | baseline plus an 11th seed of 68 bytes, one byte short of the bug | 0/4 | 68 B |
| LF-noshift | baseline built without the UBSAN shift check | 0/4 | 46 B |

What each one shows:

- **LF-len0:** with the length schedule off, bug 1 falls in under a second. The
  schedule is necessary for the miss.
- **LF-near:** this is the sharpest result. Starting one byte short, libFuzzer needs a
  single cap raise, which is about 600 quiet executions inside one job. It never made
  one in 10 minutes, because 98.7% of its jobs ran fewer than 600 executions.
- **LF-noshift:** removing the most common job-ending crash did not help. The planted
  bugs still end jobs quickly: about 17,000 jobs per trial instead of 20,800. A
  shallow, frequent crash of any kind is enough to keep fork-mode jobs short.

To sum up, on this target libFuzzer's length cap rises only after a run of executions
with no new coverage, and fork mode restarts that count in every job. Here the jobs die
long before the count is reached.

## What this does and does not show

- This is one small target, one build, and 10-minute trials on one core. It says
  nothing general about which fuzzer is stronger.
- With `-len_control=0` libFuzzer finds bug 1 (LF-len0). I did not test non-fork
  mode, which stops at the first crash. The result is about the default
  configuration you reach for when you want a campaign that survives crashes.
- I did not measure the cap directly. "Never reaches 69" is inferred from the job
  lengths, the source code, the corpus sizes and the ablations. 153 of the 209,018
  jobs were long enough that they could in principle have raised it.
- AFL++ ran without CmpLog. With it, AFL++ would get comparison guidance closer to
  libFuzzer's.

## Reproduce

```bash
bash experiment/build.sh                     # matched binaries into build/exp/bin/
bash experiment/run_all.sh 600               # 10+10 trials, then LF-len0 and LF-near
bash experiment/run_extra.sh 600             # LF-noshift
python3 -I experiment/dedup_fast.py          # classify and confirm crashes
python3 -I experiment/stats.py build/exp     # results.md and results.json
```

The full campaign takes about 2 hours 40 minutes on 2 cores. The results from my run
are in `experiment/results/`:

- `trials.csv`: one row per trial,
- `results.md`: the full tables,
- `results.json`.

## Related docs

Previous: [fuzzing notes](fuzzing-notes.md). Next: [hardening](hardening.md). Experiment scripts: [experiment/README.md](../experiment/README.md). Citations: [references.md](references.md).
