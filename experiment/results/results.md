# Results

Source: build/exp/trials.csv and runs/. SECS per trial from secs.txt: 600 s. Trials per config: AFL=10, LF=10, LF-len0=4, LF-near=4, LF-noshift=4.

## 1. Main comparison, LF vs AFL

Times are seconds to first find, with not-found censored at the trial's SECS. Median and IQR (Q1, Q3) are linearly interpolated; a quantile that depends on a censored value prints as >SECS. 'triggered' is the oracle file (the input was executed); 'saved' is a crash file that reproduces as that bug. MWU is two-sided on the censored times (x=LF, y=AFL). A12 = P(AFL time < LF time) + 0.5 P(tie). Fisher is two-sided on found counts. Holm is over B1..B4 per metric and per test.

### Metric: triggered

| Bug | LF k/n | AFL k/n | LF median [IQR] s | AFL median [IQR] s | MWU p | MWU p Holm | A12 | Fisher p | Fisher p Holm |
|---|---|---|---|---|---|---|---|---|---|
| B1 | 0/10 | 10/10 | >600 [>600, >600] | 2.67 [2.53, 3.50] | 1.1e-05 | 4.3e-05 | 1.00 | 1.1e-05 | 4.3e-05 |
| B2 | 10/10 | 10/10 | 0.081 [0.072, 0.104] | 2.06 [2.06, 2.07] | 1.1e-05 | 4.3e-05 | 0.00 | 1.0000 | 1.0000 |
| B3 | 10/10 | 10/10 | 6.01 [3.15, 16.04] | 2.44 [2.10, 3.98] | 0.0722 | 0.0722 | 0.740 | 1.0000 | 1.0000 |
| B4 | 10/10 | 10/10 | 0.412 [0.134, 0.916] | 2.14 [2.06, 2.19] | 1.1e-05 | 4.3e-05 | 0.00 | 1.0000 | 1.0000 |

MWU method per bug: B1: exact, complete enumeration of 184756 splits; B2: exact, complete enumeration of 184756 splits; B3: exact, complete enumeration of 184756 splits; B4: exact, complete enumeration of 184756 splits

### Metric: saved

| Bug | LF k/n | AFL k/n | LF median [IQR] s | AFL median [IQR] s | MWU p | MWU p Holm | A12 | Fisher p | Fisher p Holm |
|---|---|---|---|---|---|---|---|---|---|
| B1 | 0/10 | 6/10 | >600 [>600, >600] | 4.31 [2.65, >600] | 0.0108 | 0.0325 | 0.800 | 0.0108 | 0.0325 |
| B2 | 10/10 | 10/10 | 0.082 [0.073, 0.104] | 2.06 [2.06, 2.07] | 1.1e-05 | 4.3e-05 | 0.00 | 1.0000 | 1.0000 |
| B3 | 10/10 | 10/10 | 6.01 [3.15, 16.04] | 2.68 [2.10, 4.35] | 0.1011 | 0.1377 | 0.720 | 1.0000 | 1.0000 |
| B4 | 10/10 | 3/10 | 27.92 [12.51, 83.24] | >600 [>600, >600] | 0.0689 | 0.1377 | 0.260 | 0.0031 | 0.0124 |

MWU method per bug: B1: exact, complete enumeration of 184756 splits; B2: exact, complete enumeration of 184756 splits; B3: exact, complete enumeration of 184756 splits; B4: exact, complete enumeration of 184756 splits

## 2. Per-config summary

Raw crash files are on-time crash files only (late files and LF timeout/oom and AFL hangs excluded). execs/s is the fuzzer's own clock.

| Config | Trials | Triggered k/n B1,B2,B3,B4 | Saved k/n B1,B2,B3,B4 | Med bugs trig | Med bugs saved | Med raw crash files (on-time) | Med total execs | Med execs/s | Med lf_jobs | Med max_len_final |
|---|---|---|---|---|---|---|---|---|---|---|
| AFL | 10 | 10/10,10/10,10/10,10/10 | 6/10,10/10,10/10,3/10 | 4.0 | 3.0 | 29 | 9086894 | 15144.7 | NA | 532 |
| LF | 10 | 0/10,10/10,10/10,10/10 | 0/10,10/10,10/10,10/10 | 3.0 | 3.0 | 19490 | 1584090 | 2640.1 | 20784 | 46 |
| LF-len0 | 4 | 4/4,4/4,4/4,4/4 | 4/4,4/4,4/4,4/4 | 4.0 | 4.0 | 14122 | 1326578 | 2210.9 | 14684 | 4083 |
| LF-near | 4 | 0/4,4/4,4/4,4/4 | 0/4,4/4,4/4,4/4 | 3.0 | 3.0 | 19908 | 1716369 | 2860.6 | 20788 | 68 |
| LF-noshift | 4 | 0/4,4/4,4/4,4/4 | 0/4,4/4,4/4,4/4 | 3.0 | 3.0 | 15549 | 2907129 | 4845.2 | 17341 | 46 |

## 3. Stall mechanism evidence

### 3a. Largest corpus input (bytes) over time (lens.log)

Value at the last sample with t <= T; trials that never reached T are skipped (n shown). Cells are median / max over trials.

| Config | t=15s | t=60s | t=300s | t=600s |
|---|---|---|---|---|
| AFL | 260 / 387 (n=10) | 336 / 436 (n=10) | 523 / 977 (n=10) | 532 / 1095 (n=10) |
| LF | 46 / 46 (n=10) | 46 / 46 (n=10) | 46 / 46 (n=10) | 46 / 46 (n=10) |
| LF-len0 | 4049 / 4081 (n=4) | 4083 / 4096 (n=4) | 4083 / 4096 (n=4) | 4083 / 4096 (n=4) |
| LF-near | 68 / 68 (n=4) | 68 / 68 (n=4) | 68 / 68 (n=4) | 68 / 68 (n=4) |
| LF-noshift | 46 / 46 (n=4) | 46 / 46 (n=4) | 46 / 46 (n=4) | 46 / 46 (n=4) |

### 3b. Execs per fork job (LF, LF-near)

Derivation: the libFuzzer fork parent prints one line per finished job, `#N: cov: C ft: F corp: K exec/s: E oom/timeout/crash: a/b/c time: Ts job: J dft_time: D`. #N is the parent's cumulative executed-unit total, so execs in job J = N_J - N_(J-1) (N_0 = 0), used only when job numbers are consecutive and #N does not decrease. The third counter c is cumulative crashes; a +1 on a job means that job's child exited by crash (a crash ends the child early). exec/s in these lines is always 0 and is ignored. Seed-merge execs at start-up are not in #N; job 1 includes seed replay.

Thresholds, from stall_static.md section 3a: libFuzzer raises TmpMaxMutationLen by Log(T) (floor log2) only after more than `len_control * Log(TmpMaxMutationLen)` execs with no new coverage (`TotalNumberOfRuns - LastCorpusUpdateRun > Options.LenControl * Log(TmpMaxMutationLen)`, len_control=100). From T=46 (Log=5): 46->51->56->61->66 are 4 steps of 501 execs, then Log(66)=6 gives 66->72 after 601 execs, so reaching a cap >= 69 needs about 2600 execs with no new coverage. LF-near starts at a 68-byte seed (Log(68)=6), so one raise 68->69 needs about 600 execs. Every new coverage event restarts the wait, and each job is a fresh process, so a job below the threshold cannot have reached the cap it names (an upper bound on what that job could do, not a measured cap).

| Config | Jobs used (skipped) | min | p10 | p25 | median | p75 | p90 | max | frac < 2600 | frac < 600 | frac ended by crash | non-crash jobs: frac < 2600 / < 600 |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| LF | 209018 (0) | 7 | 14 | 19 | 33 | 74 | 169 | 7718 | 99.9% | 98.5% | 100.0% | 90.0% / 80.0% (n=10) |
| LF-near | 82934 (0) | 7 | 15 | 20 | 35 | 74 | 159 | 5157 | 99.9% | 98.7% | 100.0% | 100% / 100% (n=4) |

Fractions are pooled over all jobs of all trials of the config. 2600 is the LF threshold (46 to 69); 600 is the LF-near threshold (68 to 69).

### 3c. B1 in LF-len0 and AFL

arg_len is the size of runs/<config>/<trial>/oracle/B1, which holds the argument string passed to cmd_auth (strlen; B1 needs >= 64). trig is the oracle birth time relative to start; save is the first reproducing crash file.

LF-len0: triggered 4/4; median arg_len 105 bytes; median trigger time 0.188 s.

| trial | arg_len | trig s | save s |
|---|---|---|---|
| 1 | 66 | 0.229 | 0.231 |
| 2 | 142 | 0.632 | 0.632 |
| 3 | 129 | 0.070 | 0.070 |
| 4 | 81 | 0.146 | 0.146 |

AFL: triggered 10/10; median arg_len 66 bytes; median trigger time 2.67 s.

| trial | arg_len | trig s | save s |
|---|---|---|---|
| 1 | 65 | 3.63 | NA |
| 2 | 64 | 2.30 | 2.30 |
| 3 | 65 | 5.45 | 5.45 |
| 4 | 74 | 2.51 | NA |
| 5 | 79 | 3.17 | 3.17 |
| 6 | 69 | 2.04 | 2.05 |
| 7 | 65 | 2.60 | NA |
| 8 | 68 | 2.62 | 2.62 |
| 9 | 70 | 2.73 | 2.73 |
| 10 | 64 | 3.61 | NA |

## 4. Candidate claims

Each sentence is a candidate for the statement of purpose, numbers filled from the data. Wording rules: no 'proves', no 'better', no crash-count ratios, 'found' and 'saved' kept apart, explicit trial count, duration and core count.

- In 10 LF and 10 AFL trials of 10 minutes on one core (LF in fork mode), B1 was triggered (oracle) in LF 0/10 and AFL 10/10 trials; median time to trigger >600 s (LF) and 2.67 s (AFL); Fisher two-sided p=1.1e-05 (Holm over 4 bugs: 4.3e-05); Mann-Whitney p=1.1e-05, A12=1.00 (probability that an AFL trial triggers sooner than an LF trial).
- Counting only saved crash files that reproduce as B1 (a different metric from triggered): LF 0/10, AFL 6/10 trials, Fisher two-sided p=0.0108 (Holm 0.0325).
- For AFL, B1 was triggered in 10/10 trials but a reproducing crash file was saved in 6/10; 'found' and 'saved' must be reported separately.
- Other bugs, same setup: B2 triggered LF 10/10 / AFL 10/10 (median 0.081 s / 2.06 s, Fisher p=1.0000); B3 triggered LF 10/10 / AFL 10/10 (median 6.01 s / 2.44 s, Fisher p=1.0000); B4 triggered LF 10/10 / AFL 10/10 (median 0.412 s / 2.14 s, Fisher p=1.0000). Differences between the median times here are of the order of seconds of start-up and are not interpreted as a ranking.
- Ablations (4, 4 trials each, 10 minutes, one core): LF-len0 4/4 triggered, 4/4 saved (B1); LF-near 0/4 triggered, 0/4 saved (B1); LF with default len_control: 0/10 triggered.
- In LF, 99.9% of 209018 fork jobs executed fewer than 2600 inputs (the approximate number of no-new-coverage executions libFuzzer's len_control needs to raise its length cap from 46 to 69 bytes); median execs per job 33; 100.0% of jobs ended through a crash exit. This is consistent with, and does not by itself establish, the length-cap mechanism.
- In LF-near, 98.7% of 82934 fork jobs executed fewer than 600 inputs (one cap raise, 68 to 69 bytes).
- With -len_control=0, B1 triggers had a median argument length of 105 bytes (oracle file size) at a median of 0.188 s (4/4 trials).
- Caveat to state with every comparison: the two configurations are not matched (TORC is on only in LF, UBSAN is trap mode in AFL and runtime mode in LF, and fork mode restarts the target process per job); results apply to this target, this build and these flags only.
