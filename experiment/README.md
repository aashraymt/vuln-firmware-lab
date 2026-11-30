# experiment/

Scripts and results for the controlled libFuzzer vs AFL++ comparison. The write-up is
[docs/fuzzer-comparison.md](../docs/fuzzer-comparison.md).

| File | What it does |
|---|---|
| `build.sh` | Builds the matched binaries (clang 17, ASAN+UBSAN, oracle linked in) into `build/exp/bin/` |
| `oracle.c` | Magma-style trigger oracle: records the first input that meets each bug's trigger condition |
| `run_trial.sh` | One trial: `CONFIG TRIAL CORE SECS`. Resumable; failed trials are moved aside |
| `run_all.sh` | 10 LF + 10 AFL trials in pinned pairs, then the LF-len0 and LF-near ablations |
| `run_extra.sh` | LF-noshift ablation |
| `dedup.py` | Full ASAN replay and bucketing of every crash file (slow, used for validation) |
| `classify.c`, `dedup_fast.py` | Fast classification of every crash file plus ASAN confirmation |
| `stats.py` | Fisher, exact Mann-Whitney, A12, Holm; writes `results.md` and `results.json` |
| `results/` | Output of my run: 32 trials of 600 s |

## Related docs

Write-up and method: [docs/fuzzer-comparison.md](../docs/fuzzer-comparison.md). Citations: [docs/references.md](../docs/references.md). Back to the [repository README](../README.md).
