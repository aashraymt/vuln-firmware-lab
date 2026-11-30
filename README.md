# Vuln-Firmware Lab

[![ci](https://github.com/aashraymt/vuln-firmware-lab/actions/workflows/ci.yml/badge.svg)](https://github.com/aashraymt/vuln-firmware-lab/actions/workflows/ci.yml)

Vuln-Firmware Lab is a deliberately vulnerable firmware style target plus the offensive and defensive tooling that breaks it and then fixes it, end to end: plant the bugs, fuzz them out, triage the crashes, weaponize one into a shell, write the fix, and prove the fix holds under the same fuzzing that found the bug. The target is a small C device that speaks a line oriented command protocol over what would be a UART, the same shape as an embedded target. It carries four independent, documented memory safety bugs. The offensive side harnesses it under libFuzzer and AFL++, triages the crashes back to root cause, and turns the stack overflow into a working `ret2shellcode` exploit that pops `/bin/sh`. The defensive side re links the same firmware against a hardened set of handlers and demonstrates that a fresh campaign finds nothing.

> This is a training target. Every bug is intentional and lives behind the `BUG
> N` comments in `firmware/commands.c`. Nothing here is meant to run anywhere
> real. It exists to be fuzzed and debugged on your own machine. See
> [SECURITY.md](SECURITY.md).

This is the C and memory corruption sequel to
[Evo-Fuzz](https://github.com/aashraymt/Evo-Fuzz), my Python, web API target,
first fuzzer: same instinct, generate inputs and find the crash, one abstraction
layer down, in the land of saved return addresses and sanitizer redzones.

## Proof

One command proves the offensive half and one proves the defensive half. Both
runs below are from a clean build on my own machine (Kali on WSL 2):

![make verify 13/13 and make verify-fixed 11/11](docs/evidence/proof_make_verify.png)

The same AFL++ harness, 60 seconds each: the vulnerable handlers give up 24
unique crashes, the hardened handlers give up none.

![AFL++ on the vulnerable build: 24 unique crashes](docs/evidence/proof_afl_vulnerable_24_crashes.png)

![AFL++ on the hardened build: 0 crashes over 60s](docs/evidence/proof_verify_fixed_0_crashes.png)

## The four bugs

| # | Handler     | Class                                   | CWE           | Found by            |
|---|-------------|-----------------------------------------|---------------|---------------------|
| 1 | `cmd_auth`  | Stack buffer overflow (`strcpy`)        | CWE-121       | AFL++, then exploited |
| 2 | `cmd_write` | Integer overflow into heap overflow     | CWE-190, 787  | libFuzzer and AFL++ |
| 3 | `cmd_cfg`   | Off by one NUL write                    | CWE-193       | libFuzzer and AFL++ |
| 4 | `cmd_log`   | Uncontrolled format string              | CWE-134       | libFuzzer and AFL++ |

Each is written up in `docs/` with the root cause at the source and assembly
level, the crashing input, the sanitizer trace, and the fix.

## Experiment: on this target, why libFuzzer in fork mode missed the stack overflow AFL++ found

On this target, libFuzzer in fork mode never triggered BUG 1 while AFL++ triggered it in every trial. I ran a controlled experiment to find out why.

**Question.** In early runs libFuzzer found B2, B3 and B4 but never B1 (the stack overflow), while AFL++ found all four. Was that luck, or can it be explained?

**Setup.** 10 trials of 10 minutes on one core per fuzzer. Compiler, sanitizers, seeds, dictionary and length limit were matched; the remaining differences, such as fork mode vs persistent mode, are listed in the write-up. Bugs were counted with a ground-truth trigger oracle (Magma-style, after Hazimeh et al. 2020), not raw crash files, and the design follows Klees et al. (2018). Citations are in [docs/references.md](docs/references.md).

| Bug | libFuzzer triggered | AFL++ triggered |
|---|---|---|
| B1 stack overflow | 0/10 | 10/10 |
| B2 | 10/10 | 10/10 |
| B3 | 10/10 | 10/10 |
| B4 | 10/10 | 10/10 |

B1 time to trigger (AFL++): median 2.7 s. Fisher exact p = 1.1e-5 uncorrected (Holm-corrected across the four bugs: 4.3e-5; Holm 1979).

### Mechanism (on this target)

- **No coverage signal.** B1 needs an argument of at least 64 bytes, which makes a 69-byte line. The longest seed is 46 bytes, and growing from 46 to 69 bytes earns no new coverage.
- **The length rule.** libFuzzer caps mutation length at its largest corpus input and raises the cap only after a run of executions with no new coverage (`-len_control`, default 100). One raise needs about 500 such executions at 46 bytes; going from 46 to 69 bytes needs about 2,600.
- **Fork mode restarts the count.** Each job is a fresh process, so the count starts over. The median job ran 33 executions before a crash ended it, and 99.9% ran fewer than 2,600.
- **The observation.** libFuzzer's largest corpus input was exactly 46 bytes in every sample of every trial.

### Ablations (4 trials each)

| Configuration | B1 triggered | Reading |
|---|---|---|
| `-len_control=0` | 4/4, median 0.19 s | The length rule is necessary for the miss |
| An added seed one byte short of B1 (68 bytes) | 0/4 | One cap raise needs about 600 quiet executions; 98.7% of jobs were shorter |
| Built without the UBSAN shift check | 0/4 | Removing the most common crash does not help; other bugs still end jobs quickly |

### Triggered versus saved

AFL++ triggered B1 in 10/10 trials but kept a reproducing crash file in only 6/10. It discards crashes that add no new edge, and the overflow happens inside the edge-free ASAN `strcpy` interceptor. For B4 it saved a crash in only 3/10 trials; part of that gap is B4 triggers, such as `%x` conversions, that do not crash. Raw crash-file counts are not a score.

### Isn't this just a flag?

`-len_control` is a documented libFuzzer option, and turning it off finds B1. The point is not the flag. The explanation consistent with the data and the ablations is an interaction: the length rule waits for a quiet run, fork mode restarts that count in every job, and a frequent shallow crash keeps jobs short. This is inferred; non-fork mode was not tested. The second finding is the saved-crash undercount.

### Limits

- One small target, one build, 10-minute trials on one core. Not a general claim about either fuzzer.
- Non-fork mode was not tested; it stops at the first crash.
- The length cap was never measured directly. "Never reaches 69 bytes" is inferred from job lengths, the source code, the corpus sizes and the ablations; 153 of 209,018 jobs were long enough that they could in principle have raised it.
- AFL++ ran without CmpLog.
- It was planned as a multi-day campaign; what ran is 2 h 40 min on 2 cores.

### Reproduce

```bash
bash experiment/build.sh                     # matched binaries into build/exp/bin/
bash experiment/run_all.sh 600               # 10+10 trials, then LF-len0 and LF-near
bash experiment/run_extra.sh 600             # LF-noshift
python3 -I experiment/dedup_fast.py          # classify and confirm crashes
python3 -I experiment/stats.py build/exp     # results.md and results.json
```

Full write-up: [docs/fuzzer-comparison.md](docs/fuzzer-comparison.md). Per-trial data: [experiment/results/](experiment/results/).

## Quick start

```bash
make build            # build every variant (gcc, clang, afl-clang-fast)
make verify           # benign traffic, all 4 bugs, the exploit; ends green
make verify-fixed     # the hardened build is not vulnerable; ends green
```

`make verify` is the one command that proves the offensive half from a clean
build. It ends with `ALL CHECKS PASSED`. `make verify-fixed` proves the
defensive half and ends with `HARDENED BUILD VERIFIED`.

### Fuzz it yourself

```bash
make fuzz-libfuzzer SECS=60      # coverage guided, clang libFuzzer and ASAN
make fuzz-afl        SECS=90     # AFL++ persistent mode and ASAN
make triage                      # bucket the crashes by (class, function)
```

### Pop the shell, and see what NX changes

```bash
make exploit                     # stack smash to execve("/bin/sh"), runs id
make nx-demo                     # NX blocks the shellcode but not RIP control
python3 exploit/exploit.py --interactive   # drop into the popped shell
```

### Requirements

- `clang` with its sanitizer runtime (`libclang-rt-18-dev` on Ubuntu 24.04)
- `gcc`, `gdb`, `binutils`
- `AFL++` (`apt-get install afl++`) for the AFL campaign
- `python3` and `setarch` (from `util-linux`) for the exploit

Full environment and expected output are in `docs/reproducing.md`.

## Repository layout

```
Makefile              build, verify, fuzz, exploit and triage targets
LICENSE               MIT, with an intentionally vulnerable code notice
SECURITY.md           scope and reporting guidance
.gitbook.yaml         publishes docs/ as a GitBook
.github/workflows/
  ci.yml              CI: build and verify on every push
firmware/
  firmware.h          protocol and entry point contract
  firmware.c          parser, dispatch, UART style stdin front end (clean)
  commands.c          the command handlers, one planted bug each
  commands_fixed.c    the same handlers with every bug fixed (the defense)
fuzz/
  harness_libfuzzer.c LLVMFuzzerTestOneInput into fw_feed()
  harness_afl.c       AFL++ persistent mode loop into fw_feed()
  corpus/             seed inputs (valid protocol)
  dict/firmware.dict  token dictionary for the mutators
exploit/
  exploit.py          ret2shellcode for BUG 1 (auto scans the return address)
  nx_demo.py          NX blocks shellcode, RIP control survives
  shellcode.asm       documented execve("/bin/sh"), NUL free
  shellcode.bin       the assembled shellcode bytes
  cyclic.py           De Bruijn pattern helper (offset discovery)
tests/
  repro/              deterministic one per bug reproducers
  verify.sh           the offensive end to end self check
  verify_fixed.sh     the defensive regression check
scripts/
  build_all.sh  run_libfuzzer.sh  run_afl.sh  triage.sh
experiment/
  README.md           what each experiment script does
  build.sh  run_trial.sh  run_all.sh  run_extra.sh   build and run the trials
  oracle.c            ground-truth trigger oracle
  classify.c  dedup.py  dedup_fast.py  stats.py       classify crashes, compute statistics
  results/            per-trial data from my run (trials.csv, results.md, results.json)
docs/
  00-overview.md  threat-model.md  bug-01..04-*.md
  exploit-walkthrough.md  nx-and-rop.md  fuzzing-notes.md
  fuzzer-comparison.md  hardening.md  reproducing.md  references.md
  SUMMARY.md          GitBook table of contents
  evidence/           saved sanitizer traces, fuzzer found reproducers, proof screenshots
build/                generated by make build (not tracked)
```

The six build variants (`fuzz_libfuzzer`, `fuzz_afl`, `target_asan`, `target_exploit`, `target_exploit_nx`, `target_fixed`), with their flags and purposes, are tabulated in [docs/threat-model.md](docs/threat-model.md).

## Documentation

The `docs/` tree is published as a GitBook (`.gitbook.yaml` and
`docs/SUMMARY.md`). Read it in this order:

1. [Overview](docs/00-overview.md): the full narrative.
2. [Threat model](docs/threat-model.md): the attack surface and build variants.
3. [BUG 1](docs/bug-01-stack-overflow.md), [BUG 2](docs/bug-02-integer-heap-overflow.md), [BUG 3](docs/bug-03-off-by-one.md), [BUG 4](docs/bug-04-format-string.md): one page per bug.
4. [Exploit walkthrough](docs/exploit-walkthrough.md): stack smash to `/bin/sh`.
5. [NX and ROP](docs/nx-and-rop.md): what NX stops and the ROP constraint.
6. [Fuzzing notes](docs/fuzzing-notes.md): why AFL++ found the stack overflow that libFuzzer stalled on.
7. [Fuzzer comparison](docs/fuzzer-comparison.md): that result measured over 32 controlled trials.
8. [Hardening](docs/hardening.md): the fix holding under a fresh campaign.
9. [Reproducing](docs/reproducing.md): environment and expected output.
10. [References](docs/references.md): the papers and sources this project used.

Also: [SECURITY.md](SECURITY.md) and [experiment/README.md](experiment/README.md).

## Security and responsible use

This is an intentionally vulnerable training target. Do not deploy it or reuse
its handlers. Scope and reporting guidance are in [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE), with an intentionally vulnerable code notice.
