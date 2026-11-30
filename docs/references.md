# References

This page lists the papers, source code and documentation I used for this project, grouped by kind, with a line or two on how each was used.

## Fuzzing evaluation and benchmarks

- George Klees, Andrew Ruef, Benji Cooper, Shiyi Wei, Michael Hicks. "Evaluating Fuzz Testing." ACM CCS 2018, pp. 2123-2138. doi:10.1145/3243734.3243804.
  I used it for the evaluation design in [fuzzer-comparison.md](fuzzer-comparison.md): repeated trials, matched setups, ground-truth bugs instead of crash counts, and statistical tests.
- Ahmad Hazimeh, Adrian Herrera, Mathias Payer. "Magma: A Ground-Truth Fuzzing Benchmark." Proc. ACM Meas. Anal. Comput. Syst. (POMACS) 4(3), Article 49, 2020 (SIGMETRICS 2021). arXiv:2009.01120.
  I used it for the reached/triggered canary idea behind `experiment/oracle.c` and for the triggered-versus-saved distinction.
- Andrea Fioraldi, Dominik Maier, Heiko Eissfeldt, Marc Heuse. "AFL++: Combining Incremental Steps of Fuzzing Research." USENIX WOOT 2020.
  This is the fuzzer under test (AFL++ 4.09c).

## Statistics

- Andrea Arcuri, Lionel Briand. "A Practical Guide for Using Statistical Tests to Assess Randomized Algorithms in Software Engineering." ICSE 2011, pp. 1-10. doi:10.1145/1985793.1985795.
  I used it for Mann-Whitney U plus the A12 effect size when comparing randomized tools.
- Andras Vargha, Harold D. Delaney. "A Critique and Improvement of the CL Common Language Effect Size Statistics of McGraw and Wong." Journal of Educational and Behavioral Statistics 25(2):101-132, 2000. doi:10.3102/10769986025002101.
  This is the source of the A12 statistic.
- H. B. Mann, D. R. Whitney. "On a Test of Whether One of Two Random Variables Is Stochastically Larger than the Other." Annals of Mathematical Statistics 18(1):50-60, 1947.
  This is the rank test, which I computed exactly by enumeration.
- Sture Holm. "A Simple Sequentially Rejective Multiple Test Procedure." Scandinavian Journal of Statistics 6(2):65-70, 1979.
  I used it to correct across the four bugs.

## Software and source read directly

- LLVM compiler-rt libFuzzer source at tag llvmorg-17.0.6: `FuzzerLoop.cpp` (length control, lines 873-874 and 891-902), `FuzzerFork.cpp` (`CreateNewJob`), `FuzzerMutate.cpp`. <https://github.com/llvm/llvm-project/tree/llvmorg-17.0.6/compiler-rt/lib/fuzzer>
  I read it to explain the length cap and why fork mode restarts it in every job.
- libFuzzer documentation. <https://llvm.org/docs/LibFuzzer.html>
- AFL++ v4.09c source: `afl-fuzz-bitmap.c` (crash saving), `afl-fuzz-one.c` (havoc). <https://github.com/AFLplusplus/AFLplusplus/tree/v4.09c>
  I read it to explain why AFL++ saves few crash files and how havoc grows inputs.
- AFL++ documentation. <https://aflplus.plus/docs/>
- Clang AddressSanitizer documentation. <https://clang.llvm.org/docs/AddressSanitizer.html>
- Clang UndefinedBehaviorSanitizer documentation. <https://clang.llvm.org/docs/UndefinedBehaviorSanitizer.html>
  Both sanitizers detect the bugs and produce the traces in `docs/evidence/`.
- MITRE CWE entries for the four bugs, used to classify them:
  - [CWE-121](https://cwe.mitre.org/data/definitions/121.html), stack-based buffer overflow ([BUG 1](bug-01-stack-overflow.md))
  - [CWE-190](https://cwe.mitre.org/data/definitions/190.html), integer overflow or wraparound ([BUG 2](bug-02-integer-heap-overflow.md))
  - [CWE-787](https://cwe.mitre.org/data/definitions/787.html), out-of-bounds write, the heap overflow that follows the wrap ([BUG 2](bug-02-integer-heap-overflow.md))
  - [CWE-193](https://cwe.mitre.org/data/definitions/193.html), off-by-one error ([BUG 3](bug-03-off-by-one.md))
  - [CWE-134](https://cwe.mitre.org/data/definitions/134.html), use of externally-controlled format string ([BUG 4](bug-04-format-string.md))

## Also cited in the docs

- Evo-Fuzz, my earlier Python fuzzer for a web API target. <https://github.com/aashraymt/Evo-Fuzz>
  The docs call this lab its C and memory corruption sequel, and [fuzzing-notes.md](fuzzing-notes.md) proposes the BUG 1 stack overflow as a benchmark for it.

## Related docs

Previous: [reproducing](reproducing.md). Used in [fuzzer-comparison.md](fuzzer-comparison.md) and [fuzzing-notes.md](fuzzing-notes.md).
