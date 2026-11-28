#!/usr/bin/env python3
"""Replay every crash file through the shared triage binary and bucket by
(sanitizer class, first stack frame inside firmware/commands.c or firmware.c).

Usage: python3 -I experiment/dedup.py      (EXP_ROOT env, default build/exp)
Writes $EXP_ROOT/crashes.csv and $EXP_ROOT/trials.csv.

Timing: start.ts is `date +%s.%N`; every event time is a file BIRTH time
(st_birthtime, else `stat -c %.9W`) minus start.ts, because libFuzzer rewrites
crash files (mtime moves later). Events with t_rel > SECS (secs.txt in the trial
dir) count as not found. Two times per bug: trig_Bn (first oracle trigger,
oracle/Bn, i.e. the input was executed) and save_Bn (first saved crash file that
triages to Bn). t_Bn is kept as an alias of save_Bn.

Bug mapping (by first firmware frame function):
  cmd_auth -> B1; cmd_cfg -> B3; cmd_log -> B4;
  cmd_write or hexdecode -> B2 only if the sanitizer class is an ASAN report
  (heap-buffer-overflow). UBSAN reports inside hexdecode (a left shift of a
  negative value on non-hex input, an unplanted bug) are NOT B2 and map to
  "other" with the raw bucket key kept.
"""
import csv, hashlib, json, os, re, subprocess, sys
from concurrent.futures import ThreadPoolExecutor

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXP = os.environ.get("EXP_ROOT", "build/exp")
EXP = EXP if os.path.isabs(EXP) else os.path.join(REPO, EXP)
TRIAGE = os.path.join(REPO, "build/exp/bin/triage")
ENV = dict(os.environ,
           ASAN_OPTIONS="detect_leaks=0:abort_on_error=0:exitcode=99",
           UBSAN_OPTIONS="halt_on_error=1:print_stacktrace=1")
FRAME = re.compile(r"^\s*#\d+ 0x[0-9a-f]+ in (\S+) (\S+?):(\d+)")
ASAN = re.compile(r"ERROR: AddressSanitizer: (\S+)")
UBSAN = re.compile(r"runtime error: (.*)")
FWFILES = ("firmware/commands.c", "firmware/firmware.c")
FUNC2BUG = {"cmd_auth": "B1", "cmd_cfg": "B3", "cmd_log": "B4",
            "cmd_write": "B2", "hexdecode": "B2"}


def triage(path):
    with open(path, "rb") as f:
        data = f.read()
    # B4 (format string with %s) depends on stack garbage and ASLR, so a clean
    # exit is retried up to 3 times before a file is declared norepro.
    for _ in range(3):
        try:
            p = subprocess.run([TRIAGE], input=data, capture_output=True, env=ENV, timeout=5)
        except subprocess.TimeoutExpired:
            return "timeout", "none"
        if p.returncode != 0:
            break
    out = (p.stderr + b"\n" + p.stdout).decode("latin-1")
    if p.returncode == 0:
        return "norepro", ""
    m = ASAN.search(out)
    if m:
        cls = "asan:" + m.group(1)
        tail = out[m.start():]
    else:
        m = UBSAN.search(out)
        if m:
            cls = "ubsan:" + re.sub(r"-?\d+", "N", m.group(1).strip())
            tail = out[m.start():]
        else:
            cls = "unknown:rc%d" % p.returncode
            tail = out
    func = "none"
    for line in tail.splitlines():
        fm = FRAME.match(line)
        if fm and any(x in fm.group(2) for x in FWFILES):
            func = fm.group(1)
            break
    return cls, func


def bug_of(cls, func):
    if cls == "norepro":
        return "norepro"
    b = FUNC2BUG.get(func)
    if b == "B2" and not cls.startswith("asan:"):
        return "other"
    return b or "other"


def birth(path):
    """File creation time as a float. Fails loudly if the filesystem has none."""
    st = os.stat(path)
    b = getattr(st, "st_birthtime", None)
    if not b:
        out = subprocess.run(["stat", "-c", "%.9W", path], capture_output=True, text=True).stdout.strip()
        try:
            b = float(out)
        except ValueError:
            b = 0.0
    if not b or b <= 0:
        sys.exit("no birth time for " + path)
    return b


def crash_files(tdir, config):
    """Crash files only: LF crash-*, AFL crashes/id:*. LF timeout-/oom- and
    AFL hangs/ are counted separately by extra_counts()."""
    out = []
    cdir = os.path.join(tdir, "crashes")
    if config.startswith("LF") and os.path.isdir(cdir):
        out += [os.path.join(cdir, n) for n in sorted(os.listdir(cdir)) if n.startswith("crash-")]
    adir = os.path.join(tdir, "afl/default/crashes")
    if config == "AFL" and os.path.isdir(adir):
        out += [os.path.join(adir, n) for n in sorted(os.listdir(adir)) if n.startswith("id:")]
    return out


def extra_counts(tdir, config):
    t = o = h = 0
    cdir = os.path.join(tdir, "crashes")
    if config.startswith("LF") and os.path.isdir(cdir):
        names = os.listdir(cdir)
        t = sum(n.startswith("timeout-") for n in names)
        o = sum(n.startswith("oom-") for n in names)
    hdir = os.path.join(tdir, "afl/default/hangs")
    if config == "AFL" and os.path.isdir(hdir):
        h = sum(n.startswith("id:") for n in os.listdir(hdir))
    return t, o, h


def exec_stats(tdir, config, start, end):
    """total_execs, execs_per_sec (fuzzer's own clock), execs_per_sec_wall,
    lf_jobs, lf_seed_inputs, source of the exec total."""
    res = dict(total_execs="", execs_per_sec="", execs_per_sec_wall="",
               lf_jobs="", lf_seed_inputs="", execs_source="")
    wall = (end - start) if (end and start) else 0
    if config == "AFL":
        fs = os.path.join(tdir, "afl/default/fuzzer_stats")
        if os.path.exists(fs):
            d = {}
            for ln in open(fs):
                if ":" in ln:
                    k, v = ln.split(":", 1)
                    d[k.strip()] = v.strip()
            res["total_execs"] = d.get("execs_done", "")
            res["execs_per_sec"] = d.get("execs_per_sec", "")
            res["execs_source"] = "afl fuzzer_stats"
    else:
        lg = os.path.join(tdir, "fuzzer.log")
        if os.path.exists(lg):
            txt = open(lg, errors="replace").read()
            last = None
            for m in re.finditer(r"^#(\d+)[: \t].*?time: (\d+)s job: (\d+)", txt, re.M):
                last = m
            fin = re.search(r"^stat::number_of_executed_units:\s*(\d+)", txt, re.M)
            if fin:
                res["total_execs"] = fin.group(1)
                res["execs_source"] = "print_final_stats"
            elif last:
                res["total_execs"] = last.group(1)
                res["execs_source"] = "last #N line"
            if last:
                res["lf_jobs"] = last.group(3)
                if res["total_execs"]:
                    res["execs_per_sec"] = "%.1f" % (int(res["total_execs"]) / max(int(last.group(2)), 1))
            m = re.search(r"INFO: -fork=1: (\d+) seed inputs", txt)
            if m:
                res["lf_seed_inputs"] = m.group(1)
    if res["total_execs"] and wall > 0:
        res["execs_per_sec_wall"] = "%.1f" % (int(res["total_execs"]) / wall)
    return res


def main():
    if not os.path.exists(TRIAGE):
        sys.exit("missing " + TRIAGE)
    tsha = hashlib.sha256(open(TRIAGE, "rb").read()).hexdigest()
    cpath = os.path.join(EXP, "dedup_cache.json")
    cache = {}
    if os.path.exists(cpath):
        c = json.load(open(cpath))
        if c.get("triage") == tsha:
            cache = c["res"]
    runs = os.path.join(EXP, "runs")
    trials = []
    for config in sorted(os.listdir(runs)) if os.path.isdir(runs) else []:
        for t in sorted(os.listdir(os.path.join(runs, config)), key=lambda s: int(s) if s.isdigit() else 0):
            if ".failed." in t:
                continue
            trials.append((config, t, os.path.join(runs, config, t)))
    files = []  # (config, trial, path, tdir)
    for config, t, tdir in trials:
        for p in crash_files(tdir, config):
            files.append((config, t, p, tdir))
    hashes = {}
    for _, _, p, _ in files:
        hashes[p] = hashlib.sha1(open(p, "rb").read()).hexdigest()
    todo = sorted({h: p for p, h in hashes.items() if h not in cache}.items())
    with ThreadPoolExecutor(2) as ex:
        for (h, _), r in zip(todo, ex.map(lambda hp: triage(hp[1]), todo)):
            cache[h] = list(r)
    json.dump({"triage": tsha, "res": cache}, open(cpath, "w"))

    def rd(tdir, name, default=None):
        p = os.path.join(tdir, name)
        return open(p).read().strip() if os.path.exists(p) else default

    rows = []
    for config, t, p, tdir in files:
        cls, func = cache[hashes[p]]
        start = float(rd(tdir, "start.ts"))
        secs = float(rd(tdir, "secs.txt", "inf"))
        st = os.stat(p)
        bt = birth(p)
        trel = bt - start
        bucket = "norepro" if cls == "norepro" else "%s|%s" % (cls, func)
        rows.append(dict(config=config, trial=t, file=os.path.relpath(p, tdir), size=st.st_size,
                         mtime="%.3f" % st.st_mtime, birth="%.3f" % bt, t_rel_s="%.3f" % trel,
                         late="1" if trel > secs else "0",
                         bucket=bucket, bug=bug_of(cls, func)))
    with open(os.path.join(EXP, "crashes.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, ["config", "trial", "file", "size", "mtime", "birth", "t_rel_s",
                               "late", "bucket", "bug"])
        w.writeheader(); w.writerows(rows)

    B = ("B1", "B2", "B3", "B4")
    cols = (["config", "trial", "raw_crash_files", "late_crash_files", "timeout_files", "oom_files",
             "hang_files", "distinct_buckets", "bugs_found"]
            + ["trig_" + b for b in B] + ["save_" + b for b in B] + ["t_" + b for b in B]
            + ["total_execs", "execs_per_sec", "execs_per_sec_wall", "lf_jobs", "lf_seed_inputs",
               "execs_source", "max_len_final", "corpus_final_count", "norepro_files"])
    problems = []
    with open(os.path.join(EXP, "trials.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, cols)
        w.writeheader()
        for config, t, tdir in trials:
            rs = [r for r in rows if r["config"] == config and r["trial"] == t]
            ontime = [r for r in rs if r["late"] == "0"]
            good = [r for r in ontime if r["bug"] != "norepro"]
            bugs = sorted({r["bug"] for r in good if r["bug"] != "other"})
            tc, oc, hc = extra_counts(tdir, config)
            start = float(rd(tdir, "start.ts"))
            secs = float(rd(tdir, "secs.txt", "inf"))
            endv = rd(tdir, "end.ts")
            row = dict(config=config, trial=t, raw_crash_files=len(ontime),
                       late_crash_files=len(rs) - len(ontime), timeout_files=tc, oom_files=oc,
                       hang_files=hc, distinct_buckets=len({r["bucket"] for r in good}),
                       bugs_found=";".join(bugs), norepro_files=len(ontime) - len(good))
            for b in B:
                ts = [float(r["t_rel_s"]) for r in good if r["bug"] == b]
                row["save_" + b] = row["t_" + b] = "%.3f" % min(ts) if ts else ""
                op = os.path.join(tdir, "oracle", b)
                tr = ""
                if os.path.exists(op):
                    v = birth(op) - start
                    tr = "%.3f" % v if v <= secs else ""
                row["trig_" + b] = tr
                if tr and row["save_" + b] and float(tr) > float(row["save_" + b]):
                    problems.append("%s/%s %s: trig %s > save %s" % (config, t, b, tr, row["save_" + b]))
                if row["save_" + b] and not tr:
                    problems.append("%s/%s %s: saved at %s but oracle never triggered" % (
                        config, t, b, row["save_" + b]))
            row.update(exec_stats(tdir, config, start, float(endv) if endv else 0))
            ll = os.path.join(tdir, "lens.log")
            last = open(ll).read().split("\n") if os.path.exists(ll) else []
            last = [x for x in last if x.strip()]
            if last:
                parts = last[-1].split()
                row["max_len_final"], row["corpus_final_count"] = parts[1], parts[2]
            else:
                row["max_len_final"] = row["corpus_final_count"] = ""
            w.writerow(row)
    for p in problems:
        print("SANITY trig<=save violated:", p, file=sys.stderr)
    print("sanity: %d trig/save problems" % len(problems), file=sys.stderr)


main()
