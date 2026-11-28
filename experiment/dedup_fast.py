#!/usr/bin/env python3
"""dedup_fast.py: same outputs as dedup.py (trials.csv, crashes.csv) without
replaying every crash file through the ASAN triage binary.

Run: python3 -I experiment/dedup_fast.py [--classify-only]
Env: EXP_ROOT (default build/exp, must contain runs/), OUT_DIR (default EXP_ROOT;
     set it to keep dedup.py's files intact), FALLBACK=0 to disable the
     false-negative fallback, CAP (default 30), SAMPLE (default 60).

Method per trial:
 1. build/exp/bin/classify (no sanitizer, one process) labels every crash file
    with its first event: B1 B2 B3, OTHER (UBSAN shift), B4? (tentative),
    "B4?+Bn" (B4? message then a later event), NONE. See classify.c.
 2. Confirm with the real ASAN triage binary, using dedup.py's own triage(),
    bug_of(), birth(), crash_files() etc. (dedup.py is exec'd with its trailing
    main() call removed, so the bucketing code is shared, not copied).
    For each bug Bn the on-time files that could be Bn (label Bn, "B4?+Bn", and
    for B4 also B4?) are replayed in birth order until one is ASAN-confirmed as
    Bn, at most CAP replays. Every replayed file's ASAN bucket is the truth.
 3. save_Bn = birth of the earliest ASAN-confirmed Bn file (relative to start).
 4. A random sample (seed 0) of SAMPLE on-time files per trial is replayed to
    measure classifier vs ASAN agreement.
 5. Fallback (FALLBACK=1): for each Bn, files born BEFORE the confirmed Bn file
    whose raw bytes mention the command word (AUTH/WRITE/CFG/LOG, plus '%' for B4) but whose
    label was not plausible for Bn are replayed too (shares the CAP per bug),
    to catch classifier false negatives.
distinct_buckets = distinct buckets among replayed, non-norepro, on-time files
(a lower bound on dedup.py's value). norepro_files = on-time files labelled NONE.
"""
import csv, hashlib, json, os, random, re, subprocess, sys
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
_src = open(os.path.join(HERE, "dedup.py")).read().rstrip()
assert _src.endswith("\nmain()"), "dedup.py no longer ends with main()"
D = {"__file__": os.path.join(HERE, "dedup.py"), "__name__": "dedup_lib"}
exec(compile(_src[:-len("main()")], D["__file__"], "exec"), D)   # defines, does not run

REPO, EXP, TRIAGE = D["REPO"], D["EXP"], D["TRIAGE"]
CLASSIFY = os.path.join(REPO, "build/exp/bin/classify")
OUT = os.environ.get("OUT_DIR") or EXP
OUT = OUT if os.path.isabs(OUT) else os.path.join(REPO, OUT)
CAP = int(os.environ.get("CAP", "30"))
SAMPLE = int(os.environ.get("SAMPLE", "60"))
FALLBACK = os.environ.get("FALLBACK", "1") != "0"
B = ("B1", "B2", "B3", "B4")
CMDWORD = {"B1": b"AUTH", "B2": b"WRITE", "B3": b"CFG", "B4": b"LOG"}
NICE = ["nice", "-n", "19"]


def build_classify():
    srcs = [os.path.join(REPO, p) for p in ("firmware/firmware.c", "firmware/commands.c", "experiment/classify.c")]
    if os.path.exists(CLASSIFY) and os.path.getmtime(CLASSIFY) >= max(map(os.path.getmtime, srcs)):
        return
    subprocess.run(NICE + ["clang-17", "-O1", "-DFW_NO_MAIN", "-w"] + srcs +
                   ["-Wl,--wrap=cmd_auth,--wrap=cmd_cfg,--wrap=cmd_write,--wrap=cmd_log", "-o", CLASSIFY],
                   check=True, cwd=REPO)


def run_classify(paths):
    if not paths:
        return {}
    p = subprocess.run(NICE + [CLASSIFY], input="\n".join(paths) + "\n", capture_output=True, text=True)
    if p.returncode != 0:
        sys.exit("classify failed rc=%d: %s" % (p.returncode, p.stderr[:300]))
    res = {}
    for ln in p.stdout.split("\n"):
        if ln:
            lab, path = ln.split(" ", 1)
            res[path] = lab
    if len(res) != len(paths):
        sys.exit("classify returned %d of %d" % (len(res), len(paths)))
    return res


def births(paths):
    """Same method as dedup.birth() (st_birthtime, else `stat -c %.9W`), batched."""
    out = {}
    if hasattr(os.stat_result, "st_birthtime"):
        for p in paths:
            out[p] = D["birth"](p)
        return out
    for i in range(0, len(paths), 500):
        chunk = paths[i:i + 500]
        r = subprocess.run(NICE + ["stat", "-c", "%.9W\t%n"] + chunk, capture_output=True, text=True)
        for ln in r.stdout.split("\n"):
            if ln:
                w, n = ln.split("\t", 1)
                out[n] = float(w)
    for p in paths:
        if out.get(p, 0) <= 0:
            sys.exit("no birth time for " + p)
    return out


def plausible(label, bug):
    """Could a file with this classify label be ASAN-bug `bug`?"""
    if label == bug:
        return True
    if label.startswith("B4?"):
        return bug == "B4" or label == "B4?+" + bug
    return False


def agrees(label, truth):
    """truth is dedup.py's bug_of(): B1..B4, other, norepro."""
    if label in B:
        return truth == label
    if label == "OTHER":
        return truth == "other"
    if label == "NONE":
        return truth == "norepro"
    if label == "B4?":
        return truth in ("B4", "norepro")
    if label.startswith("B4?+"):
        return truth in ("B4", label[4:], "norepro")
    return False


def main():
    classify_only = "--classify-only" in sys.argv
    if not os.path.exists(TRIAGE):
        sys.exit("missing " + TRIAGE)
    os.makedirs(OUT, exist_ok=True)
    build_classify()
    tsha = hashlib.sha256(open(TRIAGE, "rb").read()).hexdigest()
    cpath = os.path.join(OUT, "dedup_fast_cache.json")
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

    def rd(tdir, name, default=None):
        p = os.path.join(tdir, name)
        return open(p).read().strip() if os.path.exists(p) else default

    rows, trial_rows, problems = [], [], []
    for config, t, tdir in trials:
        files = D["crash_files"](tdir, config)
        start = float(rd(tdir, "start.ts"))
        secs = float(rd(tdir, "secs.txt", "inf"))
        endv = rd(tdir, "end.ts")
        bt = births(files)
        lab = run_classify(files)
        info = {}
        for p in files:
            trel = bt[p] - start
            info[p] = dict(birth=bt[p], trel=trel, late=trel > secs, label=lab[p], truth=None, bucket="")
        ontime = sorted([p for p in files if not info[p]["late"]], key=lambda p: (info[p]["birth"], p))
        replays = set()
        hashes = {}

        def replay(ps):
            """Replay files not yet replayed in this trial; fills info[p]['truth']."""
            ps = [p for p in ps if info[p]["truth"] is None]
            for p in ps:
                hashes[p] = hashlib.sha1(open(p, "rb").read()).hexdigest()
            todo = sorted({hashes[p]: p for p in ps if hashes[p] not in cache}.items())
            with ThreadPoolExecutor(2) as ex:
                for (h, _), r in zip(todo, ex.map(lambda hp: D["triage"](hp[1]), todo)):
                    cache[h] = list(r)
            for p in ps:
                cls, func = cache[hashes[p]]
                info[p]["truth"] = D["bug_of"](cls, func)
                info[p]["bucket"] = "norepro" if cls == "norepro" else "%s|%s" % (cls, func)
                replays.add(p)

        conf = {}                      # bug -> earliest confirmed file
        if not classify_only:
            for b in B:
                n = 0
                for p in ontime:
                    if not plausible(info[p]["label"], b) or n >= CAP:
                        continue
                    if info[p]["truth"] is None:
                        replay([p]); n += 1
                    if info[p]["truth"] == b:
                        break
            if FALLBACK:
                for b in B:
                    known = [p for p in ontime if info[p]["truth"] == b]
                    cut = info[known[0]]["birth"] if known else float("inf")
                    n = 0
                    for p in ontime:
                        if info[p]["birth"] >= cut or n >= CAP:
                            break
                        if info[p]["truth"] is not None or plausible(info[p]["label"], b):
                            continue
                        raw = open(p, "rb").read()
                        if CMDWORD[b] not in raw or (b == "B4" and b"%" not in raw):
                            continue
                        replay([p]); n += 1
                        if info[p]["truth"] == b:
                            problems.append("%s/%s %s: classifier false negative %s label %s" % (
                                config, t, b, os.path.basename(p), info[p]["label"]))
                            break
            rng = random.Random(0)
            samp = rng.sample(ontime, min(SAMPLE, len(ontime)))
            replay(samp)
            agree = [agrees(info[p]["label"], info[p]["truth"]) for p in samp]
            agr = "%.4f" % (sum(agree) / len(agree)) if agree else ""
            for p in samp:
                if not agrees(info[p]["label"], info[p]["truth"]):
                    problems.append("%s/%s sample disagreement: label %s truth %s %s" % (
                        config, t, info[p]["label"], info[p]["truth"], os.path.basename(p)))
        else:
            agr = ""
        for p in files:
            i = info[p]
            rows.append(dict(config=config, trial=t, file=os.path.relpath(p, tdir), size=os.stat(p).st_size,
                             mtime="%.3f" % os.stat(p).st_mtime, birth="%.3f" % i["birth"],
                             t_rel_s="%.3f" % i["trel"], late="1" if i["late"] else "0",
                             bucket=i["bucket"], bug=i["truth"] or "", predicted=i["label"]))
        good = [p for p in ontime if info[p]["truth"] not in (None, "norepro")]
        bugs = sorted({info[p]["truth"] for p in good if info[p]["truth"] != "other"})
        tc, oc, hc = D["extra_counts"](tdir, config)
        row = dict(config=config, trial=t, raw_crash_files=len(ontime),
                   late_crash_files=len(files) - len(ontime), timeout_files=tc, oom_files=oc,
                   hang_files=hc, distinct_buckets=len({info[p]["bucket"] for p in good}),
                   bugs_found=";".join(bugs),
                   norepro_files=sum(info[p]["label"] == "NONE" for p in ontime))
        for b in B:
            ts = [info[p]["trel"] for p in good if info[p]["truth"] == b]
            row["save_" + b] = row["t_" + b] = "%.3f" % min(ts) if ts else ""
            op = os.path.join(tdir, "oracle", b)
            tr = ""
            if os.path.exists(op):
                v = D["birth"](op) - start
                tr = "%.3f" % v if v <= secs else ""
            row["trig_" + b] = tr
            if tr and row["save_" + b] and float(tr) > float(row["save_" + b]):
                problems.append("%s/%s %s: trig %s > save %s" % (config, t, b, tr, row["save_" + b]))
            if row["save_" + b] and not tr:
                problems.append("%s/%s %s: saved at %s but oracle never triggered" % (
                    config, t, b, row["save_" + b]))
        row.update(D["exec_stats"](tdir, config, start, float(endv) if endv else 0))
        ll = os.path.join(tdir, "lens.log")
        last = [x for x in (open(ll).read().split("\n") if os.path.exists(ll) else []) if x.strip()]
        if last:
            parts = last[-1].split()
            row["max_len_final"], row["corpus_final_count"] = parts[1], parts[2]
        else:
            row["max_len_final"] = row["corpus_final_count"] = ""
        row["agreement_rate"] = agr
        row["replays_done"] = len(replays)
        trial_rows.append(row)
        print("%s/%s: %d files, %d replays, agreement %s" % (config, t, len(files), len(replays), agr),
              file=sys.stderr)
        json.dump({"triage": tsha, "res": cache}, open(cpath, "w"))

    with open(os.path.join(OUT, "crashes.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, ["config", "trial", "file", "size", "mtime", "birth", "t_rel_s",
                               "late", "bucket", "bug", "predicted"])
        w.writeheader(); w.writerows(rows)
    cols = (["config", "trial", "raw_crash_files", "late_crash_files", "timeout_files", "oom_files",
             "hang_files", "distinct_buckets", "bugs_found"]
            + ["trig_" + b for b in B] + ["save_" + b for b in B] + ["t_" + b for b in B]
            + ["total_execs", "execs_per_sec", "execs_per_sec_wall", "lf_jobs", "lf_seed_inputs",
               "execs_source", "max_len_final", "corpus_final_count", "norepro_files",
               "agreement_rate", "replays_done"])
    with open(os.path.join(OUT, "trials.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, cols)
        w.writeheader(); w.writerows(trial_rows)
    for p in problems:
        print("NOTE:", p, file=sys.stderr)
    print("done: %d notes" % len(problems), file=sys.stderr)


main()
