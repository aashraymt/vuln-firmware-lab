#!/usr/bin/env python3
"""Statistics for the LF (libFuzzer fork) vs AFL++ comparison.

Usage: python3 -I experiment/stats.py <EXP_ROOT>
Reads  <EXP_ROOT>/trials.csv (from dedup.py) and <EXP_ROOT>/runs/<config>/<trial>/
       {secs.txt, lens.log, fuzzer.log, oracle/B1}.
Writes <EXP_ROOT>/results.md (ASCII only) and <EXP_ROOT>/results.json.

Nothing here runs a fuzzer. Everything is computed from files on disk.

Time to find: a bug that was not found in a trial is censored at that trial's
SECS (runs/<config>/<trial>/secs.txt). Two metrics per bug:
  triggered = trig_Bn (oracle file birth time: the input was executed)
  saved     = save_Bn (first saved crash file that triages to Bn)
Median/IQR use linear interpolation between order statistics; if either order
statistic that a quantile interpolates between is a censored value, the
quantile is printed as ">SECS".

Mann-Whitney U: two-sided, x = LF times, y = AFL times, exact p by complete
enumeration of every split of the pooled sample (mid-ranks for ties). A12 = P(AFL time < LF time) + 0.5 P(tie): the probability that
a random AFL trial finds the bug sooner than a random LF trial.
Fisher: two-sided, on found counts. Holm: step-down across B1..B4, separately
per metric and per test. With fewer than 2 trials on either side, tests print
"n too small".

EXECS PER FORK JOB (derivation). In libFuzzer -fork=N mode the parent process
prints one progress line per finished child job:
  #N: cov: C ft: F corp: K exec/s: E oom/timeout/crash: a/b/c time: Ts job: J dft_time: D
Here #N is the parent's running total of executed units: after job J ends, the
parent adds the child's number_of_executed_units to a global counter and prints
it. So the execs done by job J are  N_J - N_(J-1)  (N_0 = 0), valid only when
the job numbers on consecutive lines are consecutive (J = J_prev + 1). A gap in
job numbers, or a #N that goes backwards, makes that delta unattributable; it is
skipped and counted. The text of the child's stderr can be glued in front of a
progress line, so the regex is not anchored to the start of a line. The crash
counter c is cumulative as well; a delta of 1 on a job means the child exited
through a crash (a crash ends the child early, so the job's short exec count is
then due to the crash, not to its time budget). The exec/s field is always 0 in
this log format and is ignored. Seed-merge execs at start-up are not in #N.
The first job also replays its seed subset, so its count includes those.
"""
import csv, json, math, os, re, sys

import numpy as np
from scipy import stats as sps

BUGS = ("B1", "B2", "B3", "B4")
METRICS = (("triggered", "trig_"), ("saved", "save_"))
CAP_LF = 2600     # approx no-new-coverage execs for len_control to raise cap 46 -> 69
CAP_NEAR = 600    # one cap raise 68 -> 69 (Log(68)=6, needs >100*6 execs)
LENS_T = (15, 60, 300, 600)
TOO_SMALL = "n too small"


def num(s):
    try:
        v = float(s)
    except (TypeError, ValueError):
        return None
    return v if math.isfinite(v) else None


def med(vals):
    v = [x for x in vals if x is not None]
    return float(np.median(v)) if v else None


def fnum(v, nd=2):
    if v is None:
        return "NA"
    if abs(v - round(v)) < 1e-9 and abs(v) >= 100:
        return str(int(round(v)))
    if abs(v) < 1 and v != 0:
        return "%.3f" % v
    return ("%." + str(nd) + "f") % v


def pt(p):
    """'p=0.01' or the plain 'n too small' text, for use inside sentences."""
    return fp(p) if p is None or isinstance(p, str) else "p=" + fp(p)


def fp(p):
    if p is None:
        return TOO_SMALL
    if isinstance(p, str):
        return p
    return "%.2g" % p if p < 0.001 else "%.4f" % p


def read(path, default=None):
    try:
        with open(path, errors="replace") as f:
            return f.read().strip()
    except OSError:
        return default


# ---------------------------------------------------------------- loading
def load(exp):
    rows = []
    with open(os.path.join(exp, "trials.csv"), newline="") as f:
        for r in csv.DictReader(f):
            rows.append(r)
    for r in rows:
        r["tdir"] = os.path.join(exp, "runs", r["config"], r["trial"])
        s = num(read(os.path.join(r["tdir"], "secs.txt")))
        r["secs"] = s
    return rows


def group(rows):
    g = {}
    for r in rows:
        g.setdefault(r["config"], []).append(r)
    return g


def times(rows, prefix, bug, default_secs):
    """Censored times and found flags for one config/bug/metric."""
    out, found, cens = [], [], []
    for r in rows:
        secs = r["secs"] if r["secs"] is not None else default_secs
        v = num(r.get(prefix + bug))
        ok = v is not None and v <= secs
        out.append(v if ok else secs)
        found.append(ok)
        cens.append(secs)
    return np.array(out, float), np.array(found, bool), np.array(cens, float)


def quant(sorted_vals, sorted_cens, q):
    """Linear-interpolated quantile; returns (value, censored_flag)."""
    n = len(sorted_vals)
    pos = (n - 1) * q
    lo, hi = int(math.floor(pos)), int(math.ceil(pos))
    w = pos - lo
    cl, ch = sorted_cens[lo], sorted_cens[hi]
    val = sorted_vals[lo] * (1 - w) + sorted_vals[hi] * w
    return float(val), bool(cl or (ch and w > 0))


def summarize_times(t, found, cens):
    if len(t) == 0:
        return None
    is_c = ~found
    order = np.lexsort((is_c, t))
    st, sc = t[order], is_c[order]
    res = {}
    for name, q in (("q1", 0.25), ("median", 0.5), ("q3", 0.75)):
        v, c = quant(st, sc, q)
        res[name] = v
        res[name + "_censored"] = c
    res["censor_at"] = float(np.max(cens))
    return res


def tfmt(res, key):
    if res is None:
        return "NA"
    if res[key + "_censored"]:
        return ">" + ("%g" % res["censor_at"])
    return fnum(res[key])


# ---------------------------------------------------------------- tests
def a12(afl, lf):
    """P(AFL time < LF time) + 0.5 P(tie)."""
    a = np.asarray(afl)[:, None]
    l = np.asarray(lf)[None, :]
    return float(((a < l).sum() + 0.5 * (a == l).sum()) / (a.size * l.size))


def mwu(lf, afl):
    """Two-sided Mann-Whitney U by complete enumeration of all group splits.

    Exact even with ties (mid-ranks); feasible here (10 vs 10 is 184756 splits).
    p = share of splits whose |U - n1*n2/2| is >= the observed one.
    """
    import itertools
    if len(lf) < 2 or len(afl) < 2:
        return None, "n too small"
    both = np.concatenate([lf, afl])
    if np.all(both == both[0]):
        return 1.0, "all values identical (p=1 by definition)"
    n1, n2 = len(lf), len(afl)
    ranks = sps.rankdata(both)
    mid = n1 * n2 / 2.0
    def dev(idx):
        r1 = ranks[list(idx)].sum()
        return abs(r1 - n1 * (n1 + 1) / 2.0 - mid)
    obs = dev(range(n1))
    tot = hit = 0
    for idx in itertools.combinations(range(n1 + n2), n1):
        tot += 1
        if dev(idx) >= obs - 1e-9:
            hit += 1
    return hit / tot, "exact, complete enumeration of %d splits" % tot


def fisher(k1, n1, k2, n2):
    if n1 < 2 or n2 < 2:
        return None
    return float(sps.fisher_exact([[k1, n1 - k1], [k2, n2 - k2]], alternative="two-sided").pvalue)


def holm(ps):
    """ps: list of float|None. Holm step-down over the available values."""
    idx = [i for i, p in enumerate(ps) if p is not None]
    out = [None] * len(ps)
    if len(idx) < len(ps):
        return out  # a missing test makes the family incomplete
    order = sorted(idx, key=lambda i: ps[i])
    m = len(order)
    run = 0.0
    for rank, i in enumerate(order):
        run = max(run, min(1.0, (m - rank) * ps[i]))
        out[i] = run
    return out


# ---------------------------------------------------------------- sections
def main_comparison(g):
    if "LF" not in g or "AFL" not in g:
        return None
    default_secs = 600.0
    out = {}
    for mname, prefix in METRICS:
        per = {}
        mp, fp_ = [], []
        for b in BUGS:
            tl, fl, cl = times(g["LF"], prefix, b, default_secs)
            ta, fa, ca = times(g["AFL"], prefix, b, default_secs)
            p, how = mwu(tl, ta)
            pf = fisher(int(fl.sum()), len(fl), int(fa.sum()), len(fa))
            per[b] = dict(
                LF=dict(k=int(fl.sum()), n=len(fl), **(summarize_times(tl, fl, cl) or {})),
                AFL=dict(k=int(fa.sum()), n=len(fa), **(summarize_times(ta, fa, ca) or {})),
                mwu_p=p, mwu_method=how,
                a12=a12(ta, tl) if len(tl) and len(ta) else None,
                fisher_p=pf)
            mp.append(p)
            fp_.append(pf)
        for b, h1, h2 in zip(BUGS, holm(mp), holm(fp_)):
            per[b]["mwu_p_holm"] = h1
            per[b]["fisher_p_holm"] = h2
        out[mname] = per
    return out


def per_config(g):
    out = {}
    for c, rs in sorted(g.items()):
        d = dict(trials=len(rs))
        for mname, prefix in METRICS:
            d[mname] = {b: dict(k=sum(1 for r in rs if num(r.get(prefix + b)) is not None), n=len(rs))
                        for b in BUGS}
            cnt = [sum(1 for b in BUGS if num(r.get(prefix + b)) is not None) for r in rs]
            d["median_distinct_bugs_" + mname] = med(cnt)
        d["median_raw_crash_files_ontime"] = med([num(r["raw_crash_files"]) for r in rs])
        d["median_total_execs"] = med([num(r["total_execs"]) for r in rs])
        d["median_execs_per_sec"] = med([num(r["execs_per_sec"]) for r in rs])
        d["median_execs_per_sec_wall"] = med([num(r["execs_per_sec_wall"]) for r in rs])
        d["median_lf_jobs"] = med([num(r["lf_jobs"]) for r in rs])
        d["median_max_len_final"] = med([num(r["max_len_final"]) for r in rs])
        out[c] = d
    return out


def parse_lens(path):
    rows = []
    txt = read(path, "")
    for ln in txt.splitlines():
        p = ln.split()
        if len(p) >= 2 and num(p[0]) is not None and num(p[1]) is not None:
            rows.append((float(p[0]), float(p[1])))
    return rows


def lens_section(g):
    out = {}
    for c, rs in sorted(g.items()):
        out[c] = {}
        series = [parse_lens(os.path.join(r["tdir"], "lens.log")) for r in rs]
        for T in LENS_T:
            vals = []
            for s in series:
                if not s or s[-1][0] < T - 2:   # trial never reached T
                    continue
                v = [m for (t, m) in s if t <= T]
                if v:
                    vals.append(v[-1])
            out[c][T] = dict(n=len(vals), median=med(vals), max=max(vals) if vals else None)
    return out


PROG = re.compile(r"#(\d+): cov: .*?oom/timeout/crash: (\d+)/(\d+)/(\d+) time: (\d+)s job: (\d+)")


def parse_jobs(path):
    """Returns (execs_per_job list, crash_ended list (0/1), skipped_count, n_lines)."""
    txt = read(path, "") or ""
    execs, crashed, skipped, lines = [], [], 0, 0
    prev_n, prev_job, prev_c = 0, 0, 0
    for m in PROG.finditer(txt):
        lines += 1
        n, c, job = int(m.group(1)), int(m.group(4)), int(m.group(6))
        if job == prev_job + 1 and n >= prev_n:
            execs.append(n - prev_n)
            crashed.append(1 if c > prev_c else 0)
        else:
            skipped += 1
        prev_n, prev_job, prev_c = n, job, c
    return execs, crashed, skipped, lines


def pct(a, q):
    return float(np.percentile(a, q)) if len(a) else None


def jobs_section(g):
    out = {}
    for c in ("LF", "LF-near"):
        if c not in g:
            continue
        allx, allc, per_trial, skipped, lines = [], [], [], 0, 0
        for r in g[c]:
            x, cr, sk, ln = parse_jobs(os.path.join(r["tdir"], "fuzzer.log"))
            allx += x
            allc += cr
            skipped += sk
            lines += ln
            if x:
                xa = np.array(x)
                per_trial.append((float((xa < CAP_LF).mean()), float((xa < CAP_NEAR).mean())))
        xa, ca = np.array(allx), np.array(allc)
        d = dict(trials=len(g[c]), progress_lines=lines, jobs_used=len(allx), jobs_skipped=skipped)
        if len(xa):
            nc = xa[ca == 0]
            d.update(
                min=float(xa.min()), p10=pct(xa, 10), p25=pct(xa, 25), median=pct(xa, 50),
                p75=pct(xa, 75), p90=pct(xa, 90), max=float(xa.max()),
                frac_below_2600=float((xa < CAP_LF).mean()),
                frac_below_600=float((xa < CAP_NEAR).mean()),
                frac_ended_by_crash=float(ca.mean()),
                noncrash_jobs=int(len(nc)),
                noncrash_frac_below_2600=float((nc < CAP_LF).mean()) if len(nc) else None,
                noncrash_frac_below_600=float((nc < CAP_NEAR).mean()) if len(nc) else None,
                per_trial_frac_below_2600=[a for a, _ in per_trial],
                per_trial_frac_below_600=[b for _, b in per_trial])
        out[c] = d
    return out


def b1_section(g):
    out = {}
    for c in ("LF-len0", "AFL"):
        if c not in g:
            continue
        items = []
        for r in g[c]:
            p = os.path.join(r["tdir"], "oracle", "B1")
            size = os.path.getsize(p) if os.path.exists(p) else None
            items.append(dict(trial=r["trial"], arg_len=size, trig_s=num(r.get("trig_B1")),
                              save_s=num(r.get("save_B1"))))
        got = [i for i in items if i["arg_len"] is not None and i["trig_s"] is not None]
        out[c] = dict(trials=items, k_triggered=len(got), n=len(items),
                      median_arg_len=med([i["arg_len"] for i in got]),
                      median_trig_s=med([i["trig_s"] for i in got]))
    return out


# ---------------------------------------------------------------- claims
def dur(secs):
    if secs is None:
        return "unknown length"
    return "%g minutes" % (secs / 60.0) if secs >= 60 else "%g s" % secs


def claims(g, main, pc, jobs, b1):
    secs = med([r["secs"] for rs in g.values() for r in rs])
    D = dur(secs)
    out = []
    nL = pc.get("LF", {}).get("trials")
    nA = pc.get("AFL", {}).get("trials")
    if main is None:
        return ["No LF and AFL data in this experiment root: no comparison claims."]
    setup = "%s trials of %s on one core (LF in fork mode)" % (
        ("%d LF and %d AFL" % (nL, nA)), D)

    def cell(m, b, side):
        d = main[m][b][side]
        return "%d/%d" % (d["k"], d["n"])

    def tm(m, b, side):
        return tfmt(main[m][b][side], "median")

    def pv(m, b, key="fisher_p"):
        return fp(main[m][b][key])

    # 1. B1 headline
    out.append(
        "In %s, B1 was triggered (oracle) in LF %s and AFL %s trials; median time to trigger "
        "%s s (LF) and %s s (AFL); Fisher two-sided %s (Holm over 4 bugs: %s); Mann-Whitney "
        "%s, A12=%s (probability that an AFL trial triggers sooner than an LF trial)."
        % (setup, cell("triggered", "B1", "LF"), cell("triggered", "B1", "AFL"),
           tm("triggered", "B1", "LF"), tm("triggered", "B1", "AFL"),
           pt(main["triggered"]["B1"]["fisher_p"]), fp(main["triggered"]["B1"]["fisher_p_holm"]),
           pt(main["triggered"]["B1"]["mwu_p"]), fnum(main["triggered"]["B1"]["a12"], 2)))
    out.append(
        "Counting only saved crash files that reproduce as B1 (a different metric from "
        "triggered): LF %s, AFL %s trials, Fisher two-sided %s (Holm %s)."
        % (cell("saved", "B1", "LF"), cell("saved", "B1", "AFL"), pt(main["saved"]["B1"]["fisher_p"]),
           fp(main["saved"]["B1"]["fisher_p_holm"])))
    # trig vs save gap per config
    for c in ("LF", "AFL"):
        if c in pc:
            kt = pc[c]["triggered"]["B1"]["k"]
            ks = pc[c]["saved"]["B1"]["k"]
            if kt != ks:
                out.append(
                    "For %s, B1 was triggered in %d/%d trials but a reproducing crash file was "
                    "saved in %d/%d; 'found' and 'saved' must be reported separately."
                    % (c, kt, pc[c]["trials"], ks, pc[c]["trials"]))
    # 2. B2-B4
    parts = []
    for b in BUGS[1:]:
        parts.append("%s triggered LF %s / AFL %s (median %s s / %s s, Fisher %s)" % (
            b, cell("triggered", b, "LF"), cell("triggered", b, "AFL"),
            tm("triggered", b, "LF"), tm("triggered", b, "AFL"), pt(main["triggered"][b]["fisher_p"])))
    out.append("Other bugs, same setup: " + "; ".join(parts) +
               ". Differences between the median times here are of the order of seconds of "
               "start-up and are not interpreted as a ranking.")
    # 3. ablation
    ab = []
    for c in ("LF-len0", "LF-near"):
        if c in pc:
            ab.append("%s %d/%d triggered, %d/%d saved (B1)" % (
                c, pc[c]["triggered"]["B1"]["k"], pc[c]["trials"],
                pc[c]["saved"]["B1"]["k"], pc[c]["trials"]))
    if ab:
        out.append("Ablations (%s trials each, %s, one core): %s; LF with default len_control: "
                   "%d/%d triggered."
                   % (", ".join(str(pc[c]["trials"]) for c in ("LF-len0", "LF-near") if c in pc),
                      D, "; ".join(ab), pc["LF"]["triggered"]["B1"]["k"], pc["LF"]["trials"])
                   if "LF" in pc else "Ablations: " + "; ".join(ab) + ".")
    # 4. stall evidence
    if "LF" in jobs and "median" in jobs["LF"]:
        j = jobs["LF"]
        out.append(
            "In LF, %.1f%% of %d fork jobs executed fewer than %d inputs (the approximate "
            "number of no-new-coverage executions libFuzzer's len_control needs to raise its "
            "length cap from 46 to 69 bytes); median execs per job %s; %.1f%% of jobs ended "
            "through a crash exit. This is consistent with, and does not by itself establish, "
            "the length-cap mechanism."
            % (100 * j["frac_below_2600"], j["jobs_used"], CAP_LF, fnum(j["median"], 0),
               100 * j["frac_ended_by_crash"]))
    if "LF-near" in jobs and "median" in jobs["LF-near"]:
        j = jobs["LF-near"]
        out.append(
            "In LF-near, %.1f%% of %d fork jobs executed fewer than %d inputs (one cap raise, "
            "68 to 69 bytes)." % (100 * j["frac_below_600"], j["jobs_used"], CAP_NEAR))
    if "LF-len0" in b1 and b1["LF-len0"]["k_triggered"]:
        d = b1["LF-len0"]
        out.append(
            "With -len_control=0, B1 triggers had a median argument length of %s bytes "
            "(oracle file size) at a median of %s s (%d/%d trials)." % (
                fnum(d["median_arg_len"], 0), fnum(d["median_trig_s"]), d["k_triggered"], d["n"]))
    out.append(
        "Caveat to state with every comparison: the two configurations are not matched "
        "(TORC is on only in LF, UBSAN is trap mode in AFL and runtime mode in LF, and fork "
        "mode restarts the target process per job); results apply to this target, this build "
        "and these flags only.")
    return out


# ---------------------------------------------------------------- output
def md_main(main):
    L = []
    for mname, _ in METRICS:
        L.append("### Metric: %s" % mname)
        L.append("")
        L.append("| Bug | LF k/n | AFL k/n | LF median [IQR] s | AFL median [IQR] s | MWU p | "
                 "MWU p Holm | A12 | Fisher p | Fisher p Holm |")
        L.append("|---|---|---|---|---|---|---|---|---|---|")
        for b in BUGS:
            d = main[mname][b]
            def tcell(side):
                x = d[side]
                if "median" not in x:
                    return "NA"
                return "%s [%s, %s]" % (tfmt(x, "median"), tfmt(x, "q1"), tfmt(x, "q3"))
            L.append("| %s | %d/%d | %d/%d | %s | %s | %s | %s | %s | %s | %s |" % (
                b, d["LF"]["k"], d["LF"]["n"], d["AFL"]["k"], d["AFL"]["n"],
                tcell("LF"), tcell("AFL"), fp(d["mwu_p"]), fp(d["mwu_p_holm"]),
                fnum(d["a12"], 2) if d["a12"] is not None else "NA",
                fp(d["fisher_p"]), fp(d["fisher_p_holm"])))
        L.append("")
        L.append("MWU method per bug: " + "; ".join("%s: %s" % (b, main[mname][b]["mwu_method"])
                                                    for b in BUGS))
        L.append("")
    return L


def build_md(exp, main, pc, lens, jobs, b1, cl, g):
    secs = sorted({r["secs"] for rs in g.values() for r in rs if r["secs"] is not None})
    L = ["# Results", "",
         "Source: %s/trials.csv and runs/. SECS per trial from secs.txt: %s s. Trials per config: %s."
         % (exp, ", ".join("%g" % s for s in secs) or "NA",
            ", ".join("%s=%d" % (c, len(rs)) for c, rs in sorted(g.items()))), "",
         "## 1. Main comparison, LF vs AFL", "",
         "Times are seconds to first find, with not-found censored at the trial's SECS. "
         "Median and IQR (Q1, Q3) are linearly interpolated; a quantile that depends on a "
         "censored value prints as >SECS. 'triggered' is the oracle file (the input was "
         "executed); 'saved' is a crash file that reproduces as that bug. MWU is two-sided on "
         "the censored times (x=LF, y=AFL). A12 = P(AFL time < LF time) + 0.5 P(tie). Fisher "
         "is two-sided on found counts. Holm is over B1..B4 per metric and per test.", ""]
    if main is None:
        L += ["LF and/or AFL missing from trials.csv: no comparison.", ""]
    else:
        L += md_main(main)
    L += ["## 2. Per-config summary", ""]
    L.append("Raw crash files are on-time crash files only (late files and LF timeout/oom and "
             "AFL hangs excluded). execs/s is the fuzzer's own clock.")
    L.append("")
    L.append("| Config | Trials | Triggered k/n B1,B2,B3,B4 | Saved k/n B1,B2,B3,B4 | "
             "Med bugs trig | Med bugs saved | Med raw crash files (on-time) | Med total execs | "
             "Med execs/s | Med lf_jobs | Med max_len_final |")
    L.append("|---|---|---|---|---|---|---|---|---|---|---|")
    for c, d in pc.items():
        tk = ",".join("%d/%d" % (d["triggered"][b]["k"], d["triggered"][b]["n"]) for b in BUGS)
        sk = ",".join("%d/%d" % (d["saved"][b]["k"], d["saved"][b]["n"]) for b in BUGS)
        L.append("| %s | %d | %s | %s | %s | %s | %s | %s | %s | %s | %s |" % (
            c, d["trials"], tk, sk, fnum(d["median_distinct_bugs_triggered"], 1),
            fnum(d["median_distinct_bugs_saved"], 1), fnum(d["median_raw_crash_files_ontime"], 0),
            fnum(d["median_total_execs"], 0), fnum(d["median_execs_per_sec"], 1),
            fnum(d["median_lf_jobs"], 0), fnum(d["median_max_len_final"], 0)))
    L += ["", "## 3. Stall mechanism evidence", "",
          "### 3a. Largest corpus input (bytes) over time (lens.log)", "",
          "Value at the last sample with t <= T; trials that never reached T are skipped "
          "(n shown). Cells are median / max over trials.", ""]
    L.append("| Config | " + " | ".join("t=%ds" % T for T in LENS_T) + " |")
    L.append("|---|" + "---|" * len(LENS_T))
    for c, d in lens.items():
        cells = []
        for T in LENS_T:
            x = d[T]
            cells.append("n/a (no trial reached %ds)" % T if not x["n"] else
                         "%s / %s (n=%d)" % (fnum(x["median"], 0), fnum(x["max"], 0), x["n"]))
        L.append("| %s | %s |" % (c, " | ".join(cells)))
    L += ["", "### 3b. Execs per fork job (LF, LF-near)", "",
          "Derivation: the libFuzzer fork parent prints one line per finished job, "
          "`#N: cov: C ft: F corp: K exec/s: E oom/timeout/crash: a/b/c time: Ts job: J "
          "dft_time: D`. #N is the parent's cumulative executed-unit total, so execs in job J = "
          "N_J - N_(J-1) (N_0 = 0), used only when job numbers are consecutive and #N does not "
          "decrease. The third counter c is cumulative crashes; a +1 on a job means that job's "
          "child exited by crash (a crash ends the child early). exec/s in these lines is always "
          "0 and is ignored. Seed-merge execs at start-up are not in #N; job 1 includes seed "
          "replay.", "",
          "Thresholds, from stall_static.md section 3a: libFuzzer raises TmpMaxMutationLen by "
          "Log(T) (floor log2) only after more than `len_control * Log(TmpMaxMutationLen)` execs "
          "with no new coverage (`TotalNumberOfRuns - LastCorpusUpdateRun > "
          "Options.LenControl * Log(TmpMaxMutationLen)`, len_control=100). From T=46 (Log=5): "
          "46->51->56->61->66 are 4 steps of 501 execs, then Log(66)=6 gives 66->72 after 601 "
          "execs, so reaching a cap >= 69 needs about 2600 execs with no new coverage. LF-near "
          "starts at a 68-byte seed (Log(68)=6), so one raise 68->69 needs about 600 execs. "
          "Every new coverage event restarts the wait, and each job is a fresh process, so a job "
          "below the threshold cannot have reached the cap it names (an upper bound on what "
          "that job could do, not a measured cap).", ""]
    L.append("| Config | Jobs used (skipped) | min | p10 | p25 | median | p75 | p90 | max | "
             "frac < 2600 | frac < 600 | frac ended by crash | non-crash jobs: frac < 2600 / < 600 |")
    L.append("|---|---|---|---|---|---|---|---|---|---|---|---|---|")
    for c, d in jobs.items():
        if "median" not in d:
            L.append("| %s | %d (%d) | no parsable job lines |||||||||||" % (
                c, d["jobs_used"], d["jobs_skipped"]))
            continue
        nc = ("%s / %s (n=%d)" % (fnum(100 * d["noncrash_frac_below_2600"], 1) + "%",
                                 fnum(100 * d["noncrash_frac_below_600"], 1) + "%", d["noncrash_jobs"])
              if d["noncrash_jobs"] else "no non-crash jobs")
        L.append("| %s | %d (%d) | %s | %s | %s | %s | %s | %s | %s | %.1f%% | %.1f%% | %.1f%% | %s |" % (
            c, d["jobs_used"], d["jobs_skipped"], fnum(d["min"], 0), fnum(d["p10"], 0),
            fnum(d["p25"], 0), fnum(d["median"], 0), fnum(d["p75"], 0), fnum(d["p90"], 0),
            fnum(d["max"], 0), 100 * d["frac_below_2600"], 100 * d["frac_below_600"],
            100 * d["frac_ended_by_crash"], nc))
    L += ["", "Fractions are pooled over all jobs of all trials of the config. 2600 is the LF "
          "threshold (46 to 69); 600 is the LF-near threshold (68 to 69).", ""]
    L += ["### 3c. B1 in LF-len0 and AFL", "",
          "arg_len is the size of runs/<config>/<trial>/oracle/B1, which holds the argument "
          "string passed to cmd_auth (strlen; B1 needs >= 64). trig is the oracle birth time "
          "relative to start; save is the first reproducing crash file.", ""]
    for c, d in b1.items():
        L.append("%s: triggered %d/%d; median arg_len %s bytes; median trigger time %s s."
                 % (c, d["k_triggered"], d["n"], fnum(d["median_arg_len"], 0),
                    fnum(d["median_trig_s"])))
        L.append("")
        L.append("| trial | arg_len | trig s | save s |")
        L.append("|---|---|---|---|")
        for i in d["trials"]:
            L.append("| %s | %s | %s | %s |" % (i["trial"], "none" if i["arg_len"] is None else i["arg_len"],
                                                 fnum(i["trig_s"]), fnum(i["save_s"])))
        L.append("")
    L += ["## 4. Candidate claims", "",
          "Each sentence is a candidate for the statement of purpose, numbers filled from the "
          "data. Wording rules: no 'proves', no 'better', no crash-count ratios, 'found' and "
          "'saved' kept apart, explicit trial count, duration and core count.", ""]
    for s in cl:
        L.append("- " + s)
    L.append("")
    return "\n".join(L)


def clean(o):
    if isinstance(o, dict):
        return {str(k): clean(v) for k, v in o.items()}
    if isinstance(o, (list, tuple)):
        return [clean(v) for v in o]
    if isinstance(o, (np.floating, float)):
        return None if not math.isfinite(o) else float(o)
    if isinstance(o, (np.integer,)):
        return int(o)
    if isinstance(o, (np.bool_,)):
        return bool(o)
    return o


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: python3 -I experiment/stats.py <EXP_ROOT>")
    exp = os.path.abspath(sys.argv[1])
    rows = load(exp)
    g = group(rows)
    main_r = main_comparison(g)
    pc = per_config(g)
    lens = lens_section(g)
    jobs = jobs_section(g)
    b1 = b1_section(g)
    cl = claims(g, main_r, pc, jobs, b1)
    md = build_md(exp, main_r, pc, lens, jobs, b1, cl, g)
    md = md.replace("\u2014", "-")
    bad = [c for c in md if ord(c) > 127]
    if bad:
        sys.exit("non-ascii in output: %r" % bad[:5])
    with open(os.path.join(exp, "results.md"), "w") as f:
        f.write(md)
    with open(os.path.join(exp, "results.json"), "w") as f:
        json.dump(clean(dict(main=main_r, per_config=pc, lens=lens, jobs=jobs, b1=b1, claims=cl)),
                  f, indent=1)
    print("wrote %s/results.md and results.json" % exp)


main()
