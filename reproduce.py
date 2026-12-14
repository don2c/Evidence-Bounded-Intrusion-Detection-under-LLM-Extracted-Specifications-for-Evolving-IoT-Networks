"""Run the full experimental pipeline and write every result file that make_tables.py turns into tables.

    python reproduce.py --unsw DIR --botiot DIR --cicids FILE --iot23 FILE        (everything)
    python reproduce.py --parts mud                                              (MUD experiment only)
    python reproduce.py --parts policy,extraction                                (no raw data needed)

Raw inputs (see DATA.md):
  --unsw    folder with UNSW-NB15_1.csv ... UNSW-NB15_4.csv
  --botiot  folder with the full Bot-IoT CSVs (UNSW_2018_IoT_Botnet_Dataset_<n>.csv)
  --cicids  Thuesday-20-02-2018_TrafficForML_CICFlowMeter.csv (CSE-CIC-IDS2018)
  --iot23   iot_23_datasets_small.tar.gz (IoT-23)
The MUD experiment needs no download: profiles, flow summaries and labels are in data/mud.

LLM outputs: by default (--llm cached) every rule extraction is taken from data/llm, so no LLM is
needed. With --llm ollama the extractions are recomputed with a local Ollama server.

Parts, in order (each one is skipped when its outputs already exist; --force reruns):
  policy      theta* and the policy documents from the rule-key summaries
  extraction  candidate rules, extraction distances, calibrated budgets, rule universes
  traces      trace windows, signed evidence, injected changes          (needs raw data)
  monitor     the monitor at the calibrated and diagnostic budgets        (Tables IV, VI)
  faults      fault injection with ten seeds                             (Table IX)
  baselines   anomaly detectors on the same traces                       (needs raw data)
  hybrid      monitor + detector, detector chosen on validation sessions (Tables X, XI)
  ablation    mined allowlist                                            (Table XII)
  perf        cost of the monitor                                        (Table VIII)
  acquisition evidence-selection strategies                              (Table VII)
  llms        three LLMs                                                 (Table V)
  temporal    temporal guards and evidence order on IoT-23               (Table XIII)
  scenarios   IoT-23 scenarios 34-1 and 36-1 run alone
  mud         MUD profiles as the reference policy                       (Table XIV)
Afterwards run:  python make_tables.py
"""
import argparse
import csv
import glob
import json
import os
import shutil
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(ROOT, "src")
DATA = os.path.join(ROOT, "data")
WORK = os.path.join(ROOT, "work")
RES = os.path.join(ROOT, "results")
LOGS = os.path.join(WORK, "logs")
QWEN = os.path.join(DATA, "llm", "qwen2.5-7b")
PARTS = ["policy", "extraction", "traces", "monitor", "faults", "baselines", "hybrid", "ablation", "perf",
         "acquisition", "llms", "temporal", "scenarios", "mud"]
DATASETS = ["unsw", "botiot", "cicids", "iot23"]
PROFILE = {"unsw": "unsw", "botiot": "botiot", "cicids": "cicids", "iot23": "iot23"}
SAMPLE = {"unsw": 1.0, "botiot": 1.0, "cicids": 0.1, "iot23": 1.0}
FIRST_TEST = {"unsw": 1, "botiot": 3, "cicids": 1, "iot23": 1}
TRACES = {"unsw": "traces_unsw.csv", "botiot": "traces_botiot.csv.gz", "cicids": "traces_cicids.csv.gz",
          "iot23": "traces_iot23.csv.gz"}
MAIN_TAG = {"unsw": "main", "botiot": "botiot_main", "cicids": "cicids_main_cov", "iot23": "iot23_main"}
SEEDS = ",".join(str(i) for i in range(1, 11))
ARGS = None


# ----------------------------------------------------------------- helpers
def log(msg):
    print("[%s] %s" % (time.strftime("%H:%M:%S"), msg), flush=True)


def done(*paths):
    return not ARGS.force and all(os.path.exists(os.path.join(WORK, p)) for p in paths)


def run(script, *args, name=None, cwd=WORK):
    """Run src/<script> in the work folder; output goes to work/logs/<name>.log. Returns stdout."""
    name = name or os.path.splitext(script)[0]
    cmd = [sys.executable, os.path.join(SRC, script)] + [str(a) for a in args]
    log("%s %s" % (script, " ".join(str(a) for a in args)))
    os.makedirs(LOGS, exist_ok=True)
    r = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True)
    with open(os.path.join(LOGS, name + ".log"), "w", encoding="utf-8") as f:
        f.write(r.stdout + "\n--- stderr ---\n" + r.stderr)
    if r.returncode:
        print(r.stdout[-2000:], r.stderr[-2000:])
        raise SystemExit("failed: %s (log: work/logs/%s.log)" % (script, name))
    return r.stdout


def need(arg, flag):
    if not arg:
        raise SystemExit("this part needs %s (see DATA.md)" % flag)
    if not os.path.exists(arg):
        raise SystemExit("not found: %s" % arg)
    return os.path.abspath(arg)


def save(name, obj):
    os.makedirs(RES, exist_ok=True)
    json.dump(obj, open(os.path.join(RES, name), "w"), indent=1)


def load(name, default=None):
    p = os.path.join(RES, name)
    return json.load(open(p)) if os.path.exists(p) else default


def copy_result(src, dst=None):
    p = os.path.join(WORK, src)
    if os.path.exists(p):
        os.makedirs(RES, exist_ok=True)
        shutil.copy(p, os.path.join(RES, dst or os.path.basename(src)))


def distance(theta_csv, cand_jsonl):
    """Version-aware extraction distance [omissions, fabrications]; a rule is (key, earliest version)."""
    T, C = {}, {}
    for r in csv.DictReader(open(theta_csv)):
        k = (r["src_role"], r["dst"], r["proto"], r["service"])
        T[k] = min(T.get(k, r["version"]), r["version"])
    for line in open(cand_jsonl, encoding="utf-8"):
        c = json.loads(line)
        if c.get("effect", "permit") != "permit":
            continue
        k = (c["src_role"], c["dst"], c["proto"], c["service"])
        C[k] = min(C.get(k, c.get("policy_version", "v1")), c.get("policy_version", "v1"))
    Tv, Cv = set(T.items()), set(C.items())
    return [len(Tv - Cv), len(Cv - Tv)], len(Cv)


def setup():
    os.makedirs(os.path.join(WORK, "data"), exist_ok=True)
    for f in glob.glob(os.path.join(DATA, "*")):
        if os.path.isfile(f) and not os.path.exists(os.path.join(WORK, "data", os.path.basename(f))):
            shutil.copy(f, os.path.join(WORK, "data"))


# ----------------------------------------------------------------- parts
def part_policy():
    """theta* and policy documents. The rule-key summaries in data/ are regenerated from raw data when given."""
    if ARGS.unsw and (ARGS.force or not os.path.exists(os.path.join(WORK, "data", "theta_keys_unsw.csv.gz"))):
        run("step3_theta_unsw.py", "--data-dir", need(ARGS.unsw, "--unsw"), "--keys-out", "data/theta_keys_unsw.csv")
        subprocess.run(["gzip", "-f", os.path.join(WORK, "data", "theta_keys_unsw.csv")])
    if ARGS.botiot and ARGS.force:
        run("step2_keys_botiot.py", "--data-dir", need(ARGS.botiot, "--botiot"))
        shutil.move(os.path.join(WORK, "keys_botiot.csv.gz"), os.path.join(WORK, "data", "keys_botiot.csv.gz"))
    if ARGS.cicids and ARGS.force:
        run("step2_keys_cicids.py", "--file", need(ARGS.cicids, "--cicids"))
        shutil.move(os.path.join(WORK, "keys_cicids.csv.gz"), os.path.join(WORK, "data", "keys_cicids.csv.gz"))
    if ARGS.iot23 and (ARGS.force or not os.path.exists(os.path.join(WORK, "iot23_lan.csv.gz"))):
        run("step2_extract_iot23.py", "--archive", need(ARGS.iot23, "--iot23"))
        if os.path.exists(os.path.join(WORK, "step2_summary_iot23.json")):
            shutil.copy(os.path.join(WORK, "step2_summary_iot23.json"), os.path.join(WORK, "data"))
    run("build_theta.py", "data/theta_keys_unsw.csv.gz", name="build_theta_unsw")
    for s in ("build_policy_doc.py", "build_policy_doc_para.py", "build_theta_botiot.py", "build_policy_doc_botiot.py",
              "build_theta_cicids.py", "build_policy_doc_cicids.py", "build_policy_iot23.py"):
        run(s)
    counts = {}
    for ds in DATASETS:
        t = list(csv.DictReader(open(os.path.join(WORK, "data", "theta_star_%s.csv" % ds))))
        counts[ds] = {"rules": len(t), "v1": sum(r["version"] == "v1" for r in t),
                      "v2": sum(r["version"] == "v2" for r in t)}
    save("theta_counts.json", counts)


def candidates(ds, doc):
    """Candidate rules of one document: cached (replayed through the validator) or extracted with Ollama."""
    tag = ds if doc == "test" else ds + "_para"
    out = "candidate_rules_%s_promptv2.jsonl" % tag
    if done(out):
        return out
    clauses = "data/policy_clauses_%s.json" % tag
    if ARGS.llm == "ollama":
        run("step4_extract_ollama.py", "--clauses", clauses, "--model", "qwen2.5:7b", "--profile", PROFILE[ds],
            "--tag", tag, "--timeout", "1200", name="extract_%s" % tag)
        return out
    logf = os.path.join(QWEN, "extraction_log_%s_qwen7b_promptv2.jsonl" % tag)
    cand = os.path.join(QWEN, out)
    if os.path.exists(logf):           # raw LLM output -> deterministic host binding and validator
        run("replay_binding.py", logf, out, clauses, PROFILE[ds], name="replay_%s" % tag)
    elif os.path.exists(cand):
        shutil.copy(cand, os.path.join(WORK, out))
    else:
        raise SystemExit("no cached extraction for %s; use --llm ollama" % tag)
    return out


def part_extraction():
    res = {}
    for ds in DATASETS:
        ct, cp = candidates(ds, "test"), candidates(ds, "para")
        th = os.path.join(WORK, "data", "theta_rule_clause_%s.csv" % ds)
        thp = os.path.join(WORK, "data", "theta_rule_clause_%s_para.csv" % ds)
        (dt, nt), (dp, _) = distance(th, os.path.join(WORK, ct)), distance(thp if os.path.exists(thp) else th,
                                                                           os.path.join(WORK, cp))
        u = run("build_universe.py", "data/policy_clauses_%s.json" % ds, ct, "U_%s.json" % ds,
                "data/theta_rule_clause_%s.csv" % ds, PROFILE[ds], name="universe_%s" % ds).strip().splitlines()[-1]
        res[ds] = {"accepted_rules": nt, "test_dist": dt, "para_dist": dp, "budget": dp,
                   "within_budget": dt[0] <= dp[0] and dt[1] <= dp[1], "universe": u}
    u = run("build_universe.py", "data/policy_clauses_cicids.json", "candidate_rules_cicids_promptv2.jsonl",
            "U_cicids_srcmut.json", "data/theta_rule_clause_cicids.csv", "cicids", "srcmut",
            name="universe_cicids_srcmut").strip().splitlines()[-1]
    res["cicids"]["universe_srcmut"] = u
    # internal-only web policy (same traffic, one clause removed)
    cand = os.path.join(QWEN, "candidate_rules_cicids_internal_promptv2.jsonl")
    if ARGS.llm == "ollama":
        run("step4_extract_ollama.py", "--clauses", "data/policy_clauses_cicids_internal.json", "--model",
            "qwen2.5:7b", "--profile", "cicids", "--tag", "cicids_internal", name="extract_cicids_internal")
    elif not done("candidate_rules_cicids_internal_promptv2.jsonl"):
        shutil.copy(cand, WORK)
    di, _ = distance(os.path.join(WORK, "data", "theta_rule_clause_cicids_internal.csv"),
                     os.path.join(WORK, "candidate_rules_cicids_internal_promptv2.jsonl"))
    run("build_universe.py", "data/policy_clauses_cicids_internal.json", "candidate_rules_cicids_internal_promptv2.jsonl",
        "U_cicids_internal.json", "data/theta_rule_clause_cicids_internal.csv", "cicids", name="universe_cicids_internal")
    res["cicids_internal"] = {"test_dist": di}
    save("extraction.json", res)


def part_traces():
    if ARGS.unsw and not done("traces_unsw.csv"):
        run("step5_traces_unsw.py", "--data-dir", need(ARGS.unsw, "--unsw"))
    if ARGS.botiot and not done("traces_botiot.csv.gz"):
        run("step5_traces_botiot.py", "--data-dir", need(ARGS.botiot, "--botiot"))
    if ARGS.cicids and not done("traces_cicids.csv.gz"):
        run("step5_traces_cicids.py", "--file", need(ARGS.cicids, "--cicids"))
    if (ARGS.iot23 or os.path.exists(os.path.join(WORK, "iot23_lan.csv.gz"))) and not done("traces_iot23.csv.gz"):
        if not os.path.exists(os.path.join(WORK, "iot23_lan.csv.gz")):
            run("step2_extract_iot23.py", "--archive", need(ARGS.iot23, "--iot23"))
        run("step5_traces_iot23.py", "--flows", "iot23_lan.csv.gz")
    for ds in DATASETS:
        copy_result("step5_summary_%s.json" % ds)


def have_traces(ds):
    ok = os.path.exists(os.path.join(WORK, TRACES[ds])) and os.path.exists(os.path.join(WORK, "evidence_%s.json" % ds))
    if not ok:
        log("skipping %s: no traces (run the traces part with the raw data)" % ds)
    return ok


def monitor(ds, tag, universe, k, theta=None):
    if done("step6_summary_%s.json" % tag):
        return
    run("step6_monitor.py", "--traces", TRACES[ds], "--evidence", "evidence_%s.json" % ds, "--universe", universe,
        "--theta", theta or "data/theta_rule_clause_%s.csv" % ds, "--k-ins", k[0], "--k-del", k[1],
        "--sample-normal", SAMPLE[ds], "--test-from-session", FIRST_TEST[ds], "--tag", tag, name="monitor_%s" % tag)
    copy_result("step6_summary_%s.json" % tag)


def part_monitor():
    ex = load("extraction.json")
    if not ex:
        raise SystemExit("run the extraction part first")
    for ds in DATASETS:
        if not have_traces(ds):
            continue
        if ds == "cicids":
            monitor(ds, "cicids_main", "U_cicids.json", ex[ds]["budget"])               # calibrated
            monitor(ds, "cicids_main_cov", "U_cicids.json", ex[ds]["test_dist"])        # post hoc diagnostic
            monitor(ds, "cicids_srcmut", "U_cicids_srcmut.json", ex[ds]["test_dist"])   # with source-role mutation
            monitor(ds, "cicids_internal", "U_cicids_internal.json", ex["cicids_internal"]["test_dist"],
                    theta="data/theta_rule_clause_cicids_internal.csv")
        else:
            monitor(ds, MAIN_TAG[ds], "U_%s.json" % ds, ex[ds]["budget"])


def part_faults():
    ex = load("extraction.json")
    for ds in ("unsw", "botiot"):
        if not have_traces(ds):
            continue
        tag = "" if ds == "unsw" else "botiot"
        runs = "step7_faults_runs%s.csv" % ("_" + tag if tag else "")
        if not done(runs):
            run("step7_faults.py", "--traces", TRACES[ds], "--evidence", "evidence_%s.json" % ds, "--universe",
                "U_%s.json" % ds, "--theta", "data/theta_rule_clause_%s.csv" % ds, "--k-ins", ex[ds]["budget"][0],
                "--seeds", SEEDS, "--tag", tag, name="faults_%s" % ds)
        run("step11_faults_ci.py", "--dataset", ds, "--runs", runs, name="faults_ci_%s" % ds)
        copy_result("step11_faults_ci_%s.json" % ds)


def part_baselines():
    if ARGS.unsw and have_traces("unsw") and not done("baseline_scores_unsw.csv"):
        run("step8_baselines.py", "--data-dir", need(ARGS.unsw, "--unsw"), "--verdicts", "verdicts_main.csv")
    if ARGS.botiot and have_traces("botiot") and not done("baseline_scores_botiot.csv"):
        run("step8_baselines_botiot.py", "--data-dir", need(ARGS.botiot, "--botiot"))
    if ARGS.cicids and have_traces("cicids") and not done("baseline_scores_cicids.csv"):
        run("step8_baselines_cicids.py", "--file", need(ARGS.cicids, "--cicids"))
    if have_traces("iot23") and not done("baseline_scores_iot23.csv"):
        run("step8_baselines_iot23.py", "--flows", "iot23_lan.csv.gz")
    for ds in DATASETS:
        copy_result("step8_summary_%s.json" % ds)


def part_hybrid():
    for ds in DATASETS:
        if os.path.exists(os.path.join(WORK, "baseline_scores_%s.csv" % ds)):
            run("step9_hybrid.py", "--dataset", ds, name="hybrid_%s" % ds)
            copy_result("step9_hybrid_%s.json" % ds)
    if any(os.path.exists(os.path.join(WORK, "baseline_scores_%s.csv" % ds)) for ds in DATASETS):
        run("step13_select.py")
        copy_result("step13_select.json")
    else:
        log("skipping detector selection: no baseline scores (run the baselines part)")


def part_ablation():
    for ds in DATASETS:
        if have_traces(ds) and os.path.exists(os.path.join(WORK, "verdicts_%s.csv" % MAIN_TAG[ds])):
            run("step10_ablation.py", "--dataset", ds, "--traces", TRACES[ds], "--evidence", "evidence_%s.json" % ds,
                "--theta", "data/theta_rule_clause_%s.csv" % ds, "--verdicts", "verdicts_%s.csv" % MAIN_TAG[ds],
                "--first-test-session", FIRST_TEST[ds], "--sample-normal", SAMPLE[ds], name="ablation_%s" % ds)
            copy_result("step10_ablation_%s.json" % ds)


def part_perf():
    ex = load("extraction.json")
    for ds in DATASETS:
        if not have_traces(ds):
            continue
        k = ex[ds]["test_dist"] if ds == "cicids" else ex[ds]["budget"]
        run("step11_perf.py", "--dataset", ds, "--traces", TRACES[ds], "--evidence", "evidence_%s.json" % ds,
            "--universe", "U_%s.json" % ds, "--theta", "data/theta_rule_clause_%s.csv" % ds, "--k-ins", k[0],
            "--k-del", k[1], "--sample-normal", SAMPLE[ds], name="perf_%s" % ds)
        copy_result("step11_perf_%s.json" % ds)


def part_acquisition():
    ex = load("extraction.json")
    for ds in ("unsw", "botiot", "cicids"):
        if not have_traces(ds):
            continue
        u, k = ("U_cicids_srcmut.json", ex[ds]["test_dist"]) if ds == "cicids" else ("U_%s.json" % ds, ex[ds]["budget"])
        run("step14_acquisition.py", "--dataset", ds, "--traces", TRACES[ds], "--evidence", "evidence_%s.json" % ds,
            "--universe", u, "--theta", "data/theta_rule_clause_%s.csv" % ds, "--k-ins", k[0], "--k-del", k[1],
            "--sample-normal", SAMPLE[ds], name="acquisition_%s" % ds)
        copy_result("step14_acquisition_%s.json" % ds)


def part_llms():
    """Table V. Qwen rows reuse the main extraction; other models use cached outputs in data/llm/llm_runs."""
    cached = os.path.join(DATA, "llm", "llm_runs")
    if os.path.isdir(cached):
        for d in os.listdir(cached):
            dst = os.path.join(WORK, "llm_runs", d)
            os.makedirs(dst, exist_ok=True)
            for f in glob.glob(os.path.join(cached, d, "candidate_rules_*.jsonl")):
                if not os.path.exists(os.path.join(dst, os.path.basename(f))):
                    shutil.copy(f, dst)
    for ds in DATASETS:
        if not have_traces(ds):
            continue
        run("step12_llms.py", "--datasets", ds, "--import-run", "qwen2.5:7b@0@7",
            "--test-cands", "candidate_rules_%s_promptv2.jsonl" % ds,
            "--para-cands", "candidate_rules_%s_para_promptv2.jsonl" % ds, name="llms_qwen_%s" % ds)
        for model in ("llama3.1:8b", "gemma2:9b"):
            wd = os.path.join(WORK, "llm_runs", "%s_%s_t0.0_s7" % (ds, model.replace(":", "-")))
            have = all(os.path.exists(os.path.join(wd, "candidate_rules_%s%s_promptv2.jsonl" % (ds, s))) for s in ("", "_para"))
            if not have and ARGS.llm != "ollama":
                log("skipping %s on %s: no cached extraction (use --llm ollama)" % (model, ds))
                continue
            run("step12_llms.py", "--datasets", ds, "--runs", "%s@0@7" % model, name="llms_%s_%s" % (model.split(":")[0], ds))
            if ds == "cicids":                    # footnote of Table V: the same run with source-role mutation
                rel = os.path.relpath(wd, WORK)
                r = json.load(open(os.path.join(wd, "result.json")))
                tag = "llm_cicids_srcmut_%s" % model.split(":")[0]
                run("build_universe.py", "data/policy_clauses_cicids.json", os.path.join(rel, "candidate_rules_cicids_promptv2.jsonl"),
                    os.path.join(rel, "U_cicids_srcmut.json"), "data/theta_rule_clause_cicids.csv", "cicids", "srcmut",
                    name="universe_%s" % tag)
                monitor("cicids", tag, os.path.join(rel, "U_cicids_srcmut.json"), r["budget"])
    out = []
    for p in sorted(glob.glob(os.path.join(WORK, "llm_runs", "*", "result.json"))):
        out.append(json.load(open(p)))
    save("llm_runs.json", out)


def part_temporal():
    if not have_traces("iot23"):
        return
    cached = os.path.join(DATA, "llm", "temporal")
    if os.path.isdir(cached):
        os.makedirs(os.path.join(WORK, "temporal"), exist_ok=True)
        for f in glob.glob(os.path.join(cached, "candidate_rules_*.jsonl")):
            shutil.copy(f, os.path.join(WORK, "temporal"))
    have = os.path.exists(os.path.join(WORK, "temporal", "candidate_rules_iot23t_promptv2.jsonl"))
    if not have and ARGS.llm != "ollama":
        return log("skipping temporal: no cached extraction in data/llm/temporal (use --llm ollama)")
    run("temporal_iot23.py")
    copy_result("temporal/temporal_result.json")


def part_scenarios():
    if not os.path.exists(os.path.join(WORK, "iot23_lan.csv.gz")):
        return log("skipping scenarios: iot23_lan.csv.gz missing (run policy/traces with --iot23)")
    for sc in ("34-1", "36-1"):
        cached = os.path.join(DATA, "llm", "iot23_%s" % sc)
        wd = os.path.join(WORK, "iot23_%s" % sc)
        if os.path.isdir(cached):
            os.makedirs(wd, exist_ok=True)
            for f in glob.glob(os.path.join(cached, "candidate_rules_*.jsonl")):
                shutil.copy(f, wd)
        have = os.path.exists(os.path.join(wd, "candidate_rules_iot23_promptv2.jsonl"))
        if not have and ARGS.llm != "ollama":
            log("skipping scenario %s: no cached extraction (use --llm ollama)" % sc)
            continue
        run("iot23_scenario.py", "--scenario", sc, name="scenario_%s" % sc)
        copy_result("iot23_%s/iot23_%s_result.json" % (sc, sc))


def part_mud():
    wd = os.path.join(WORK, "mud")
    os.makedirs(os.path.join(wd, "mud"), exist_ok=True)
    src = os.path.join(DATA, "mud")
    for d in ("mud_profiles", "mudflows"):
        if not os.path.isdir(os.path.join(wd, d)):
            shutil.copytree(os.path.join(src, d), os.path.join(wd, d))
    shutil.copy(os.path.join(src, "annotations.zip"), wd)
    if ARGS.llm != "ollama":
        for f in glob.glob(os.path.join(src, "llm", "*.jsonl")):
            if not os.path.exists(os.path.join(wd, "mud", os.path.basename(f))):
                shutil.copy(f, os.path.join(wd, "mud"))
    run("mud_run.py", name="mud_repair", cwd=wd)
    run("mud_run.py", "--validator", "strict", name="mud_strict", cwd=wd)
    copy_result("mud/mud/mud_result_qwen2_5_7b.json")
    copy_result("mud/mud/mud_result_qwen2_5_7b_strict.json")


def main():
    global ARGS
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--unsw")
    ap.add_argument("--botiot")
    ap.add_argument("--cicids")
    ap.add_argument("--iot23")
    ap.add_argument("--llm", choices=["cached", "ollama"], default="cached")
    ap.add_argument("--parts", default=",".join(PARTS))
    ap.add_argument("--force", action="store_true")
    ARGS = ap.parse_args()
    setup()
    todo = [p.strip() for p in ARGS.parts.split(",") if p.strip()]
    bad = [p for p in todo if p not in PARTS]
    if bad:
        raise SystemExit("unknown parts: %s (choose from %s)" % (bad, ",".join(PARTS)))
    t0 = time.time()
    for p in PARTS:
        if p in todo:
            log("== %s" % p)
            globals()["part_" + p]()
    log("finished in %.0f min; now run: python make_tables.py" % ((time.time() - t0) / 60))


if __name__ == "__main__":
    main()
