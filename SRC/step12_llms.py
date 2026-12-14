"""Step 12: other LLMs and decoding variance for extraction and budget calibration.

For each dataset and each run (model, temperature, seed) the script:
  1. extracts the test document and the held-out paraphrase (step4_extract_ollama.py, prompt v2),
  2. measures the extraction distance (omissions, fabrications) of both against theta*,
  3. sets the budget from the paraphrase alone, as in Table II,
  4. builds U_t (build_universe.py) and runs the monitor (step6_monitor.py) at that budget.
Each result is appended to llm_runs/results.jsonl. Finished extractions and monitor runs are reused,
so the script can be stopped and restarted.

--summary prints one line per run and the pooled budget per dataset (maximum paraphrase distance
over all runs), with whether each test document falls inside it.

Usage (Ollama running; pull the models first):
    ollama pull llama3.1:8b
    ollama pull gemma2:9b
    python step12_llms.py --datasets iot23,botiot,unsw,cicids --runs llama3.1:8b@0@7,gemma2:9b@0@7
    python step12_llms.py --datasets iot23,botiot --runs qwen2.5:7b@0.8@1,qwen2.5:7b@0.8@2,qwen2.5:7b@0.8@3
    python step12_llms.py --summary
A run is model@temperature@seed.
"""
import argparse
import csv
import json
import os
import subprocess
import sys
from collections import defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = "llm_runs"
DS = {
    "unsw": dict(traces="traces_unsw.csv", evidence="evidence_unsw.json", sample=1.0),
    "botiot": dict(traces="traces_botiot.csv.gz", evidence="evidence_botiot.json", sample=1.0),
    "cicids": dict(traces="traces_cicids.csv.gz", evidence="evidence_cicids.json", sample=0.1),
    "iot23": dict(traces="traces_iot23.csv.gz", evidence="evidence_iot23.json", sample=1.0),
}
TWINS = ("rogue_onboarding", "unapproved_failover", "identity_replay")
APPROVED = ("onboarding", "failover", "rotation")


SKIP = ("llm_runs", "iot23_34-1", "iot23_36-1")


class Missing(Exception):
    pass


def find(name):
    for p in (name, os.path.join("data", name)):
        if os.path.exists(p):
            return os.path.abspath(p)
    hits = []
    for root, dirs, files in os.walk("."):
        dirs[:] = [d for d in dirs if d not in SKIP and not d.startswith(".")]
        if name in files:
            hits.append(os.path.join(root, name))
    if hits:
        p = os.path.abspath(min(hits, key=len))
        print("using", p, flush=True)
        return p
    raise Missing(name)


def run(cmd, cwd):
    print(">", " ".join(os.path.basename(c) if i == 0 else c for i, c in enumerate(cmd)), flush=True)
    r = subprocess.run([sys.executable] + cmd, cwd=cwd, capture_output=True, text=True)
    if r.returncode:
        print(r.stdout[-3000:], r.stderr[-3000:])
        raise SystemExit("failed: %s" % cmd[0])
    return r.stdout


def distance(theta_csv, cand_jsonl):
    T, C = {}, {}
    for r in csv.DictReader(open(theta_csv)):
        k = (r["src_role"], r["dst"], r["proto"], r["service"])
        T[k] = min(T.get(k, r["version"]), r["version"])
    for line in open(cand_jsonl, encoding="utf-8"):
        c = json.loads(line)
        if c.get("effect", "permit") != "permit":
            continue
        k = (c["src_role"], c["dst"], c["proto"], c["service"])
        C[k] = min(C.get(k, c["policy_version"]), c["policy_version"])
    # A rule is (key, earliest version), as in U_t. A rule placed in the wrong version is a
    # mutation: one deletion plus one insertion, as the per-type budget counts it.
    Tv, Cv = set(T.items()), set(C.items())
    return [len(Tv - Cv), len(Cv - Tv)], len(Cv)


def para_theta(ds):
    """The paraphrase states the same theta*; only clause ids differ, and distances use rules only."""
    try:
        return find("theta_rule_clause_%s_para.csv" % ds)
    except Missing:
        return find("theta_rule_clause_%s.csv" % ds)


def slug(model, temp, seed):
    return "%s_t%s_s%s" % (model.replace(":", "-").replace("/", "-"), temp, seed)


def one(ds, model, temp, seed, mock):
    cfg = DS[ds]
    wd = os.path.abspath(os.path.join(OUT, "%s_%s" % (ds, slug(model, temp, seed))))
    os.makedirs(wd, exist_ok=True)
    res_path = os.path.join(wd, "result.json")
    old = json.load(open(res_path)) if os.path.exists(res_path) else None
    S = lambda n: os.path.join(HERE, n)  # noqa: E731
    docs = {"test": (find("policy_clauses_%s.json" % ds), find("theta_rule_clause_%s.csv" % ds), ds),
            "para": (find("policy_clauses_%s_para.json" % ds), para_theta(ds), ds + "_para")}
    dist, nrules = {}, {}
    for name, (clauses, theta, tag) in docs.items():
        cand = os.path.join(wd, "candidate_rules_%s_promptv2.jsonl" % tag)
        if not os.path.exists(cand):
            if mock:
                with open(cand, "w") as f:
                    for r in csv.DictReader(open(theta)):
                        f.write(json.dumps({"effect": "permit", "src_role": r["src_role"], "dst": r["dst"],
                                            "proto": r["proto"], "service": r["service"],
                                            "policy_version": r["version"], "clause_id": r["clause_id"]}) + "\n")
            else:
                run([S("step4_extract_ollama.py"), "--clauses", clauses, "--model", model, "--profile", ds,
                     "--temperature", str(temp), "--seed", str(seed), "--tag", tag, "--timeout", "1200"], wd)
        dist[name], nrules[name] = distance(theta, cand)
    k_ins, k_del = dist["para"]
    if old and old["budget"] == [k_ins, k_del]:            # monitor already run at this budget
        old.update(test_dist=dist["test"], para_dist=dist["para"],
                   within_budget=dist["test"][0] <= k_ins and dist["test"][1] <= k_del)
        json.dump(old, open(res_path, "w"), indent=1)
        print("reused:", wd, flush=True)
        return old
    uline = run([S("build_universe.py"), docs["test"][0], "candidate_rules_%s_promptv2.jsonl" % ds,
                 "U_%s.json" % ds, docs["test"][1], ds], wd).strip().splitlines()[-1]
    cov = uline.split("theta*_in_U=")[1].split()[0]
    tag = "llm_%s" % ds
    run([S("step6_monitor.py"), "--traces", find(cfg["traces"]), "--evidence", find(cfg["evidence"]),
         "--universe", "U_%s.json" % ds, "--theta", docs["test"][1], "--k-ins", str(k_ins), "--k-del", str(k_del),
         "--sample-normal", str(cfg["sample"]), "--tag", tag], wd)
    s6 = json.load(open(os.path.join(wd, "step6_summary_%s.json" % tag)))
    ov, bk = s6["overall"], s6["by_kind"]

    def pct(kinds, verdict):
        n = sum(bk[k]["traces"] for k in kinds if k in bk)
        return round(100 * sum(bk[k]["verdicts"].get(verdict, 0) for k in kinds if k in bk) / n, 2) if n else None

    res = {"dataset": ds, "model": model, "temperature": temp, "seed": seed,
           "test_rules": nrules["test"], "test_dist": dist["test"], "para_dist": dist["para"],
           "budget": [k_ins, k_del], "within_budget": dist["test"][0] <= k_ins and dist["test"][1] <= k_del,
           "theta_in_U": cov, "initial_coverage_pct": s6["initial_coverage_pct"],
           "validated": s6["validated_rules"], "verdicts": ov["verdicts"], "false_definite": ov["false_definite"],
           "fdv_pct": ov["fdv_pct"], "attack_recall_pct": ov["attack_recall_pct"],
           "twins_detected_pct": pct(TWINS, "intrusion"), "approved_authorized_pct": pct(APPROVED, "authorized")}
    json.dump(res, open(res_path, "w"), indent=1)
    with open(os.path.join(OUT, "results.jsonl"), "a") as f:
        f.write(json.dumps(res) + "\n")
    if os.path.exists(os.path.join(wd, "verdicts_%s.csv" % tag)):
        os.remove(os.path.join(wd, "verdicts_%s.csv" % tag))          # large; the summary keeps the numbers
    print("RESULT", json.dumps(res), flush=True)
    return res


def summary():
    rows = {}
    if not os.path.isdir(OUT):
        return print("no results yet")
    for d in sorted(os.listdir(OUT)):
        p = os.path.join(OUT, d, "result.json")
        if os.path.exists(p):
            r = json.load(open(p))
            rows[(r["dataset"], r["model"], r["temperature"], r["seed"])] = r
    pooled = defaultdict(lambda: [0, 0])
    for r in rows.values():
        p = pooled[r["dataset"]]
        p[0], p[1] = max(p[0], r["para_dist"][0]), max(p[1], r["para_dist"][1])
    print("\n===== RESULT =====")
    for (ds, m, t, s), r in sorted(rows.items()):
        kp = pooled[ds]
        print(json.dumps({"ds": ds, "run": "%s@%s@%s" % (m, t, s), "rules": r["test_rules"], "test": r["test_dist"],
                          "para": r["para_dist"], "k": r["budget"], "in_k": r["within_budget"],
                          "in_pooled": r["test_dist"][0] <= kp[0] and r["test_dist"][1] <= kp[1],
                          "U": r["theta_in_U"], "cov0": r["initial_coverage_pct"], "val": r["validated"],
                          "fdv": r["false_definite"], "inconsistent": r["verdicts"].get("inconsistent", 0),
                          "twins": r["twins_detected_pct"], "approved": r["approved_authorized_pct"],
                          "recall": r["attack_recall_pct"]}))
    print("pooled budget per dataset:", json.dumps(dict(pooled)))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--datasets", default="iot23,botiot,unsw,cicids")
    ap.add_argument("--runs", default="llama3.1:8b@0@7,gemma2:9b@0@7")
    ap.add_argument("--summary", action="store_true")
    ap.add_argument("--mock-llm", action="store_true", help="testing only: exact extraction, no Ollama")
    ap.add_argument("--import-run", help="score existing extractions as run model@temp@seed (no LLM call)")
    ap.add_argument("--test-cands", help="with --import-run: candidate file of the test document")
    ap.add_argument("--para-cands", help="with --import-run: candidate file of the paraphrase")
    args = ap.parse_args()
    if args.summary:
        return summary()
    if args.import_run:
        import shutil
        model, temp, seed = args.import_run.rsplit("@", 2)
        ds = args.datasets
        wd = os.path.join(OUT, "%s_%s" % (ds, slug(model, float(temp), int(seed))))
        os.makedirs(wd, exist_ok=True)
        shutil.copy(args.test_cands, os.path.join(wd, "candidate_rules_%s_promptv2.jsonl" % ds))
        shutil.copy(args.para_cands, os.path.join(wd, "candidate_rules_%s_para_promptv2.jsonl" % ds))
        one(ds, model, float(temp), int(seed), False)
        return summary()
    os.makedirs(OUT, exist_ok=True)
    for spec in args.runs.split(","):
        model, temp, seed = spec.rsplit("@", 2)
        for ds in args.datasets.split(","):
            try:
                one(ds, model, float(temp), int(seed), args.mock_llm)
            except Missing as e:
                print("SKIPPED %s for %s: file %s not found under this folder" % (ds, spec, e), flush=True)
    summary()


if __name__ == "__main__":
    main()
