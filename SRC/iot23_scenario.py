"""IoT-23 without the merge: run the whole pipeline on one scenario (34-1 or 36-1).

Run from the folder that holds iot23_lan.csv.gz and the pipeline scripts. Ollama must be running.
Everything goes to a new folder iot23_<scenario>/, so the merged results stay untouched.

Steps: filter flows -> step-2 key summary -> theta* and policy documents (build_policy_iot23.py)
-> LLM extraction of the test and paraphrase documents (step4_extract_ollama.py)
-> distances and calibrated budget from the paraphrase (as in Table II) -> U_t (build_universe.py)
-> traces, evidence and injected changes (step5_traces_iot23.py --devices <device>)
-> monitor (step6_monitor.py) -> one summary line.

Usage:
    python iot23_scenario.py --scenario 34-1
    python iot23_scenario.py --scenario 36-1
"""
import argparse
import csv
import gzip
import json
import os
import subprocess
import sys
from collections import Counter, defaultdict

import pandas as pd

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from step2_extract_iot23 import WINDOW, dst_key, role, service  # noqa: E402

DEVICE = {"34-1": "192.168.1.195", "36-1": "192.168.1.198"}


def run(cmd, cwd):
    print(">", " ".join(cmd), flush=True)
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
    out = {}
    for v in ("v1", "v2"):
        Tv = {k for k, x in T.items() if x <= v}
        Cv = {k for k, x in C.items() if x <= v}
        out[v] = [len(Tv - Cv), len(Cv - Tv)]
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--scenario", required=True, choices=sorted(DEVICE))
    ap.add_argument("--flows", default="iot23_lan.csv.gz")
    ap.add_argument("--model", default="qwen2.5:7b")
    ap.add_argument("--mock-llm", action="store_true", help="testing only: exact extraction, no Ollama")
    args = ap.parse_args()
    sc, dev = args.scenario, DEVICE[args.scenario]
    wd = os.path.abspath("iot23_%s" % sc)
    os.makedirs(os.path.join(wd, "data"), exist_ok=True)
    S = lambda name: os.path.join(HERE, name)  # noqa: E731

    # 1. flows of one scenario and its step-2 key summary
    lo = WINDOW[0]
    keys = defaultdict(lambda: {"benign": Counter(), "malicious": Counter()})
    n, first = 0, True
    with gzip.open(os.path.join(wd, "iot23_lan.csv.gz"), "wt", newline="") as out:
        for ch in pd.read_csv(args.flows, dtype=str, chunksize=1_000_000, na_filter=False):
            ch = ch[ch["scenario"].str.endswith(sc)]
            if not len(ch):
                continue
            ch.to_csv(out, index=False, header=first)
            first = False
            n += len(ch)
            hour = ((pd.to_numeric(ch["ts"]) - lo) // 3600).astype(int).to_numpy()
            key = (ch["orig_h"].map(role) + "|" + ch["resp_h"].map(dst_key) + "|" + ch["proto"] + "|"
                   + pd.Series([service(p, q) for p, q in zip(ch["proto"], ch["resp_p"])], index=ch.index))
            g = pd.DataFrame({"k": key.to_numpy(), "m": ch["label"].eq("Malicious").to_numpy(), "h": hour})
            for (k, m, h), c in g.groupby(["k", "m", "h"]).size().items():
                keys[k]["malicious" if m else "benign"][int(h)] += int(c)
    print("scenario %s: %d flows" % (sc, n), flush=True)
    json.dump({"keys": {k: {"benign_by_hour": dict(v["benign"]), "malicious_by_hour": dict(v["malicious"])}
                        for k, v in keys.items()}},
              open(os.path.join(wd, "data", "step2_summary_iot23.json"), "w"))

    # 2. theta* and the two policy documents
    run([S("build_policy_iot23.py"), "data/step2_summary_iot23.json", dev], wd)

    # 3. LLM extraction (test and held-out paraphrase)
    for doc in ("iot23", "iot23_para"):
        if os.path.exists(os.path.join(wd, "candidate_rules_%s_promptv2.jsonl" % doc)) and not args.mock_llm:
            print("reusing candidate_rules_%s_promptv2.jsonl" % doc, flush=True)
        elif args.mock_llm:
            with open(os.path.join(wd, "candidate_rules_%s_promptv2.jsonl" % doc), "w") as f:
                for r in csv.DictReader(open(os.path.join(wd, "data", "theta_rule_clause_%s.csv" % doc))):
                    f.write(json.dumps({"effect": "permit", "src_role": r["src_role"], "dst": r["dst"],
                                        "proto": r["proto"], "service": r["service"],
                                        "policy_version": r["version"], "clause_id": r["clause_id"]}) + "\n")
        else:
            run([S("step4_extract_ollama.py"), "--clauses", "data/policy_clauses_%s.json" % doc,
                 "--model", args.model, "--profile", "iot23", "--tag", doc], wd)

    # 4. distances; budget from the paraphrase (v2 = full policy)
    d_test = distance(os.path.join(wd, "data", "theta_rule_clause_iot23.csv"),
                      os.path.join(wd, "candidate_rules_iot23_promptv2.jsonl"))
    d_para = distance(os.path.join(wd, "data", "theta_rule_clause_iot23_para.csv"),
                      os.path.join(wd, "candidate_rules_iot23_para_promptv2.jsonl"))
    k_ins, k_del = d_para["v2"]

    # 5. U_t
    uout = run([S("build_universe.py"), "data/policy_clauses_iot23.json", "candidate_rules_iot23_promptv2.jsonl",
                "U_iot23.json", "data/theta_rule_clause_iot23.csv", "iot23"], wd).strip().splitlines()[-1]

    # 6. traces and evidence, 7. monitor
    s5 = json.loads(run([S("step5_traces_iot23.py"), "--flows", "iot23_lan.csv.gz", "--devices", dev],
                        wd).split("===== RESULT =====")[-1])
    run([S("step6_monitor.py"), "--traces", "traces_iot23.csv.gz", "--evidence", "evidence_iot23.json",
         "--universe", "U_iot23.json", "--theta", "data/theta_rule_clause_iot23.csv",
         "--k-ins", str(k_ins), "--k-del", str(k_del), "--tag", "iot23_%s" % sc], wd)
    s6 = json.load(open(os.path.join(wd, "step6_summary_iot23_%s.json" % sc)))
    theta = list(csv.DictReader(open(os.path.join(wd, "data", "theta_star_iot23.csv"))))
    bk = s6["by_kind"]
    pick = lambda k, f: bk.get(k, {}).get(f)  # noqa: E731
    res = {"scenario": sc, "device": dev, "flows": n,
           "theta_rules_v1_v2": [sum(r["version"] == "v1" for r in theta), sum(r["version"] == "v2" for r in theta)],
           "dist_test_v2": d_test["v2"], "dist_para_v2": d_para["v2"], "budget": [k_ins, k_del],
           "universe": uout, "traces": s5["traces"], "traces_by_kind": s5["traces_by_kind"],
           "initial_coverage_pct": s6["initial_coverage_pct"], "validated": s6["validated_rules"],
           "overall": {k: s6["overall"][k] for k in ("verdicts", "false_definite", "attack_traces",
                                                    "attack_recall_pct", "attack_authorized_by_theta_star")},
           "twins_intrusion_pct": {k: round(100 * bk[k]["verdicts"].get("intrusion", 0) / bk[k]["traces"], 2)
                                   for k in ("rogue_onboarding", "unapproved_failover", "identity_replay") if k in bk},
           "approved_authorized_pct": {k: round(100 * bk[k]["verdicts"].get("authorized", 0) / bk[k]["traces"], 2)
                                       for k in ("onboarding", "failover", "rotation") if k in bk},
           "normal_flagged_pct": round(100 * pick("normal", "verdicts").get("intrusion", 0) / pick("normal", "traces"), 3)
           if pick("normal", "traces") else None}
    json.dump(res, open(os.path.join(wd, "iot23_%s_result.json" % sc), "w"), indent=1)
    print("\n===== RESULT =====")
    print(json.dumps(res))


if __name__ == "__main__":
    main()
