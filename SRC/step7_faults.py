"""Step 7 (RQ1 + RQ5): controlled LLM extraction faults on UNSW-NB15.

Starting from the real extraction (U_unsw.json, R-hat = entries with in_R_hat), each fault set
injects, in equal parts:
  fabrication : a plausible rule that is in no version of theta*, added to R-hat
  mutation    : an R-hat rule whose service is replaced by a wrong token (the original rule
                leaves R-hat but stays in U_t)
  omission    : an R-hat rule removed from R-hat (it stays in U_t as optional)
at rates 5%, 10% and 20% of |R-hat|, with 3 seeds each.

Configurations per fault set:
  B3        direct enforcement of the faulty R-hat
  calibrated  our monitor with the held-out budget k = (94, 0, 0), which does not cover the faults
  covering    our monitor with k_ins = 94 + omissions + mutations, k_del = fabrications + mutations
  open_world  our monitor with no bound (Theta_ow)

Usage (same folder as step6_monitor.py and the Step 5/6 files):
    python step7_faults.py
Outputs: step7_faults_runs.csv (one row per run), step7_faults_summary.json
"""
import argparse
import csv
import json
import random
import statistics
import time
from collections import defaultdict

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import step6_monitor as M  # noqa: E402

FAB_SRC = ["client", "external"]
FAB_DST = ["149.171.126.%d" % i for i in range(20)]
FAB_PROTO = ["tcp", "udp"]


def make_faults(universe, tstar, rate, seed):
    rng = random.Random(seed)
    U = [dict(u) for u in universe]
    rhat_idx = [i for i, u in enumerate(U) if u["in_R_hat"]]
    n = max(1, round(rate * len(rhat_idx)))
    n_fab = n // 3
    n_mut = n // 3
    n_om = n - n_fab - n_mut
    services = sorted({k[3] for k in tstar})
    existing = {(u["src_role"], u["dst"], u["proto"], u["service"], u["version"]) for u in U}

    picked = rng.sample(rhat_idx, n_mut + n_om)
    mut_idx, om_idx = picked[:n_mut], picked[n_mut:]
    for i in om_idx:
        U[i]["in_R_hat"] = False
    added = []
    for i in mut_idx:
        u = U[i]
        u["in_R_hat"] = False
        for _ in range(200):
            s = rng.choice(services)
            key = (u["src_role"], u["dst"], u["proto"], s)
            if s != u["service"] and key not in tstar and key + (u["version"],) not in existing:
                added.append({"src_role": key[0], "dst": key[1], "proto": key[2], "service": s,
                              "version": u["version"], "in_R_hat": True, "fault": "mutation"})
                existing.add(key + (u["version"],))
                break
    fabs = 0
    while fabs < n_fab:
        key = (rng.choice(FAB_SRC), rng.choice(FAB_DST), rng.choice(FAB_PROTO), rng.choice(services))
        ver = "v1" if rng.random() < 0.7 else "v2"
        if key in tstar or key + (ver,) in existing:
            continue
        added.append({"src_role": key[0], "dst": key[1], "proto": key[2], "service": key[3],
                      "version": ver, "in_R_hat": True, "fault": "fabrication"})
        existing.add(key + (ver,))
        fabs += 1
    return U + added, {"fabrications": n_fab, "mutations": len(mut_idx), "omissions": n_om}


def row(rate, seed, cfg, faults, out, secs):
    o = out["overall"]
    init = out["initial_verdicts"]
    return {"rate": rate, "seed": seed, "config": cfg, **faults,
            "initial_authorized": init.get("authorized", 0), "initial_intrusion": init.get("intrusion", 0),
            "initial_unidentifiable": init.get("unidentifiable", 0),
            "initial_inconsistent": init.get("inconsistent", 0),
            "initial_coverage_pct": out["initial_coverage_pct"],
            "validated_rules": out["validated_rules"],
            "final_coverage_pct": o["coverage_pct"], "false_definite": o["false_definite"],
            "fdv_pct": o["fdv_pct"], "final_inconsistent": o["verdicts"].get("inconsistent", 0),
            "final_unidentifiable": o["verdicts"].get("unidentifiable", 0),
            "attack_recall_pct": o["attack_recall_pct"], "seconds": round(secs, 1)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--traces", default="traces_unsw.csv")
    ap.add_argument("--evidence", default="evidence_unsw.json")
    ap.add_argument("--universe", default="U_unsw.json")
    ap.add_argument("--theta", default="theta_rule_clause_unsw.csv")
    ap.add_argument("--rates", default="0.05,0.10,0.20")
    ap.add_argument("--seeds", default="1,2,3")
    ap.add_argument("--validation-budget", type=int, default=300)
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--k-ins", type=int, default=94, help="held-out insertion budget (UNSW 94, Bot-IoT 21)")
    ap.add_argument("--tag", default="", help="suffix for output files, e.g. botiot")
    args = ap.parse_args()

    universe = json.load(open(args.universe))
    ev, bad = M.load_evidence(args.evidence)
    world = M.World(ev)
    tstar = M.load_tstar(args.theta)
    traces = M.load_traces(args.traces, world, args.limit)
    print("traces loaded:", len(traces), flush=True)

    rows = []
    for rate in [float(x) for x in args.rates.split(",")]:
        for seed in [int(x) for x in args.seeds.split(",")]:
            U, faults = make_faults(universe, tstar, rate, seed)
            nf, nm, no = faults["fabrications"], faults["mutations"], faults["omissions"]
            configs = [
                ("B3_direct", dict(direct=True)),
                ("calibrated_%d_0_0" % args.k_ins, dict(k_ins=args.k_ins, k_del=0)),
                ("covering", dict(k_ins=args.k_ins + no + nm, k_del=nf + nm)),
                ("open_world", dict(k_ins=10 ** 6, k_del=10 ** 6)),
            ]
            for name, kw in configs:
                t0 = time.time()
                out = M.run_config(traces, U, tstar, backend="dpll", validation_budget=args.validation_budget,
                                   verbose=False, detail=False, **kw)
                rows.append(row(rate, seed, name, faults, out, time.time() - t0))
                r = rows[-1]
                print("rate=%.2f seed=%d %-18s FDV=%-6d cov0=%6.2f%% cov=%6.2f%% validated=%-4d inconsistent=%-6d recall=%.2f%% (%.0fs)"
                      % (rate, seed, name, r["false_definite"], r["initial_coverage_pct"], r["final_coverage_pct"],
                         r["validated_rules"], r["final_inconsistent"], r["attack_recall_pct"], r["seconds"]), flush=True)

    sfx = ("_" + args.tag) if args.tag else ""
    with open("step7_faults_runs%s.csv" % sfx, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
    agg = defaultdict(lambda: defaultdict(list))
    for r in rows:
        for k in ("false_definite", "fdv_pct", "initial_coverage_pct", "final_coverage_pct", "validated_rules",
                  "final_inconsistent", "attack_recall_pct"):
            agg[(r["rate"], r["config"])][k].append(r[k])
    summary = {"%.2f|%s" % k: {m: [round(statistics.mean(v), 3), round(statistics.pstdev(v), 3)]
                               for m, v in d.items()} for k, d in sorted(agg.items())}
    json.dump(summary, open("step7_faults_summary%s.json" % sfx, "w"), indent=1)
    print("\n===== RESULT =====")
    print("rate|config: metric [mean, sd over seeds]")
    for k, v in summary.items():
        print(k, json.dumps(v))


if __name__ == "__main__":
    main()
