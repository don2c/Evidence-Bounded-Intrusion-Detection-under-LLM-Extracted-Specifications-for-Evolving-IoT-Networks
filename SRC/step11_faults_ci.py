"""Step 11b: confidence intervals for the fault experiment.

Merges Step 7 run files (e.g. seeds 1-3 from the first run and seeds 4-10 from a second run)
and reports, per rate and configuration, the mean over seeds with a 95% bootstrap interval
(10,000 resamples of seeds), the standard deviation, and the number of seeds.

Usage:
  python step11_faults_ci.py --dataset unsw --runs step7_faults_runs.csv step7_faults_runs_unsw_s4.csv
Output: step11_faults_ci_<dataset>.json
"""
import argparse
import csv
import json
import random
import statistics
from collections import defaultdict

METRICS = ("fdv_pct", "false_definite", "validated_rules", "final_coverage_pct", "attack_recall_pct")


def boot(v, n=10000, seed=0):
    rng = random.Random(seed)
    m = sorted(statistics.mean(rng.choices(v, k=len(v))) for _ in range(n))
    return round(m[int(.025 * n)], 4), round(m[int(.975 * n) - 1], 4)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dataset", required=True)
    ap.add_argument("--runs", nargs="+", required=True)
    args = ap.parse_args()
    rows, seen = [], set()
    for p in args.runs:
        with open(p) as f:
            for r in csv.DictReader(f):
                key = (r["rate"], r["seed"], r["config"])
                if key not in seen:                      # a seed present in two files counts once
                    seen.add(key)
                    rows.append(r)
    g = defaultdict(lambda: defaultdict(list))
    for r in rows:
        for m in METRICS:
            g[(float(r["rate"]), r["config"])][m].append(float(r[m]))
    res = {}
    for (rate, cfg), d in sorted(g.items()):
        res["%.2f|%s" % (rate, cfg)] = {m: {"mean": round(statistics.mean(v), 4), "ci95": boot(v),
                                            "sd": round(statistics.stdev(v), 4) if len(v) > 1 else 0.0,
                                            "seeds": len(v)} for m, v in d.items()}
    json.dump(res, open("step11_faults_ci_%s.json" % args.dataset, "w"), indent=1)
    print("\n===== RESULT =====")
    for k, d in res.items():
        print(k, json.dumps({m: [d[m]["mean"], *d[m]["ci95"], d[m]["seeds"]] for m in ("fdv_pct", "validated_rules", "attack_recall_pct")}))


if __name__ == "__main__":
    main()
