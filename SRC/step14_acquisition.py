"""Step 14: evidence-acquisition ablation.

Runs the monitor's main configuration with the same traces, evidence, U_t and budget, and changes
only how validation queries are chosen each round from the discovered witness pairs:
  ilp         minimum hitting set by integer programming (the paper's method)
  greedy      repeatedly pick the query that separates most remaining pairs
  random      random order until every pair is hit (seeds 1..--seeds)
  sequential  one query per round (most frequent), then re-run the monitor
  all         ask every query that separates some pair (no selection)
Reports validations, rounds, traces decided, false definite verdicts and wall time.

Usage (same arguments as Step 6):
  python step14_acquisition.py --dataset unsw --traces traces_unsw.csv --evidence evidence_unsw.json
      --universe U_unsw.json --theta theta_rule_clause_unsw.csv --k-ins 94 --k-del 0
Output: step14_acquisition_<dataset>.json
"""
import argparse
import json
import os
import random
import statistics
import sys
import time
from collections import Counter

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import step6_monitor as M  # noqa: E402

ILP = M.hitting_set


def greedy(pairs, Q):
    chosen, left = [], [set(p) for p in pairs]
    while left:
        q = Counter(x for p in left for x in p).most_common(1)[0][0]
        chosen.append(q)
        left = [p for p in left if q not in p]
    return chosen


def make_random(seed):
    rng = random.Random(seed)

    def pick(pairs, Q):
        order = list(Q)
        rng.shuffle(order)
        chosen, left = [], [set(p) for p in pairs]
        for q in order:
            if not left:
                break
            if any(q in p for p in left):
                chosen.append(q)
                left = [p for p in left if q not in p]
        return chosen
    return pick


def sequential(pairs, Q):
    return greedy(pairs, Q)[:1]


def ask_all(pairs, Q):
    return list(Q)


PAIRS = []


def run(strategy, args, universe, tstar, ev):
    def wrapped(pairs, Q):
        PAIRS.extend(len(p) for p in pairs)
        return strategy(pairs, Q)
    PAIRS.clear()
    M.hitting_set = wrapped
    world = M.World(ev)
    traces = M.load_traces(args.traces, world, 0, args.sample_normal)
    t0 = time.perf_counter()
    out = M.run_config(traces, universe, tstar, args.k_ins, args.k_del, None, "dpll",
                       args.latency_budget, args.validation_budget, False, verbose=False, detail=False)
    v = out["overall"]["verdicts"]
    n = max(len(traces), 1)
    return {"validations": out["validated_rules"], "rounds": len(out["evidence_rounds"]),
            "decided_pct": round(100 * (v.get("authorized", 0) + v.get("intrusion", 0)) / n, 2),
            "unidentifiable_pct": round(100 * v.get("unidentifiable", 0) / n, 2),
            "inconsistent_pct": round(100 * v.get("inconsistent", 0) / n, 2),
            "false_definite": out["overall"]["false_definite"],
            "initial_decided_pct": out["initial_coverage_pct"],
            "wall_s": round(time.perf_counter() - t0, 1),
            "witness_pairs": len(PAIRS),
            "mean_queries_per_pair": round(statistics.mean(PAIRS), 2) if PAIRS else 0,
            "pairs_with_one_query_pct": round(100 * sum(x == 1 for x in PAIRS) / len(PAIRS), 1) if PAIRS else 0}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dataset", required=True)
    ap.add_argument("--traces", required=True)
    ap.add_argument("--evidence", required=True)
    ap.add_argument("--universe", required=True)
    ap.add_argument("--theta", required=True)
    ap.add_argument("--k-ins", type=int, required=True)
    ap.add_argument("--k-del", type=int, default=0)
    ap.add_argument("--sample-normal", type=float, default=1.0)
    ap.add_argument("--latency-budget", type=float, default=5.0)
    ap.add_argument("--validation-budget", type=int, default=200)
    ap.add_argument("--seeds", type=int, default=10)
    ap.add_argument("--strategies", default="ilp,greedy,random,sequential,all")
    args = ap.parse_args()
    for a in ("traces", "evidence", "universe", "theta"):
        p = getattr(args, a)
        if not os.path.exists(p) and os.path.exists(os.path.join("data", p)):
            setattr(args, a, os.path.join("data", p))
    universe = json.load(open(args.universe))
    tstar = M.load_tstar(args.theta)
    ev, bad = M.load_evidence(args.evidence)
    res = {"dataset": args.dataset, "budget": [args.k_ins, args.k_del]}
    for s in args.strategies.split(","):
        if s == "random":
            runs = [run(make_random(i), args, universe, tstar, ev) for i in range(1, args.seeds + 1)]
            agg = {}
            for k in runs[0]:
                vals = [r[k] for r in runs]
                agg[k] = [round(statistics.mean(vals), 2), min(vals), max(vals)]
            res["random"] = agg
        else:
            res[s] = run({"ilp": ILP, "greedy": greedy, "sequential": sequential, "all": ask_all}[s],
                         args, universe, tstar, ev)
        print(s, json.dumps(res[s]), flush=True)
    json.dump(res, open("step14_acquisition_%s.json" % args.dataset, "w"), indent=1)
    print("\n===== RESULT =====")
    print(json.dumps(res))


if __name__ == "__main__":
    main()
