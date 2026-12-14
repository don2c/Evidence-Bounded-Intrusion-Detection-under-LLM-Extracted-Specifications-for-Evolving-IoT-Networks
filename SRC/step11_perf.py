"""Step 11a: cost of the monitor on the main configuration.

Reruns the Step 6 main configuration and measures, per distinct query (one decide call):
  total latency p50 / p95 / p99 / max, solver time, independent-check time,
  CNF clauses, DRUP proof lines, abstentions (timeouts or failed checks),
  throughput (traces per second, wall time), and peak memory of the process.

Usage: same arguments as Step 6, plus --dataset.
  python step11_perf.py --dataset unsw --traces traces_unsw.csv --evidence evidence_unsw.json
      --universe U_unsw.json --theta theta_rule_clause_unsw.csv --k-ins 94 --k-del 0
Output: step11_perf_<dataset>.json
"""
import argparse
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import step6_monitor as M  # noqa: E402

REC = {"decide": [], "solve": [], "check": [], "clauses": [], "proof": []}


def wrap():
    solve0, cm0, cd0, dec0 = M.solve, M.check_model, M.check_drat, M.decide

    def solve(clauses, nvars, backend):
        t = time.perf_counter()
        st, out = solve0(clauses, nvars, backend)
        REC["solve"].append(time.perf_counter() - t)
        REC["clauses"].append(len(clauses))
        if st == "UNSAT":
            REC["proof"].append(len(out))
        return st, out

    def check_model(clauses, model):
        t = time.perf_counter()
        ok = cm0(clauses, model)
        REC["check"].append(time.perf_counter() - t)
        return ok

    def check_drat(clauses, proof):
        t = time.perf_counter()
        ok = cd0(clauses, proof)
        REC["check"].append(time.perf_counter() - t)
        return ok

    def decide(*a, **k):
        t = time.perf_counter()
        r = dec0(*a, **k)
        REC["decide"].append(time.perf_counter() - t)
        return r

    M.solve, M.check_model, M.check_drat, M.decide = solve, check_model, check_drat, decide


def pct(v, q):
    v = sorted(v)
    return v[min(len(v) - 1, int(round(q * (len(v) - 1))))] if v else 0.0


def ms(v):
    return {"n": len(v), "p50": round(1e3 * pct(v, .5), 4), "p95": round(1e3 * pct(v, .95), 4),
            "p99": round(1e3 * pct(v, .99), 4), "max": round(1e3 * max(v), 3) if v else 0,
            "total_s": round(sum(v), 2)}


def cnt(v):
    return {"n": len(v), "p50": pct(v, .5), "p95": pct(v, .95), "p99": pct(v, .99), "max": max(v) if v else 0}


def peak_mb():
    try:
        import psutil
        mi = psutil.Process().memory_info()
        return round(getattr(mi, "peak_wset", getattr(mi, "rss", 0)) / 2 ** 20, 1)
    except Exception:
        pass
    try:
        import resource
        return round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024, 1)
    except Exception:
        return None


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
    args = ap.parse_args()
    for a in ("traces", "evidence", "universe", "theta"):
        p = getattr(args, a)
        if not os.path.exists(p) and os.path.exists(os.path.join("data", p)):
            setattr(args, a, os.path.join("data", p))

    universe = json.load(open(args.universe))
    ev, bad = M.load_evidence(args.evidence)
    world = M.World(ev)
    tstar = M.load_tstar(args.theta)
    t0 = time.perf_counter()
    traces = M.load_traces(args.traces, world, 0, args.sample_normal)
    load_s = time.perf_counter() - t0
    mem_loaded = peak_mb()
    wrap()
    t0 = time.perf_counter()
    out = M.run_config(traces, universe, tstar, args.k_ins, args.k_del, None, "dpll",
                       args.latency_budget, args.validation_budget, False, verbose=False, detail=False)
    run_s = time.perf_counter() - t0
    v = out["overall"]["verdicts"]
    res = {"dataset": args.dataset, "budget": [args.k_ins, args.k_del], "traces": len(traces),
           "distinct_queries": len(REC["decide"]), "validated_rules": out["validated_rules"],
           "false_definite": out["overall"]["false_definite"],
           "abstain": v.get("abstain", 0), "abstain_pct": round(100 * v.get("abstain", 0) / max(len(traces), 1), 4),
           "load_s": round(load_s, 1), "monitor_wall_s": round(run_s, 1),
           "throughput_traces_per_s": round(len(traces) / max(run_s, 1e-9)),
           "query_latency_ms": ms(REC["decide"]), "solver_ms": ms(REC["solve"]), "check_ms": ms(REC["check"]),
           "cnf_clauses": cnt(REC["clauses"]), "drup_proof_lines": cnt(REC["proof"]),
           "peak_memory_mb_after_load": mem_loaded, "peak_memory_mb": peak_mb()}
    json.dump(res, open("step11_perf_%s.json" % args.dataset, "w"), indent=1)
    print("\n===== RESULT =====")
    print(json.dumps(res))


if __name__ == "__main__":
    main()
