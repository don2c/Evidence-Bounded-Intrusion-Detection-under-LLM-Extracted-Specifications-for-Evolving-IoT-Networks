"""Step 10: no-LLM ablation and frozen-policy check.

Question: what does the LLM-extracted specification add over an allowlist mined from
training traffic? Both use the same authenticated evidence E_t (inventory, rotation,
failover, policy versions), so approved and unapproved changes are resolved the same way.

Methods, scored on the test sessions:
  monitor     final verdicts of Step 6 (verdicts_<tag>.csv)
  mined_1     allowlist = every rule key seen in >=1 normal training trace
  mined_m     allowlist = every rule key seen in >=m normal training traces (default m=3)
A mined allowlist has no policy versions. It flags traffic that a later policy version
permits but training never showed. "v2-only" traces are normal test traces that theta*
authorizes under v2 and not under v1.

Output: step10_ablation_<dataset>.json and one summary line per method.

Usage (same traces/evidence/theta/sampling as Step 6):
  python step10_ablation.py --dataset unsw --traces traces_unsw.csv --evidence evidence_unsw.json
      --theta theta_rule_clause_unsw.csv --verdicts verdicts_main.csv --first-test-session 1
"""
import argparse
import csv
import json
import math
from collections import Counter

from step6_monitor import World, load_evidence, load_traces, load_tstar, tstar_auth

TWINS = ("rogue_onboarding", "unapproved_failover", "identity_replay")
APPROVED = ("onboarding", "failover", "rotation")


def wilson(k, n, z=1.96):
    if n == 0:
        return None
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return [round(100 * p, 3), round(100 * max(0, c - h), 3), round(100 * min(1, c + h), 3)]


def score(test, flagged, undecided, tstar):
    """flagged(tr) -> bool alert; undecided(tr) -> bool no definite verdict."""
    def rate(sel, f):
        s = [tr for tr in test if sel(tr) and not undecided(tr)]
        return wilson(sum(f(tr) for tr in s), len(s)), len(s)
    out = {}
    out["normal_flagged"], out["n_normal"] = rate(lambda t: t["kind"] == "normal", flagged)
    out["v2only_flagged"], out["n_v2only"] = rate(lambda t: t["kind"] == "normal" and t["v2only"], flagged)
    out["approved_flagged"], out["n_approved"] = rate(lambda t: t["kind"] in APPROVED, flagged)
    out["twins_detected"], out["n_twins"] = rate(lambda t: t["kind"] in TWINS, flagged)
    out["attack_recall"], out["n_attack"] = rate(lambda t: t["attack"], flagged)
    out["fdv"], out["n_definite"] = rate(lambda t: True, lambda t: flagged(t) == t["tauth"])
    out["undecided_pct"] = round(100 * sum(undecided(t) for t in test) / max(len(test), 1), 3)
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dataset", required=True)
    ap.add_argument("--traces", required=True)
    ap.add_argument("--evidence", required=True)
    ap.add_argument("--theta", required=True)
    ap.add_argument("--verdicts", required=True, help="Step 6 verdict file of the main run")
    ap.add_argument("--first-test-session", type=int, required=True)
    ap.add_argument("--sample-normal", type=float, default=1.0)
    ap.add_argument("--m", type=int, default=3)
    args = ap.parse_args()
    import os
    for a in ("traces", "evidence", "theta"):
        p = getattr(args, a)
        if not os.path.exists(p) and os.path.exists(os.path.join("data", p)):
            setattr(args, a, os.path.join("data", p))

    ev, bad = load_evidence(args.evidence)
    world = World(ev)
    tstar = load_tstar(args.theta)
    traces = load_traces(args.traces, world, 0, args.sample_normal)
    mon = {}
    with open(args.verdicts) as f:
        for r in csv.DictReader(f):
            mon[r["trace_id"]] = r["verdict"]

    train = [t for t in traces if t["session"] < args.first_test_session and t["kind"] == "normal"]
    test = [t for t in traces if t["session"] >= args.first_test_session]
    seen = Counter(k for t in train for k in set(t["ks"]) if k is not None)
    allow = {m: {k for k, c in seen.items() if c >= m} for m in (1, args.m)}
    missing = sum(t["id"] not in mon for t in test)

    for t in test:
        t["tauth"] = tstar_auth(tstar, t["ks"], t["ver"])
        t["v2only"] = t["ver"] == "v2" and t["tauth"] and not tstar_auth(tstar, t["ks"], "v1")
        t["mon"] = mon.get(t["id"], "missing")

    res = {"dataset": args.dataset, "train_normal_traces": len(train), "test_traces": len(test),
           "missing_monitor_verdicts": missing,
           "allowlist_size": {str(m): len(a) for m, a in allow.items()},
           "theta_star_keys": len(tstar),
           "theta_star_keys_unseen_in_training": len(set(tstar) - allow[1]),
           "monitor_verdicts_test": dict(Counter(t["mon"] for t in test))}
    res["monitor"] = score(test, lambda t: t["mon"] == "intrusion",
                           lambda t: t["mon"] not in ("intrusion", "authorized"), tstar)
    for m, a in allow.items():
        res["mined_%d" % m] = score(test, lambda t, a=a: not all(k is not None and k in a for k in t["ks"]),
                                    lambda t: False, tstar)
    json.dump(res, open("step10_ablation_%s.json" % args.dataset, "w"), indent=1)

    print("\n===== RESULT =====")
    print(json.dumps({k: v for k, v in res.items() if not isinstance(v, dict) or k == "allowlist_size"}))
    for name in ["monitor"] + ["mined_%d" % m for m in allow]:
        r = res[name]
        print(name, {k: r[k] for k in ("normal_flagged", "v2only_flagged", "n_v2only", "approved_flagged",
                                       "twins_detected", "attack_recall", "fdv", "undecided_pct")})


if __name__ == "__main__":
    main()
