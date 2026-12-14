"""Step 13: pick the anomaly detector on validation data, not on the test sessions.

Validation = the sessions before the first test session (no injected changes there). Rule, fixed
before looking at the test sessions: among detectors whose normal-alert rate on validation is at
most --max-normal (%), choose the one with the highest recall on validation attacks that theta*
authorizes (the attacks the combination is for); if there are none, on all validation attacks.
Ties go to the lower normal-alert rate. Supervised models are excluded, because they train on
the attacks of the validation sessions.

Two selections are reported:
  per_dataset  the rule applied to each dataset's own validation sessions
  global       one detector for all datasets: best mean rank over the datasets' validation scores
Test-session results of monitor + chosen detector use the same metrics as Step 9.

Usage (same folder as verdicts_*.csv and baseline_scores_*.csv):
    python step13_select.py
Output: step13_select.json
"""
import argparse
import json
import os

import pandas as pd

TWINS = ["rogue_onboarding", "unapproved_failover", "identity_replay"]
APPROVED = ["onboarding", "failover", "rotation"]
VERD = {"unsw": "verdicts_main.csv", "botiot": "verdicts_botiot_main.csv",
        "cicids": "verdicts_cicids_main_cov.csv", "iot23": "verdicts_iot23_main.csv"}
FIRST_TEST = {"unsw": 1, "botiot": 3, "cicids": 1, "iot23": 1}


def pct(x):
    return round(100 * x.mean(), 2) if len(x) else None


def rates(d, alert):
    return {"normal_alert_pct": pct(alert[d["kind"] == "normal"]),
            "approved_changes_alert_pct": pct(alert[d["kind"].isin(APPROVED)]),
            "twins_detected_pct": pct(alert[d["kind"].isin(TWINS)]),
            "all_attacks_detected_pct": pct(alert[d["attack"] == 1]),
            "obs_equivalent_attacks_detected_pct": pct(alert[(d["attack"] == 1) & (d["theta_star_auth"] == 1)])}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--datasets", default="unsw,botiot,cicids,iot23")
    ap.add_argument("--max-normal", type=float, default=2.0)
    args = ap.parse_args()
    data, val = {}, {}
    for ds in args.datasets.split(","):
        if not (os.path.exists(VERD[ds]) and os.path.exists("baseline_scores_%s.csv" % ds)):
            print("skipping", ds, "(files not found)")
            continue
        v = pd.read_csv(VERD[ds], dtype={"trace_id": str})
        b = pd.read_csv("baseline_scores_%s.csv" % ds, dtype={"trace_id": str})
        d = v.merge(b, on="trace_id", suffixes=("", "_b"))
        # supervised models train on attacks of the validation sessions, so validation would favour them
        dets = [c[:-6] for c in b.columns if c.endswith("_alert") and not c.startswith("supervised")]
        dv = d[d["session"] < FIRST_TEST[ds]]
        obs = (dv["attack"] == 1) & (dv["theta_star_auth"] == 1)
        target = obs if obs.sum() else (dv["attack"] == 1)
        rows = []
        for det in dets:
            a = dv[det + "_alert"].astype(int)
            rows.append({"detector": det, "val_normal_pct": pct(a[dv["kind"] == "normal"]),
                         "val_recall_pct": pct(a[target]), "target": "obs_equivalent" if obs.sum() else "all_attacks",
                         "n_target": int(target.sum())})
        val[ds] = rows
        data[ds] = (d[d["session"] >= FIRST_TEST[ds]], dets)

    def pick(rows):
        ok = [r for r in rows if r["val_normal_pct"] is not None and r["val_normal_pct"] <= args.max_normal] or rows
        return max(ok, key=lambda r: ((r["val_recall_pct"] or 0), -(r["val_normal_pct"] or 0)))["detector"]

    # global: mean rank of the per-dataset criterion
    ranks = {}
    for ds, rows in val.items():
        ok = sorted(rows, key=lambda r: (r["val_normal_pct"] is None or r["val_normal_pct"] > args.max_normal,
                                         -(r["val_recall_pct"] or 0), r["val_normal_pct"] or 0))
        for i, r in enumerate(ok):
            ranks.setdefault(r["detector"], []).append(i)
    common = [k for k in ranks if len(ranks[k]) == len(val)]          # detectors run on every dataset
    glob = min(common, key=lambda k: sum(ranks[k]) / len(ranks[k]))

    res = {"rule": "max validation recall s.t. validation normal alerts <= %.1f%%" % args.max_normal,
           "global_detector": glob, "global_mean_rank": {k: round(sum(v) / len(v), 2) for k, v in ranks.items()},
           "validation": val, "per_dataset": {}, "global": {}}
    for ds, (d, dets) in data.items():
        intr = (d["verdict"] == "intrusion").astype(int)
        for key, det in (("per_dataset", pick(val[ds])), ("global", glob)):
            a = d[det + "_alert"].astype(int)
            comb = ((intr == 1) | ((d["verdict"] == "authorized") & (a == 1))).astype(int)
            res[key][ds] = {"detector": det, "monitor": rates(d, intr), "combined": rates(d, comb)}
    json.dump(res, open("step13_select.json", "w"), indent=1)
    print("\n===== RESULT =====")
    print("global:", glob, json.dumps(res["global_mean_rank"]))
    for ds, rows in val.items():
        print(ds, "validation:", json.dumps([[r["detector"], r["val_normal_pct"], r["val_recall_pct"], r["n_target"]] for r in rows]))
    for key in ("per_dataset", "global"):
        for ds, r in res[key].items():
            print(key, ds, r["detector"], "monitor", json.dumps(r["monitor"]), "combined", json.dumps(r["combined"]))


if __name__ == "__main__":
    main()
