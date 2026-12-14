"""Step 9: monitor + anomaly detector combination on the test sessions (UNSW-NB15 or Bot-IoT).

The monitor's verdicts stay as they are (authorization is never overridden). An anomaly alert on
a trace the monitor authorized becomes a separate "authorized but anomalous" alert, which covers
attacks hidden inside permitted host/protocol/service patterns.

Usage (same folder as the Step 6 and Step 8 outputs):
    python step9_hybrid.py                       (UNSW-NB15, session 1)
    python step9_hybrid.py --dataset botiot      (Bot-IoT, sessions 3-5)
    python step9_hybrid.py --dataset cicids      (CICIDS2018, S1, main policy with k=(69,1))
    python step9_hybrid.py --dataset iot23       (IoT-23 home LAN, S1)
Output: step9_hybrid_<dataset>.json
"""
import argparse
import json

import pandas as pd

TWINS = ["rogue_onboarding", "unapproved_failover", "identity_replay"]
APPROVED = ["onboarding", "failover", "rotation"]

ap = argparse.ArgumentParser()
ap.add_argument("--dataset", default="unsw", choices=["unsw", "botiot", "cicids", "iot23"])
ap.add_argument("--first-test-session", type=int, default=None)
args = ap.parse_args()
VERD = {"unsw": "verdicts_main.csv", "botiot": "verdicts_botiot_main.csv",
        "cicids": "verdicts_cicids_main_cov.csv", "iot23": "verdicts_iot23_main.csv"}[args.dataset]
FIRST_TEST = {"unsw": 1, "botiot": 3, "cicids": 1, "iot23": 1}[args.dataset]
if args.first_test_session is not None:
    FIRST_TEST = args.first_test_session
v = pd.read_csv(VERD, dtype={"trace_id": str})
b = pd.read_csv("baseline_scores_%s.csv" % args.dataset, dtype={"trace_id": str})
d = v.merge(b, on="trace_id", suffixes=("", "_b"))
mismatch = int((d["kind"] != d["kind_b"]).sum())
d = d[d["session"] >= FIRST_TEST]
detectors = [c[:-6] for c in b.columns if c.endswith("_alert")]


def pct(x):
    return round(100 * x.mean(), 2) if len(x) else None


def rates(alert):
    out = {
        "normal_alert_pct": pct(alert[d["kind"] == "normal"]),
        "approved_changes_alert_pct": pct(alert[d["kind"].isin(APPROVED)]),
        "twins_detected_pct": pct(alert[d["kind"].isin(TWINS)]),
        "dataset_attacks_detected_pct": pct(alert[d["kind"] == "attack"]),
        "all_attacks_detected_pct": pct(alert[d["attack"] == 1]),
        "obs_equivalent_attacks_detected_pct": pct(alert[(d["attack"] == 1) & (d["theta_star_auth"] == 1)]),
    }
    return out


intr = (d["verdict"] == "intrusion").astype(int)
res = {"dataset": args.dataset, "trace_join_mismatches": mismatch, "test_traces": int(len(d)),
       "obs_equivalent_attack_traces": int(((d["attack"] == 1) & (d["theta_star_auth"] == 1)).sum()),
       "monitor_only": rates(intr), "combined": {}}
for det in detectors:
    a = d[det + "_alert"].astype(int)
    anomalous_authorized = ((d["verdict"] == "authorized") & (a == 1)).astype(int)
    combined = ((intr == 1) | (anomalous_authorized == 1)).astype(int)
    res["combined"][det] = {"detector_alone": rates(a), "monitor_plus_detector": rates(combined),
                            "authorized_but_anomalous_alerts": int(anomalous_authorized.sum())}
json.dump(res, open("step9_hybrid_%s.json" % args.dataset, "w"), indent=1)
print("===== RESULT =====")
print(json.dumps(res))
