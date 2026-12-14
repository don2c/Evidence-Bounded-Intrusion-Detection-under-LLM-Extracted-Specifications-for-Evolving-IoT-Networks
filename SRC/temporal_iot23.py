"""Comment 2: temporal rules and evidence order on IoT-23 (controlled test).

Adds to the merged IoT-23 setup:
  * a temporal policy clause: "IoT devices may initiate TCP connections to the Internet for HTTPS
    (port 443) only during an approved maintenance window."  theta* gets the guarded rule
    (device, external, tcp, port:443@maint); there is no unguarded port-443 rule.
  * authenticated maintenance records for device 192.168.1.198 (three 30-min windows) and one
    maintenance record with a bad tag (forged), which the monitor must ignore.
  * an onboarding record for a new device 192.168.1.204 that takes effect mid-session.
Injected traces (same traffic inside each pair, only time relative to the evidence differs):
  maint_window          port-443 traffic inside an authenticated window       -> must be authorized
  maint_outside   twin  the same traffic one hour later, outside any window   -> violation
  maint_forged    twin  the same traffic inside the forged window             -> violation
  onboarding2           the new device's traffic after its onboarding record  -> authorized
  premature_onboarding twin  the same traffic before the record               -> violation
Then: LLM extraction of the test and paraphrase documents (Ollama, profile iot23t), budget from the
paraphrase, U_t, the monitor, direct enforcement of R-hat, and a guard-drop fault (R-hat with the
maintenance guard removed) under the calibrated budget, a covering budget and direct enforcement.

Usage (Ollama running, from the folder with the merged IoT-23 files):
    python temporal_iot23.py
Output folder: temporal\\ 
"""
import csv
import gzip
import hashlib
import hmac
import json
import os
import subprocess
import sys
from collections import Counter

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = "temporal"
KEY = b"iot23-semi-synthetic-evidence-authority"
DEV, NEWDEV, EXT = "192.168.1.198", "192.168.1.204", "203.0.113.10"
MIN = 60
TEST_TEXT = "IoT devices may initiate TCP connections to the Internet for HTTPS (port 443) only during an approved maintenance window."
PARA_TEXT = "IoT devices are allowed to open TCP sessions towards hosts on the Internet for HTTPS on port 443, restricted to approved maintenance windows."
GUARDED = ("device", "external", "tcp", "port:443@maint")
KINDS = ["maint_window", "maint_outside", "maint_forged", "onboarding2", "premature_onboarding",
         "onboarding", "rogue_onboarding", "failover", "unapproved_failover", "rotation", "identity_replay"]


def find(name):
    for p in (name, os.path.join("data", name)):
        if os.path.exists(p):
            return os.path.abspath(p)
    raise SystemExit("not found: %s" % name)


def sign(rec, key=KEY):
    body = json.dumps({k: v for k, v in rec.items() if k not in ("content_hash", "signature")},
                      sort_keys=True).encode()
    rec["content_hash"] = hashlib.sha256(body).hexdigest()
    rec["signature"] = hmac.new(key, body, hashlib.sha256).hexdigest()
    return rec


def run(cmd):
    print(">", " ".join(os.path.basename(c) if i == 0 else c for i, c in enumerate(cmd)), flush=True)
    r = subprocess.run([sys.executable] + cmd, cwd=OUT, capture_output=True, text=True)
    if r.returncode:
        print(r.stdout[-3000:], r.stderr[-3000:])
        raise SystemExit("failed: %s" % cmd[0])
    return r.stdout


def add_clause(src, dst, cid, text, version="v1"):
    cl = json.load(open(src))
    cl.append({"clause_id": cid, "version": version, "normative": True, "default_deny": False, "text": text,
               "sha256": hashlib.sha256(text.encode()).hexdigest()})
    json.dump(cl, open(dst, "w"), indent=1)


def add_theta(src, dst, cid):
    rows = list(csv.DictReader(open(src)))
    rows.append(dict(zip(["src_role", "dst", "proto", "service"], GUARDED), version="v1", clause_id=cid))
    with open(dst, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["src_role", "dst", "proto", "service", "version", "clause_id"])
        w.writeheader()
        w.writerows(rows)


def build():
    os.makedirs(os.path.join(OUT, "data"), exist_ok=True)
    add_clause(find("policy_clauses_iot23.json"), os.path.join(OUT, "data", "policy_clauses_iot23t.json"), "T-1", TEST_TEXT)
    add_clause(find("policy_clauses_iot23_para.json"), os.path.join(OUT, "data", "policy_clauses_iot23t_para.json"), "TP-1", PARA_TEXT)
    add_theta(find("theta_rule_clause_iot23.csv"), os.path.join(OUT, "data", "theta_rule_clause_iot23t.csv"), "T-1")
    try:
        para_theta = find("theta_rule_clause_iot23_para.csv")
    except SystemExit:
        para_theta = find("theta_rule_clause_iot23.csv")
    add_theta(para_theta, os.path.join(OUT, "data", "theta_rule_clause_iot23t_para.csv"), "TP-1")

    rows = list(csv.DictReader(gzip.open(find("traces_iot23.csv.gz"), "rt")))
    test = [r for r in rows if r["session"] == "1"]
    T0 = min(int(r["window_start"]) for r in test)
    end = max(int(r["window_start"]) for r in test) + MIN
    wins = [(T0 + h * 3600, T0 + h * 3600 + 30 * MIN) for h in (1, 3, 5)]
    forged = (T0 + 7 * 3600, T0 + 7 * 3600 + 30 * MIN)
    onb_from = T0 + ((end - T0) // 2) // MIN * MIN
    if forged[1] + 3600 > end or onb_from - 2 * 3600 < T0:
        raise SystemExit("test session too short for the temporal schedule")

    ev = json.load(open(find("evidence_iot23.json")))
    if any(r.get("type") == "rotation" and r.get("old") in (DEV,) for r in ev["records"]):
        raise SystemExit("device %s is rotated in this setup; use the merged IoT-23 files" % DEV)
    for a, b in wins:
        ev["records"].append(sign({"type": "maintenance", "host": DEV, "issuer": "noc", "valid_from": a,
                                   "valid_to": b, "approval": "approved", "change": "maintenance"}))
    ev["records"].append(sign({"type": "maintenance", "host": DEV, "issuer": "noc", "valid_from": forged[0],
                               "valid_to": forged[1], "approval": "approved", "change": "maintenance"},
                              key=b"not-the-authority-key"))
    ev["records"].append(sign({"type": "inventory", "host": NEWDEV, "role": "device", "issuer": "asset-registry",
                               "valid_from": onb_from, "valid_to": None, "policy_version": "v2",
                               "approval": "approved", "change": "onboarding"}))
    json.dump(ev, open(os.path.join(OUT, "evidence_iot23t.json"), "w"), indent=1)

    new = []

    def add(kind, t, src, dst, keys):
        new.append({"trace_id": "X%06d" % len(new), "session": 1, "window_start": t, "src_ip": src,
                    "dst_ip": dst, "injected": kind, "keys": keys, "n_flows": 1, "n_attack_flows": 0,
                    "attack_cats": ""})
    for a, b in wins:
        for t in range(a, b, MIN):
            add("maint_window", t, DEV, EXT, "tcp|port:443")
            add("maint_outside", t + 3600, DEV, EXT, "tcp|port:443")
    for t in range(forged[0], forged[1], MIN):
        add("maint_forged", t, DEV, EXT, "tcp|port:443")
    base = [r for r in test if r["src_ip"] == DEV and r["injected"] == "" and r["n_attack_flows"] == "0"]
    for r in base:
        t = int(r["window_start"])
        if onb_from <= t < onb_from + 2 * 3600:
            add("onboarding2", t, NEWDEV, r["dst_ip"], r["keys"])
        elif onb_from - 2 * 3600 <= t < onb_from:
            add("premature_onboarding", t, NEWDEV, r["dst_ip"], r["keys"])
    with gzip.open(os.path.join(OUT, "traces_iot23t.csv.gz"), "wt", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
        w.writerows(new)
    sched = {"T0": T0, "end": end, "windows": wins, "forged": forged, "onboarding_from": onb_from,
             "injected": dict(Counter(r["injected"] for r in new))}
    json.dump(sched, open(os.path.join(OUT, "schedule.json"), "w"), indent=1)
    print("schedule:", json.dumps(sched), flush=True)


def distance(theta_csv, cand):
    T, C = {}, {}
    for r in csv.DictReader(open(theta_csv)):
        k = (r["src_role"], r["dst"], r["proto"], r["service"])
        T[k] = min(T.get(k, r["version"]), r["version"])
    for line in open(cand, encoding="utf-8"):
        c = json.loads(line)
        if c.get("effect", "permit") == "permit":
            k = (c["src_role"], c["dst"], c["proto"], c["service"])
            C[k] = min(C.get(k, c["policy_version"]), c["policy_version"])
    Tv, Cv = set(T.items()), set(C.items())
    return [len(Tv - Cv), len(Cv - Tv)]


def monitor(universe, k, tag, direct=False):
    cmd = [os.path.join(HERE, "step6_monitor.py"), "--traces", "traces_iot23t.csv.gz", "--evidence",
           "evidence_iot23t.json", "--universe", universe, "--theta", "data/theta_rule_clause_iot23t.csv",
           "--k-ins", str(k[0]), "--k-del", str(k[1]), "--tag", tag] + (["--direct"] if direct else [])
    run(cmd)
    s = json.load(open(os.path.join(OUT, "step6_summary_%s.json" % tag)))
    bk = s["by_kind"]

    def pct(kind):
        if kind not in bk:
            return None
        v = bk[kind]["verdicts"]
        want = "intrusion" if kind in ("maint_outside", "maint_forged", "premature_onboarding", "rogue_onboarding",
                                       "unapproved_failover", "identity_replay") else "authorized"
        return round(100 * v.get(want, 0) / bk[kind]["traces"], 1)
    return {"k": k, "validated": s["validated_rules"], "fdv": s["overall"]["false_definite"],
            "verdicts": s["overall"]["verdicts"],
            "correct_pct_by_kind": {kd: pct(kd) for kd in KINDS if kd in bk}}


def main():
    if not os.path.exists(os.path.join(OUT, "traces_iot23t.csv.gz")):
        build()
    mock = "--mock-llm" in sys.argv          # testing only: exact extraction, no Ollama
    for doc in ("iot23t", "iot23t_para"):
        cf = os.path.join(OUT, "candidate_rules_%s_promptv2.jsonl" % doc)
        if mock and not os.path.exists(cf):
            with open(cf, "w") as f:
                for r in csv.DictReader(open(os.path.join(OUT, "data", "theta_rule_clause_%s.csv" % doc))):
                    f.write(json.dumps({"effect": "permit", "src_role": r["src_role"], "dst": r["dst"], "proto": r["proto"],
                                        "service": r["service"], "policy_version": r["version"],
                                        "clause_id": r["clause_id"]}) + "\n")
        if not os.path.exists(cf):
            run([os.path.join(HERE, "step4_extract_ollama.py"), "--clauses", "data/policy_clauses_%s.json" % doc,
                 "--profile", "iot23t", "--tag", doc])
    th, thp = os.path.join(OUT, "data", "theta_rule_clause_iot23t.csv"), os.path.join(OUT, "data", "theta_rule_clause_iot23t_para.csv")
    cand = os.path.join(OUT, "candidate_rules_iot23t_promptv2.jsonl")
    d_test = distance(th, cand)
    d_para = distance(thp, os.path.join(OUT, "candidate_rules_iot23t_para_promptv2.jsonl"))
    k = d_para
    uline = run([os.path.join(HERE, "build_universe.py"), "data/policy_clauses_iot23t.json",
                 "candidate_rules_iot23t_promptv2.jsonl", "U_iot23t.json", "data/theta_rule_clause_iot23t.csv",
                 "iot23t"]).strip().splitlines()[-1]
    guard_kept = any(json.loads(l)["service"].endswith("@maint") for l in open(cand, encoding="utf-8"))
    res = {"test_dist": d_test, "para_dist": d_para, "budget": k, "universe": uline, "llm_kept_guard": guard_kept,
           "monitor": monitor("U_iot23t.json", k, "iot23t"),
           "direct": monitor("U_iot23t.json", k, "iot23t_direct", direct=True)}
    # guard-drop fault: the LLM output with the temporal guard removed
    drop = os.path.join(OUT, "candidate_rules_iot23t_drop.jsonl")
    with open(drop, "w") as f:
        for l in open(cand, encoding="utf-8"):
            c = json.loads(l)
            c["service"] = c["service"].replace("@maint", "")
            f.write(json.dumps(c) + "\n")
    run([os.path.join(HERE, "build_universe.py"), "data/policy_clauses_iot23t.json", "candidate_rules_iot23t_drop.jsonl",
         "U_iot23t_drop.json", "data/theta_rule_clause_iot23t.csv", "iot23t"])
    dd = distance(th, drop)
    res["guard_drop"] = {"test_dist": dd,
                         "calibrated": monitor("U_iot23t_drop.json", k, "iot23t_drop_cal"),
                         "covering": monitor("U_iot23t_drop.json", [max(k[0], dd[0]), max(k[1], dd[1])], "iot23t_drop_cov"),
                         "direct": monitor("U_iot23t_drop.json", k, "iot23t_drop_direct", direct=True)}
    json.dump(res, open(os.path.join(OUT, "temporal_result.json"), "w"), indent=1)
    print("\n===== RESULT =====")
    print(json.dumps(res))


if __name__ == "__main__":
    main()
