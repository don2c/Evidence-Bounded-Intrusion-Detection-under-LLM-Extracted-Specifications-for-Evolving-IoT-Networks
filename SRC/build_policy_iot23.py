"""IoT-23 home LAN (scenarios 34-1 + 36-1): theta* and the policy documents.

theta* uses the construction of the other datasets on the step-2 key counts:
  a key is a rule if it carries at least TAU benign flows (TAU = 3, as for the small Bot-IoT LAN);
  v1 = supported in S0 (hours 0-10 of the window), v2 = first supported in S1 (hours 11-21).
ICMP has no port, so its service is "noport" (as ARP in Bot-IoT).
Outputs (data/): theta_star_iot23.csv, policy_clauses_iot23.json, policy_clauses_iot23_para.json,
theta_rule_clause_iot23.csv, theta_rule_clause_iot23_para.csv
"""
import hashlib
import json
import sys
from collections import Counter, defaultdict

import pandas as pd

TAU = 3
SPLIT_HOUR = 11
summary = json.load(open(sys.argv[1] if len(sys.argv) > 1 else "data/step2_summary_iot23.json"))
DEVS = (sys.argv[2] if len(sys.argv) > 2 else "192.168.1.195,192.168.1.198").split(",")
n0, n1 = Counter(), Counter()
for k, v in summary["keys"].items():
    src, dst, proto, svc = k.split("|")
    if proto == "icmp":
        svc = "noport"
    key = (src, dst, proto, svc)
    for h, n in v["benign_by_hour"].items():
        (n0 if int(h) < SPLIT_HOUR else n1)[key] += n
rules = []
for key in sorted(set(n0) | set(n1)):
    tot = n0[key] + n1[key]
    if tot >= TAU:
        rules.append(dict(zip(("src_role", "dst", "proto", "service"), key), n=tot,
                          version="v1" if n0[key] >= TAU else "v2"))
t = pd.DataFrame(rules)
t.to_csv("data/theta_star_iot23.csv", index=False)
print(t.to_string(index=False))

PORT = {53: "DNS (port 53)", 80: "HTTP (port 80)", 123: "NTP (port 123)", 1: "port 1", 67: "DHCP (port 67)",
        22: "SSH (port 22)"}
PORT_P = {53: "DNS on port 53", 80: "HTTP on port 80", 123: "NTP on port 123", 1: "port 1",
          67: "DHCP on port 67", 22: "SSH on port 22"}
PROTO = {"tcp": "TCP", "udp": "UDP", "icmp": "ICMP"}
ROLE = {"device": "IoT devices", "gateway": "The gateway", "external": "The Internet"}
ROLE_P = {"device": "IoT devices", "gateway": "The gateway", "external": "Hosts on the Internet"}
TGT = {"external": "the Internet"}
TGT_P = {"external": "hosts on the Internet"}


def svc(s, para):
    if s == "noport":
        return None
    n = int(s.split(":")[1])
    return (PORT_P if para else PORT)[n]


def join(xs):
    return ", ".join(xs[:-1]) + " and " + xs[-1] if len(xs) > 1 else xs[0]


def build(para):
    clauses, rc = [], []

    def add(cid, ver, text, norm=True, dd=False):
        clauses.append({"clause_id": cid, "version": ver, "normative": norm, "default_deny": dd, "text": text,
                        "sha256": hashlib.sha256(text.encode()).hexdigest()})

    plan = ("Address plan: the home network is 192.168.1.0/24. The gateway is 192.168.1.1. "
            "IoT devices %s %s. Every other address is on the Internet." % ("are" if len(DEVS) > 1 else "is", join(DEVS)))
    if para:
        add("A-1", "v1", plan.replace("Address plan: the home network is", "Addressing: the household LAN spans"), False)
        add("A-2", "v1", "Traffic that no section of this standard or approved change ticket allows is blocked.", True, True)
    else:
        add("D-1", "v1", plan, False)
        add("G-1", "v1", "Any connection not permitted by a clause of this policy or by an approved change record is denied.", True, True)
    for ver, prefix, lead in (("v1", "S" if para else "P", ""),
                              ("v2", "CT-1222" if para else "CR-2018-12-22",
                               "Change ticket approved on 22 December 2018, applying from policy version 2. " if para
                               else "Approved change, effective from policy version 2: ")):
        sub = t[t.version == ver]
        by = defaultdict(list)
        for r in sub.itertuples():
            by[(r.src_role, r.dst, r.proto)].append(r.service)
        for i, ((src, dst, proto), svcs) in enumerate(sorted(by.items()), 1):
            if dst[0].isdigit():
                tgt = "host " + dst
            else:
                tgt = (TGT_P if para else TGT).get(dst, dst)
            names = [svc(s, para) for s in sorted(svcs, key=lambda s: (s == "noport", s))]
            names = [n for n in names if n]
            tail = ("for " + join(names)) if names else ""
            if "noport" in svcs:
                tail = (tail + " and " if tail else "") + ("for traffic without a port number" if para else "without a port number")
            who = (ROLE_P if para else ROLE)[src]
            if para:
                text = "%s%s %s allowed to open %s sessions towards %s %s." % (
                    lead, who, "is" if src in ("gateway", "external") and not who.startswith("Hosts") else "are",
                    PROTO[proto], tgt, tail)
            else:
                text = "%s%s may initiate %s connections to %s %s." % (lead, who, PROTO[proto], tgt, tail)
            cid = "%s-%d" % (prefix, i)
            add(cid, ver, text)
            for s in svcs:
                rc.append({"src_role": src, "dst": dst, "proto": proto, "service": s, "version": ver, "clause_id": cid})
    return clauses, rc


for para, tag in ((False, "iot23"), (True, "iot23_para")):
    c, rc = build(para)
    json.dump(c, open("data/policy_clauses_%s.json" % tag, "w"), indent=1)
    pd.DataFrame(rc).to_csv("data/theta_rule_clause_%s.csv" % tag, index=False)
    print("\n%s: %d clauses, %d rules" % (tag, len(c), len(rc)))
    for x in c:
        print("  ", x["clause_id"], "|", x["text"])
