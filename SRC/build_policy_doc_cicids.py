"""CICIDS2018 policy documents from theta*: test wording (P-, CR-) and held-out paraphrase (S-, CT-).

Same construction as the Bot-IoT documents. Clauses never mix host destinations and role
destinations. The public web rule (external -> web server TCP 80) gets a clause of its own, so the
internal-only sensitivity policy is the same document without that clause.
"""
import hashlib
import json
from collections import defaultdict

import pandas as pd

WEB = ("external", "172.31.69.25", "tcp", "port:80")
t = pd.read_csv("data/theta_star_cicids.csv", dtype=str)
PORT = {21: "FTP (port 21)", 22: "SSH (port 22)", 23: "Telnet (port 23)", 53: "DNS (port 53)",
        67: "DHCP (port 67)", 80: "HTTP (port 80)", 81: "port 81", 123: "NTP (port 123)",
        135: "RPC endpoint mapper (port 135)", 137: "NetBIOS name service (port 137)",
        138: "NetBIOS datagram (port 138)", 139: "NetBIOS session (port 139)", 443: "HTTPS (port 443)",
        445: "SMB (port 445)", 3128: "web proxy (port 3128)", 3389: "RDP (port 3389)"}
PORT_P = {k: v.replace(" (port %d)" % k, " on port %d" % k) if "(" in v else v for k, v in PORT.items()}
PROTO = {"tcp": "TCP", "udp": "UDP", "ip0": "IP protocol 0"}
SUBNETS = {"lan%d" % i: "Subnet %d (172.31.%d.0/24)" % (i, i) for i in range(64, 70)}
ROLE = dict({"external": "the Internet", "multicast": "the Multicast group range", "dns": "the VPC DNS resolver",
             "metadata": "the instance metadata service", "proxy": "the Web proxy", "webserver": "the Web server"},
            **{k: v for k, v in SUBNETS.items()})
ROLE_P = dict({"external": "hosts on the Internet", "multicast": "the Multicast group range",
               "dns": "the VPC DNS resolver", "metadata": "the instance metadata service",
               "proxy": "the Web proxy", "webserver": "the Web server"},
              **{k: "hosts in " + v for k, v in SUBNETS.items()})
SINGULAR = {"dns", "metadata", "proxy", "webserver", "multicast"}


def svc(s, para):
    if s == "noport":
        return "traffic without a port number" if para else "without a port number"
    if s == "range:1024-49151":
        return "any port in the registered range 1024 to 49151" if para else "any registered port (1024 to 49151)"
    if s == "range:49152-65535":
        return "any port in the dynamic range 49152 to 65535" if para else "any dynamic port (49152 to 65535)"
    n = int(s.split(":")[1])
    return (PORT_P if para else PORT).get(n, "port %d" % n)


def hosts(hs):
    hs = sorted(hs)
    return ", ".join(hs[:-1]) + " and " + hs[-1] if len(hs) > 1 else hs[0]


def join(xs):
    return ", ".join(xs[:-1]) + " and " + xs[-1] if len(xs) > 1 else xs[0]


def sentence(lead, src, proto, tgt, svcs, para):
    S = join([svc(x, para) for x in svcs])
    if para:
        who = ROLE_P[src][0].upper() + ROLE_P[src][1:]
        return "%s%s %s allowed to open %s sessions towards %s for %s." % (
            lead, who, "is" if src in SINGULAR else "are", PROTO[proto], tgt, S)
    who = ROLE[src][0].upper() + ROLE[src][1:]
    return "%s%s may initiate %s connections to %s %s." % (
        lead, who, PROTO[proto], tgt, ("for " + S) if not S.startswith("without") else S)


def build(para):
    clauses, RC = [], []

    def add(cid, ver, text, norm=True, dd=False):
        clauses.append({"clause_id": cid, "version": ver, "normative": norm, "default_deny": dd, "text": text,
                        "sha256": hashlib.sha256(text.encode()).hexdigest()})

    plan = ("Address plan: the VPC is 172.31.0.0/16. Subnets 64 to 69 are 172.31.64.0/24 to 172.31.69.0/24. "
            "Named hosts: VPC DNS resolver 172.31.0.2, Web proxy 172.31.64.103, Web server 172.31.69.25, "
            "instance metadata service 169.254.169.254. Multicast group range 224.0.0.0/4. Every other address "
            "is on the Internet.")
    if para:
        add("A-1", "v1", plan.replace("Address plan: the VPC is", "Addressing: the cloud network spans"), False)
        add("A-2", "v1", "Traffic that no section of this standard or approved change ticket allows is blocked.", True, True)
    else:
        add("D-1", "v1", plan, False)
        add("G-1", "v1", "Any connection not permitted by a clause of this policy or by an approved change record is denied.", True, True)
    for ver, prefix, lead in (("v1", "S" if para else "P", ""),
                              ("v2", "CT-0220" if para else "CR-2018-02-20",
                               "Change ticket approved on 20 February 2018, applying from policy version 2. " if para
                               else "Approved change, effective from policy version 2: ")):
        sub = t[t.version == ver]
        web = sub[(sub.src_role == WEB[0]) & (sub.dst == WEB[1]) & (sub.proto == WEB[2]) & (sub.service == WEB[3])]
        sub = sub.drop(web.index)
        by = defaultdict(list)
        if para:
            for r in sub.itertuples():
                by[(r.src_role, r.proto, (r.service,), r.dst[0].isdigit())].append(r.dst)
        else:
            tmp = defaultdict(list)
            for r in sub.itertuples():
                tmp[(r.src_role, r.dst, r.proto)].append(r.service)
            for (src, dst, proto), svcs in tmp.items():
                by[(src, proto, tuple(sorted(svcs)), dst[0].isdigit())].append(dst)
        items = sorted(by.items())
        if len(web):
            items.append(((WEB[0], WEB[2], (WEB[3],), True), [WEB[1]]))      # web publishing, own clause
        for i, ((src, proto, svcs, is_host), dsts) in enumerate(items, 1):
            if is_host:
                tgt = ("host " if len(dsts) == 1 else "hosts ") + hosts(dsts)
            else:
                tgt = join([(ROLE_P if para else ROLE)[x] for x in dsts])
            cid = "%s-%d" % (prefix, i)
            add(cid, ver, sentence(lead, src, proto, tgt, svcs, para))
            if (src, proto, svcs, dsts) == (WEB[0], WEB[2], (WEB[3],), [WEB[1]]):
                clauses[-1]["web_publishing"] = True
            for d_ in dsts:
                for s_ in svcs:
                    RC.append({"src_role": src, "dst": d_, "proto": proto, "service": s_, "version": ver, "clause_id": cid})
    return clauses, RC


for para, tag in ((False, "cicids"), (True, "cicids_para")):
    c, rc = build(para)
    json.dump(c, open("data/policy_clauses_%s.json" % tag, "w"), indent=1)
    pd.DataFrame(rc).to_csv("data/theta_rule_clause_%s.csv" % tag, index=False)
    web = [x["clause_id"] for x in c if x.get("web_publishing")]
    json.dump([x for x in c if not x.get("web_publishing")], open("data/policy_clauses_%s_internal.json" % tag, "w"), indent=1)
    rci = pd.DataFrame(rc)
    rci[~rci.clause_id.isin(web)].to_csv("data/theta_rule_clause_%s_internal.csv" % tag, index=False)
    print(tag, len(c), "clauses,", len(rc), "rules | web clause:", web)
    for x in c[:4] + [y for y in c if y.get("web_publishing")] + c[-2:]:
        print("  ", x["clause_id"], "|", x["text"])
