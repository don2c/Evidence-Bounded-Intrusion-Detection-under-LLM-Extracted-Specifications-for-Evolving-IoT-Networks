"""Bot-IoT policy documents from theta*: test wording (P-, CR-) and held-out paraphrase (S-, CT-).
Clauses never mix host destinations and role destinations."""
import hashlib, json, pandas as pd
from collections import defaultdict
t = pd.read_csv("data/theta_star_botiot.csv", dtype={"service": str, "dst": str})
PORT = {0: "port 0", 53: "DNS (port 53)", 67: "DHCP (port 67)", 80: "HTTP (port 80)", 123: "NTP (port 123)",
        137: "NetBIOS name service (port 137)", 138: "NetBIOS datagram (port 138)", 443: "HTTPS (port 443)",
        565: "whoami (port 565)", 5353: "mDNS (port 5353)", 8883: "MQTT over TLS (port 8883)"}
PORT_P = {0: "port 0", 53: "DNS on port 53", 67: "DHCP on port 67", 80: "HTTP on port 80", 123: "NTP on port 123",
          137: "NetBIOS name service on port 137", 138: "NetBIOS datagram on port 138", 443: "HTTPS on port 443",
          565: "whoami on port 565", 5353: "mDNS on port 5353", 8883: "MQTT over TLS on port 8883"}
ROLE = {"device": "the Device network", "peer": "the Peer hosts", "gateway": "the Gateway", "internet": "the Internet",
        "multicast": "the Multicast group range", "broadcast": "the Broadcast address", "linklocal": "IPv6 link-local hosts"}
ROLE_P = {"device": "hosts on the Device network", "peer": "the Peer hosts", "gateway": "the Gateway",
          "internet": "hosts on the Internet", "multicast": "the Multicast group range",
          "broadcast": "the Broadcast address", "linklocal": "IPv6 link-local hosts"}
def svc(s, para):
    if s == "noport": return "traffic without a port number" if para else "without a port number"
    if s == "range:1024-49151": return "any port in the registered range 1024 to 49151" if para else "any registered port (1024 to 49151)"
    if s == "range:49152-65535": return "any port in the dynamic range 49152 to 65535" if para else "any dynamic port (49152 to 65535)"
    n = int(s.split(":")[1]); m = PORT_P if para else PORT
    return m.get(n, "port %d" % n)
def hosts(hs):
    hs = sorted(hs, key=lambda h: int(h.split(".")[-1]))
    return ", ".join(hs[:-1]) + " and " + hs[-1] if len(hs) > 1 else hs[0]
def join(xs): return ", ".join(xs[:-1]) + " and " + xs[-1] if len(xs) > 1 else xs[0]
def build(para):
    clauses, RC = [], []
    def add(cid, ver, text, norm=True, dd=False):
        clauses.append({"clause_id": cid, "version": ver, "normative": norm, "default_deny": dd, "text": text,
                        "sha256": hashlib.sha256(text.encode()).hexdigest()})
    if para:
        add("A-1", "v1", "Address plan: Device network 192.168.100.0/24 except the Gateway 192.168.100.1 and the Peer hosts 192.168.100.147 to 192.168.100.150; Multicast group range 224.0.0.0/4 and ff00::/8; IPv6 link-local hosts fe80::/10; every other address is on the Internet.", False)
        add("A-2", "v1", "Traffic that no section of this standard or approved change ticket allows is blocked.", True, True)
    else:
        add("D-1", "v1", "The Device network is 192.168.100.0/24, excluding the Gateway 192.168.100.1 and the Peer hosts 192.168.100.147 to 192.168.100.150. The Multicast group range is 224.0.0.0/4 and ff00::/8. IPv6 link-local hosts are fe80::/10. All other addresses are on the Internet.", False)
        add("G-1", "v1", "Any connection not permitted by a clause of this policy or by an approved change record is denied.", True, True)
    for ver, prefix, lead in (("v1", "S" if para else "P", ""),
                              ("v2", "CT-0618" if para else "CR-2018-06-18",
                               "Change ticket approved on 18 June 2018, applying from policy version 2. " if para
                               else "Approved change, effective from policy version 2: ")):
        sub = t[t.version == ver]
        by = defaultdict(list)
        if para:   # one clause per (source, protocol, service), listing destinations
            for r in sub.itertuples():
                by[(r.src_role, r.proto, (r.service,), r.dst[0].isdigit())].append(r.dst)
        else:      # one clause per (source, protocol, destination kind) and service set
            tmp = defaultdict(list)
            for r in sub.itertuples():
                tmp[(r.src_role, r.dst, r.proto)].append(r.service)
            for (src, dst, proto), svcs in tmp.items():
                by[(src, proto, tuple(sorted(svcs)), dst[0].isdigit())].append(dst)
        for i, ((src, proto, svcs, is_host), dsts) in enumerate(sorted(by.items()), 1):
            if is_host:
                tgt = ("host " if len(dsts) == 1 else "hosts ") + hosts(dsts)
            else:
                tgt = join([(ROLE_P if para else ROLE)[x] for x in dsts])
            S = join([svc(x, para) for x in svcs])
            if para:
                text = "%s%s %s allowed to open %s sessions towards %s for %s." % (lead, ROLE_P[src][0].upper() + ROLE_P[src][1:],
                        "is" if src == "gateway" else "are", proto.upper(), tgt, S)
            else:
                text = "%s%s may initiate %s connections to %s %s." % (lead, ROLE[src][0].upper() + ROLE[src][1:], proto.upper(),
                        tgt, ("for " + S) if not S.startswith("without") else S)
            cid = "%s-%d" % (prefix, i)
            add(cid, ver, text)
            for d_ in dsts:
                for s_ in svcs:
                    RC.append({"src_role": src, "dst": d_, "proto": proto, "service": s_, "version": ver, "clause_id": cid})
    return clauses, RC
for para, tag in ((False, "botiot"), (True, "botiot_para")):
    c, rc = build(para)
    json.dump(c, open("data/policy_clauses_%s.json" % tag, "w"), indent=1)
    pd.DataFrame(rc).to_csv("data/theta_rule_clause_%s.csv" % tag, index=False)
    print(tag, len(c), "clauses,", len(rc), "rules")
    for x in c[:5] + c[-2:]: print("  ", x["clause_id"], "|", x["text"])
