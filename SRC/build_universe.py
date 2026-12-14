"""Bounded rule universe U_t (Section III-E): validated candidate rules R-hat, typed guard
mutations of each candidate within its own clause, and optional rules for clauses with
no surviving candidate. Every token is grounded in the clause text by fixed patterns."""
import json, re, sys
PROFILE = sys.argv[5] if len(sys.argv) > 5 else "unsw"
SRCMUT = len(sys.argv) > 6 and sys.argv[6] == "srcmut"   # also mutate the source role within a clause
if PROFILE == "botiot":
    IP = re.compile(r"\b192\.168\.100\.\d{1,3}\b")
    PROT = ["tcp", "udp", "icmp", "arp", "rarp", "ipv6-icmp", "igmp"]
    ROLE_PAT = {"device": r"Device network", "peer": r"Peer hosts", "gateway": r"\bGateway\b",
                "internet": r"\bInternet\b", "multicast": r"Multicast group range",
                "broadcast": r"Broadcast address", "linklocal": r"IPv6 link-local hosts"}
    NAMED_PAT = {}
elif PROFILE in ("iot23", "iot23t"):
    IP = re.compile(r"\b192\.168\.1\.\d{1,3}\b(?!/)")
    PROT = ["tcp", "udp", "icmp"]
    ROLE_PAT = {"device": r"IoT devices", "gateway": r"\bgateway\b", "external": r"\bInternet\b"}
    NAMED_PAT = {}
elif PROFILE == "cicids":
    IP = re.compile(r"\b(?:172\.31\.\d{1,3}\.\d{1,3}|169\.254\.169\.254)\b(?!/)")
    PROT = ["tcp", "udp", "ip0"]
    ROLE_PAT = dict({"lan%d" % i: r"Subnet %d\b" % i for i in range(64, 70)},
                    external=r"\bInternet\b", multicast=r"Multicast group range", dns=r"VPC DNS resolver",
                    metadata=r"instance metadata service", proxy=r"Web proxy", webserver=r"Web server")
    NAMED_PAT = {}
else:
    IP = re.compile(r"\b149\.171\.126\.\d{1,3}\b")
    PROT = ["tcp","udp","icmp","arp","ospf","igmp"]
    ROLE_PAT = {"client":r"Client network","server":r"Server network","external":r"External Peer network",
                "infra":r"Infrastructure segment","multicast":r"Multicast group range"}
    NAMED_PAT = {"dns":r"\bDNS\b","ftp":r"FTP control","ftp-data":r"FTP data","http":r"\bHTTP\b","smtp":r"\bSMTP\b","ssh":r"\bSSH\b"}
PROT_PAT = {"ip0": r"IP protocol 0"}


def grounded(text):
    if PROFILE in ("cicids", "iot23", "iot23t"):
        m = re.search(r"(.*?) (?:may initiate|is allowed|are allowed) .*? (?:connections to|sessions towards) (.*?)(?: for | without |\.$)", text)
        head, dpart = (m.group(1), m.group(2)) if m else (text, text)
        src = [r for r, p in ROLE_PAT.items() if re.search(p, head)]
        hosts = IP.findall(dpart)
        dst_roles = [r for r, p in ROLE_PAT.items() if re.search(p, dpart)]
        protos = [p for p in PROT if re.search(PROT_PAT.get(p, r"(?<![\w-])%s(?![\w-])" % re.escape(p.upper())), text)]
        svcs = set("port:%s" % n for n in re.findall(r"\bport (\d+)\b", text))
        if re.search(r"registered (port|range)", text): svcs.add("range:1024-49151")
        if re.search(r"dynamic (port|range)", text): svcs.add("range:49152-65535")
        if re.search(r"without a port number", text): svcs.add("noport")
        if re.search(r"maintenance window", text, re.I):   # temporal guard: guarded and unguarded variants
            svcs |= {v + "@maint" for v in svcs}
        return src, (hosts or dst_roles), protos, sorted(svcs)
    head, _, tail = text.partition(" for ")
    src = [r for r,p in ROLE_PAT.items() if re.search(p, head.split(" may ")[0].split(" are allowed")[0], re.I)]
    hosts = IP.findall(text)
    dst_roles = [r for r,p in ROLE_PAT.items() if re.search(r"(to|towards) (the |hosts on the |devices in the )?" + p, text, re.I)]
    protos = [p for p in PROT if re.search(r"(?<![\w-])%s(?![\w-])" % re.escape(p.upper()), text)]
    svcs = set("port:%s" % n for n in re.findall(r"\bport (\d+)\b", text))
    if re.search(r"registered (port|range)", text): svcs.add("range:1024-49151")
    if re.search(r"dynamic (port|range)", text): svcs.add("range:49152-65535")
    if re.search(r"without a port number", text): svcs.add("noport")
    svcs |= {s for s,p in NAMED_PAT.items() if re.search(p, tail)}
    return src, (hosts or dst_roles), protos, sorted(svcs)
clauses = {c["clause_id"]: c for c in json.load(open(sys.argv[1]))}
cands = [json.loads(l) for l in open(sys.argv[2])]
# Rules are permissions under default deny: a deny rule (e.g. restating the default-deny clause)
# adds nothing to the permit set and never enters R-hat or U_t.
cands = [c for c in cands if c.get("effect", "permit") == "permit"]
U, R = set(), set()
by_clause = {}
VER = {}   # rule key -> earliest policy version of a clause that grounds it
def setver(k, v):
    VER[k] = min(VER.get(k, v), v)
for c in cands:
    k = (c["src_role"], c["dst"], c["proto"], c["service"], c["policy_version"]); R.add(k); U.add(k)
    by_clause.setdefault(c["clause_id"], []).append(k)
mut = opt = 0
for cid, c in clauses.items():
    if not c["normative"] or c.get("default_deny") or "blocked" in c["text"] or "denied" in c["text"]: continue
    src, dsts, protos, svcs = grounded(c["text"])
    if cid in by_clause:   # guard mutations: same src/dst, any grounded proto/service of this clause
        cv = c["version"]
        for (s, d, p, v, _) in by_clause[cid]:
            for p2 in protos:
                for v2 in svcs:
                    if (s, d, p2, v2, cv) not in U: U.add((s, d, p2, v2, cv)); mut += 1
            for d2 in dsts:   # host-binding completion within the clause
                if (s, d2, p, v, cv) not in U: U.add((s, d2, p, v, cv)); mut += 1
            if SRCMUT:        # source-role mutation, combined with the clause's grounded guards
                for s2 in set(src) | {s}:
                    for d2 in set(dsts) | {d}:
                        for p2 in set(protos) | {p}:
                            for v2 in set(svcs) | {v}:
                                if (s2, d2, p2, v2, cv) not in U: U.add((s2, d2, p2, v2, cv)); mut += 1
    else:                  # unresolved clause: optional rules
        for s in src:
            for d in dsts:
                for p in protos:
                    for v in svcs:
                        if (s, d, p, v, c["version"]) not in U: U.add((s, d, p, v, c["version"])); opt += 1
json.dump([{"src_role": k[0], "dst": k[1], "proto": k[2], "service": k[3], "version": k[4],
            "in_R_hat": k in R} for k in sorted(U)], open(sys.argv[3], "w"), indent=0)
import pandas as pd
t = pd.read_csv(sys.argv[4], dtype=str); T = set(zip(t.src_role, t.dst, t.proto, t.service, t.version))
print("|R_hat|=%d |U_t|=%d (mutations %d, optional %d) theta*_in_U=%d/%d missing=%s" % (len(R), len(U), mut, opt, len(T & U), len(T), sorted(T - U)[:8]))
