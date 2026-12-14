"""Turn theta*_UNSW into a numbered natural-language policy (v1) and revision records (v2).
Outputs data/policy_clauses_unsw.json (clause id, version, text, sha256) and a readable .md."""
import hashlib, json, pandas as pd
from collections import defaultdict
t = pd.read_csv("data/theta_star_unsw.csv", dtype={"service": str})
NAMED = {"dns":"DNS","ftp":"FTP control","ftp-data":"FTP data","http":"HTTP","smtp":"SMTP","ssh":"SSH",
         "pop3":"POP3","irc":"IRC","snmp":"SNMP","ssl":"TLS","dhcp":"DHCP","radius":"RADIUS"}
PORTNAME = {21:"FTP",22:"SSH",25:"SMTP",53:"DNS",80:"HTTP",111:"RPC portmapper",135:"MS-RPC",138:"NetBIOS datagram",
            143:"IMAP",179:"BGP",445:"SMB",514:"syslog",520:"RIP",860:"iSCSI",1723:"PPTP",3260:"iSCSI",3306:"MySQL",
            4569:"IAX2",8009:"AJP",8088:"HTTP alternate",8089:"HTTP management"}
ROLE_TXT = {"client":"the Client network","server":"the Server network","external":"the External Peer network",
            "infra":"the Infrastructure segment","multicast":"the Multicast group range"}
def svc_txt(s):
    if s in NAMED: return NAMED[s]
    if s == "range:1024-49151": return "any registered port (1024 to 49151)"
    if s in ("range:49152-65535","port:ephemeral"): return "any dynamic port (49152 to 65535)"
    n = int(s.split(":")[1])
    if n == 0: return "port 0"
    return "%s (port %d)" % (PORTNAME[n], n) if n in PORTNAME else "port %d" % n
def dst_txt(d):
    return ROLE_TXT.get(d, d)
def hosts_txt(hs):
    hs = sorted(hs, key=lambda h: int(h.split(".")[-1]) if h[0].isdigit() else 0)
    return ", ".join(hs[:-1]) + " and " + hs[-1] if len(hs) > 1 else hs[0]
clauses = []
RULE_CLAUSE = []
def add(cid, ver, text, normative=True):
    clauses.append({"clause_id": cid, "version": ver, "normative": normative, "text": text,
                    "sha256": hashlib.sha256(text.encode()).hexdigest()})
# Definitions (non-normative for rule extraction, but needed context)
add("D-1","v1","The Client network is 59.166.0.0/24. The Server network is 149.171.126.0/24. The External Peer network is 175.45.176.0/24. The Infrastructure segment covers 10.40.0.0/16 and 192.168.241.0/24. The Multicast group range is 224.0.0.0/24.", False)
add("D-2","v1","A connection is identified by its initiating network, destination, transport protocol, and destination service or port.", False)
add("G-1","v1","Any connection not permitted by a clause of this policy or by an approved change record is denied.", True)
def group_clauses(sub, prefix, ver, lead):
    # merge hosts that share (src, proto, service set)
    by = defaultdict(list)
    for (src, dst, proto), g in sub.groupby(["src_role","dst","proto"]):
        by[(src, proto, tuple(sorted(g.service)))].append(dst)
    i = 0
    for (src, proto, svcs), dsts in sorted(by.items()):
        i += 1
        hostlist = [d for d in dsts if d[0].isdigit()]
        roles = [d for d in dsts if not d[0].isdigit()]
        target = []
        if hostlist: target.append(("host " if len(hostlist)==1 else "hosts ") + hosts_txt(hostlist))
        target += [dst_txt(r) for r in roles]
        svc_list = [svc_txt(s) for s in svcs]
        svc_str = ", ".join(svc_list[:-1]) + " and " + svc_list[-1] if len(svc_list) > 1 else svc_list[0]
        text = "%s%s may initiate %s connections to %s for %s." % (lead, ROLE_TXT[src][0].upper()+ROLE_TXT[src][1:], proto.upper(), " and ".join(target), svc_str)
        add("%s-%d" % (prefix, i), ver, text)
        for d_ in dsts:
            for s_ in svcs:
                RULE_CLAUSE.append({"src_role": src, "dst": d_, "proto": proto, "service": s_,
                                    "version": "v1" if ver == "v1" else "v2", "clause_id": "%s-%d" % (prefix, i)})
group_clauses(t[t.version=="v1"], "P", "v1", "")
group_clauses(t[t.version=="v2-added"], "CR-2015-02-18", "v2", "Approved change, effective from policy version 2: ")
pd.DataFrame(RULE_CLAUSE).to_csv("data/theta_rule_clause_unsw.csv", index=False)
json.dump(clauses, open("data/policy_clauses_unsw.json","w"), indent=1)
with open("data/policy_unsw.md","w") as f:
    f.write("# Network Access Policy, UNSW-NB15 Testbed (semi-synthetic)\n\n")
    for c in clauses:
        f.write("**%s** [%s]%s %s\n\n" % (c["clause_id"], c["version"], "" if c["normative"] else " (definition)", c["text"]))
print(len(clauses), "clauses;", sum(c["version"]=="v1" for c in clauses), "in v1,", sum(c["version"]=="v2" for c in clauses), "revision records")
for c in clauses[:6]+clauses[-3:]: print(c["clause_id"], "|", c["text"][:300])
