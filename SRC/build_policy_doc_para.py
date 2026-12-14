"""Held-out paraphrase of the UNSW policy for fixing k. Same theta*, different wording and
different grouping: one clause per (source, protocol, service) listing all destination hosts."""
import hashlib, json, pandas as pd
from collections import defaultdict
t = pd.read_csv("data/theta_star_unsw.csv", dtype={"service": str})
NAMED = {"dns":"name resolution (DNS)","ftp":"FTP control sessions","ftp-data":"FTP data transfers","http":"web traffic (HTTP)",
         "smtp":"mail submission (SMTP)","ssh":"secure shell (SSH)"}
PORTNAME = {21:"FTP",22:"SSH",25:"SMTP",53:"DNS",80:"HTTP",111:"RPC portmapper",135:"MS-RPC",138:"NetBIOS datagram",
            143:"IMAP",179:"BGP",445:"SMB",514:"syslog",520:"RIP",860:"iSCSI",1723:"PPTP",3260:"iSCSI",3306:"MySQL",
            4569:"IAX2",8009:"AJP",8088:"HTTP alternate",8089:"HTTP management"}
ROLE = {"client":"hosts on the Client network","server":"hosts on the Server network","external":"hosts on the External Peer network",
        "infra":"devices in the Infrastructure segment","multicast":"the Multicast group range"}
def svc(s):
    if s in NAMED: return NAMED[s]
    if s == "range:1024-49151": return "any port in the registered range 1024 to 49151"
    if s == "range:49152-65535": return "any port in the dynamic range 49152 to 65535"
    n = int(s.split(":")[1])
    if n == 0: return "port 0"
    return "%s on port %d" % (PORTNAME[n], n) if n in PORTNAME else "port %d" % n
def hosts(hs):
    hs = sorted(hs, key=lambda h: int(h.split(".")[-1]))
    return ", ".join(hs[:-1]) + " and " + hs[-1] if len(hs) > 1 else hs[0]
clauses, RC = [], []
def add(cid, ver, text, norm=True):
    clauses.append({"clause_id": cid, "version": ver, "normative": norm, "text": text, "sha256": hashlib.sha256(text.encode()).hexdigest()})
add("A-1","v1","Address plan: Client network 59.166.0.0/24; Server network 149.171.126.0/24; External Peer network 175.45.176.0/24; Infrastructure segment 10.40.0.0/16 and 192.168.241.0/24; Multicast group range 224.0.0.0/24.", False)
add("A-2","v1","Traffic that no section of this standard or approved change ticket allows is blocked.", True)
for ver, prefix, lead in (("v1","S",""), ("v2-added","CT-0218","Change ticket approved on 18 February 2015, applying from policy version 2. ")):
    sub = t[t.version==ver]
    by = defaultdict(list)
    for r in sub.itertuples():
        by[(r.src_role, r.proto, r.service)].append(r.dst)
    for i, ((src, proto, s), dsts) in enumerate(sorted(by.items(), key=lambda x: (x[0][0], x[0][2], x[0][1])), 1):
        hs = [d for d in dsts if d[0].isdigit()]; rs = [d for d in dsts if not d[0].isdigit()]
        tgt = []
        if hs: tgt.append("server " + hosts(hs) if len(hs)==1 else "servers " + hosts(hs))
        tgt += [ROLE[r] for r in rs]
        text = "%s%s %s allowed to open %s sessions towards %s for %s." % (lead, ROLE[src][0].upper()+ROLE[src][1:], "is" if src=="multicast" else "are",
                proto.upper(), " and ".join(tgt), svc(s))
        cid = "%s-%d" % (prefix, i)
        add(cid, "v1" if ver=="v1" else "v2", text)
        for d in dsts: RC.append({"src_role":src,"dst":d,"proto":proto,"service":s,"version":"v1" if ver=="v1" else "v2","clause_id":cid})
json.dump(clauses, open("data/policy_clauses_unsw_para.json","w"), indent=1)
pd.DataFrame(RC).to_csv("data/theta_rule_clause_unsw_para.csv", index=False)
print(len(clauses), "clauses;", len(RC), "theta rules mapped")
for c in clauses[2:6] + clauses[-2:]: print(c["clause_id"], "|", c["text"])
