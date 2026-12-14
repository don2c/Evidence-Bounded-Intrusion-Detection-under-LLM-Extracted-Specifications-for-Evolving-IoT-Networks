"""Flow-level effect of a rule set on UNSW-NB15 (uses theta_keys_unsw.csv)."""
import json, sys
import pandas as pd
d = pd.read_csv("data/theta_keys_unsw.csv", dtype={"service": str})
INTERNAL = {("client","server"),("server","client"),("server","server"),("infra","infra"),("infra","multicast")}
def rs(src, dst, svc):
    if svc == "port:ephemeral": return "range:49152-65535"
    pair = (src, "server" if str(dst).startswith("149.") else dst)
    if pair in INTERNAL and svc.startswith("port:"):
        try: n = int(svc.split(":")[1])
        except: return svc
        if n > 1023: return "range:1024-49151"
    return svc
d["rsvc"] = [rs(a,b,s) for a,b,s in zip(d.src_role,d.dst,d.service)]
keys = list(zip(d.src_role, d.dst, d.proto, d.rsvc))
def load_theta(version_max):
    t = pd.read_csv("data/theta_rule_clause_unsw.csv", dtype=str)
    if version_max == "v1": t = t[t.version=="v1"]
    return set(zip(t.src_role,t.dst,t.proto,t.service))
def load_cands(path, expand, version_max):
    R=set()
    for l in open(path, encoding="utf-8"):
        c=json.loads(l)
        if c["effect"]!="permit": continue
        if version_max=="v1" and c["policy_version"]=="v2": continue
        dsts = ["149.171.126.%d"%i for i in range(20)] if (expand and c["dst"]=="server") else [c["dst"]]
        for h in dsts: R.add((c["src_role"],h,c["proto"],c["service"]))
    return R
def effect(R, theta):
    inR = pd.Series([k in R for k in keys]); inT = pd.Series([k in theta for k in keys])
    n = d.normal_s0+d.normal_s1; a = d.attack_s0+d.attack_s1
    return {"normal_denied_pct": round(100*n[~inR.values].sum()/n.sum(),2),
            "attack_permitted_pct": round(100*a[inR.values].sum()/a.sum(),2),
            "disagree_with_theta_flows_pct": round(100*(n+a)[(inR!=inT).values].sum()/(n+a).sum(),2),
            "wrongly_permitted_flows": int((n+a)[(inR & ~inT).values].sum()),
            "wrongly_denied_flows": int((n+a)[(~inR & inT).values].sum())}
theta = load_theta("v2")
print("theta* (v2)          ", effect(theta, theta))
print("LLM strict tokens    ", effect(load_cands(sys.argv[1], False, "v2"), theta))
print("LLM role->all servers", effect(load_cands(sys.argv[1], True, "v2"), theta))
