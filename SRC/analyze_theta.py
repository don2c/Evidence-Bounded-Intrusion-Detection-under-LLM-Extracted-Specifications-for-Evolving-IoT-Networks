import sys, json
import pandas as pd
d = pd.read_csv(sys.argv[1], dtype={"service": str})
d["n"] = d.normal_s0 + d.normal_s1
d["a"] = d.attack_s0 + d.attack_s1
def pnum(s):
    try: return int(s.split(":")[1])
    except: return -1
isport = d.service.str.startswith("port:")
num = d.service.where(isport, "").map(lambda s: pnum(s) if s else -1)
eph = d.service.eq("port:ephemeral")
cls = d.service.copy()
cls[isport & (num > 1023)] = "range:1024-49151"
cls[eph] = "range:49152-65535"
d["cls"] = cls
INTERNAL = {("client","server"),("server","client"),("server","server"),("infra","infra"),("infra","multicast")}
cats = {}
for s in d.attack_cats.dropna():
    for kv in s.split(";"):
        k,v = kv.split("="); cats[k]=cats.get(k,0)+int(v)
def cat_of(row_cats, keep):
    out={}
    for s,k in zip(row_cats, keep):
        if k and isinstance(s,str):
            for kv in s.split(";"):
                c,v=kv.split("="); out[c]=out.get(c,0)+int(v)
    return out
def evaluate(name, ranged_mask, tau):
    key = d["cls"].where(ranged_mask, d["service"])
    g = d.assign(key=key).groupby(["src_role","dst","proto","key"])
    agg = g[["normal_s0","normal_s1","n"]].sum()
    perm = set(agg.index[agg.n >= tau]); perm0 = set(agg.index[agg.normal_s0 >= tau])
    k = list(zip(d.src_role, d.dst, d.proto, key))
    inp = pd.Series([x in perm for x in k]); inp0 = pd.Series([x in perm0 for x in k])
    N, A = d.n.sum(), d.a.sum()
    pc = cat_of(d.attack_cats, inp)
    return {"variant": name, "tau": tau, "rules": len(perm),
        "normal_denied_pct": round(100*d.n[~inp.values].sum()/N, 3),
        "attack_permitted_pct": round(100*d.a[inp.values].sum()/A, 2),
        "attack_permitted_by_cat": {c: round(100*pc.get(c,0)/cats[c],1) for c in sorted(cats, key=lambda c:-cats[c])},
        "drift_s0_on_s1_normal_denied_pct": round(100*d.normal_s1[~inp0.values].sum()/d.normal_s1.sum(), 3),
        "drift_s0_on_s1_attack_permitted_pct": round(100*d.attack_s1[inp0.values].sum()/d.attack_s1.sum(), 2)}
internal = pd.Series([ (a,("server" if str(b).startswith("149.") else b)) in INTERNAL for a,b in zip(d.src_role,d.dst)])
res=[]
for tau in (5,20,100):
    res.append(evaluate("A: ranges for all", pd.Series(True,index=d.index), tau))
    res.append(evaluate("B: ranges internal only", internal.values, tau))
for r in res: print(json.dumps(r))
