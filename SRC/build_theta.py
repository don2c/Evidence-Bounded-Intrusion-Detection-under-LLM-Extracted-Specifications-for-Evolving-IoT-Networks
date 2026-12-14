"""Build theta* versions v1 (session 0) and v2 (session 0 + rules first needed in session 1).
Variant B: port ranges for internal role pairs only; tau = 20."""
import sys, pandas as pd
TAU = 20
d = pd.read_csv(sys.argv[1], dtype={"service": str})
INTERNAL = {("client","server"),("server","client"),("server","server"),("infra","infra"),("infra","multicast")}
def pnum(s):
    try: return int(s.split(":")[1])
    except: return -1
def rule_service(src, dst, svc):
    if svc == "port:ephemeral":
        return "range:49152-65535"
    pair = (src, "server" if str(dst).startswith("149.") else dst)
    if pair in INTERNAL and svc.startswith("port:"):
        pass
        n = pnum(svc)
        if n > 1023: return "range:1024-49151"
    return svc
d["rsvc"] = [rule_service(a,b,s) for a,b,s in zip(d.src_role,d.dst,d.service)]
g = d.groupby(["src_role","dst","proto","rsvc"])[["normal_s0","normal_s1","attack_s0","attack_s1"]].sum().reset_index()
v1 = g[g.normal_s0 >= TAU].copy(); v1["version"]="v1"
both = g[(g.normal_s0 + g.normal_s1) >= TAU]
new = both[g.loc[both.index,"normal_s0"] < TAU].copy(); new["version"]="v2-added"
theta = pd.concat([v1,new]).rename(columns={"rsvc":"service"})
theta.insert(0,"rule_id",["R%04d"%i for i in range(1,len(theta)+1)])
theta.to_csv("data/theta_star_unsw.csv",index=False)
print("v1 rules:",len(v1),"| added in v2:",len(new),"| total:",len(theta))
print(theta.groupby(["version","src_role"]).size().to_string())
print("\nRules added in v2 (policy revisions):")
print(new.sort_values("normal_s1",ascending=False).head(15)[["src_role","dst","proto","rsvc","normal_s0","normal_s1","attack_s1"]].to_string(index=False))
