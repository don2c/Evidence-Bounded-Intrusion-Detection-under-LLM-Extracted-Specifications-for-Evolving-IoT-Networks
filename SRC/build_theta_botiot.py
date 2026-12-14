"""theta* for Bot-IoT: port ranges for internal pairs, tau = 3; v1 from S0-S2, v2 adds later rules."""
import pandas as pd
TAU = 3
d = pd.read_csv("data/keys_botiot.csv.gz", dtype={"service": str, "dst": str})
S = 6
d["n"] = d[[f"n_s{i}" for i in range(S)]].sum(axis=1)
d["nv1"] = d[["n_s0", "n_s1", "n_s2"]].sum(axis=1)
d["a"] = d[[f"a_s{i}" for i in range(S)]].sum(axis=1)
INTERNAL_DST = {"lan", "broadcast", "multicast"}
def drole(x):
    x = str(x); return "lan" if x.startswith("192.168.100.") else x
def rsvc(src, dst, svc):
    if svc == "port:ephemeral": return "range:49152-65535"
    if svc == "port:?": return "noport"
    internal = src in ("device", "gateway", "linklocal") and drole(dst) in INTERNAL_DST
    if internal and svc.startswith("port:"):
        if int(svc.split(":")[1]) > 1023: return "range:1024-49151"
    return svc
d["rs"] = [rsvc(a, b, s) for a, b, s in zip(d.src_role, d.dst, d.service)]
g = d.groupby(["src_role", "dst", "proto", "rs"])[["n", "nv1", "a"]].sum().reset_index()
v1 = g[g.nv1 >= TAU].assign(version="v1")
v2 = g[(g.n >= TAU) & (g.nv1 < TAU)].assign(version="v2")
t = pd.concat([v1, v2]).rename(columns={"rs": "service"})
t.to_csv("data/theta_star_botiot.csv", index=False)
print(len(v1), "v1 rules,", len(v2), "v2 rules")
print(t[["src_role","dst","proto","service","n","version"]].to_string(index=False))
