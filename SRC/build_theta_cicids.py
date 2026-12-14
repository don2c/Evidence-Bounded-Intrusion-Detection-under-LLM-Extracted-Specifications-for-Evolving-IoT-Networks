"""theta* for CICIDS2018 (20-02-2018): same construction as UNSW-NB15 and Bot-IoT.

Rule = (source role, destination, protocol, service). Ports above 1023 become the registered range
1024-49151, except the documented administration services RDP (3389) and the web proxy (3128);
ports above 49151 become the dynamic range. A key is a rule if it carries at least TAU benign flows.
v1 = rules already supported in S0 (before 08:00); v2 = rules first supported in S1.

Main policy: the web server is public (external -> 172.31.69.25 TCP 80 is a rule, 28 benign flows).
Sensitivity policy: the same rules without that one (web server reachable only from inside).
"""
import pandas as pd

TAU = 20
KEEP = {3389, 3128}
PROTO = {"6": "tcp", "17": "udp", "0": "ip0"}
WEB = ("external", "172.31.69.25", "tcp", "port:80")


def rsvc(svc):
    if svc == "port:ephemeral":
        return "range:49152-65535"
    if svc in ("noport", "port:?"):
        return "noport"
    p = int(svc.split(":")[1])
    return svc if (p <= 1023 or p in KEEP) else "range:1024-49151"


d = pd.read_csv("data/keys_cicids.csv.gz", dtype={"dst": str, "service": str, "proto": str})
d["service"] = d["service"].map(rsvc)
d["proto"] = d["proto"].map(lambda x: PROTO.get(x, x))
g = d.groupby(["src_role", "dst", "proto", "service"])[["n_s0", "n_s1", "a_s0", "a_s1"]].sum().reset_index()
g["n"] = g.n_s0 + g.n_s1
g["a"] = g.a_s0 + g.a_s1
v1 = g[g.n_s0 >= TAU].assign(version="v1")
v2 = g[(g.n >= TAU) & (g.n_s0 < TAU)].assign(version="v2")
t = pd.concat([v1, v2])[["src_role", "dst", "proto", "service", "n", "a", "version"]]
t.to_csv("data/theta_star_cicids.csv", index=False)
web = (t.src_role == WEB[0]) & (t.dst == WEB[1]) & (t.proto == WEB[2]) & (t.service == WEB[3])
t[~web].to_csv("data/theta_star_cicids_internal.csv", index=False)
cov = t.n.sum() / g.n.sum()
print("keys after ranges:", len(g), "| rules:", len(t), "(v1 %d, v2 %d)" % (len(v1), len(v2)),
      "| benign flows covered: %.4f%%" % (100 * cov))
print("web rule in main policy:", t[web][["n", "a", "version"]].to_dict("records"))
print("attack flows on permitted keys (main): %d of %d" % (t.a.sum(), g.a.sum()))
print("attack flows on permitted keys (internal-only): %d of %d" % (t[~web].a.sum(), g.a.sum()))
print(t.groupby(["version", "src_role"]).size().to_string())
