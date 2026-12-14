"""Version-aware extraction distance: a rule is (key, earliest version). A candidate whose key
exists in theta* only from a later version is a fabrication for the earlier version."""
import json, sys, pandas as pd
t = pd.read_csv(sys.argv[1], dtype=str)
T = {}
for r in t.itertuples():
    k = (r.src_role, r.dst, r.proto, r.service); T[k] = min(T.get(k, r.version), r.version)
C = {}
for l in open(sys.argv[2]):
    c = json.loads(l)
    if c.get("effect", "permit") != "permit":
        continue                     # deny rules restate default deny; not part of R-hat
    k = (c["src_role"], c["dst"], c["proto"], c["service"])
    C[k] = min(C.get(k, c["policy_version"]), c["policy_version"])
def active(D, ver): return {k for k, v in D.items() if v <= ver}
for ver in ("v1", "v2"):
    Tv, Cv = active(T, ver), active(C, ver)
    ins, dele = Tv - Cv, Cv - Tv
    print(ver, "theta=%d R_hat=%d  omitted(n_ins)=%d  fabricated(n_del)=%d" % (len(Tv), len(Cv), len(ins), len(dele)), sorted(dele)[:5])
