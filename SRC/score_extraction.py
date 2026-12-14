"""Score LLM-extracted candidate rules against theta* (UNSW-NB15).

Extraction distance follows Eq. (rule_distance): within each (clause, src, dst)
group, a missing theta* rule paired with a wrong candidate counts as one guard
mutation; unpaired ones count as deletions (omitted) or insertions (fabricated).
"""
import json
import sys
from collections import defaultdict

import pandas as pd

theta = pd.read_csv(sys.argv[1], dtype=str)          # data/theta_rule_clause_unsw.csv
cands = [json.loads(l) for l in open(sys.argv[2], encoding="utf-8")]
EXPAND = len(sys.argv) > 3 and sys.argv[3] == "--expand-roles"
SERVERS = ["149.171.126.%d" % i for i in range(20)]
if EXPAND:  # operational semantics: a rule on role 'server' applies to every server host
    ex = []
    for c in cands:
        if c["dst"] == "server":
            for h in SERVERS:
                ex.append(dict(c, dst=h))
        else:
            ex.append(c)
    cands = ex

T = {(r.src_role, r.dst, r.proto, r.service): (r.version, r.clause_id) for r in theta.itertuples()}
C = {}
dups = 0
for c in cands:
    if c["effect"] != "permit":
        k = ("DENY",) + (c["src_role"], c["dst"], c["proto"], c["service"])
    else:
        k = (c["src_role"], c["dst"], c["proto"], c["service"])
    if k in C:
        dups += 1
    C.setdefault(k, (c["policy_version"], c["clause_id"]))

exact = [k for k in C if k in T]
version_err = [k for k in exact if C[k][0] != T[k][0]]
omitted = [k for k in T if k not in C]
fabricated = [k for k in C if k not in T]

grp_o, grp_f = defaultdict(int), defaultdict(int)
for k in omitted:
    grp_o[(T[k][1],) + k[:2]] += 1
for k in fabricated:
    if k[0] == "DENY":
        grp_f[("?",) + k[1:3]] += 1
    else:
        grp_f[(C[k][1],) + k[:2]] += 1
mut = sum(min(grp_o[g], grp_f.get(g, 0)) for g in grp_o)
n_del = len(omitted) - mut
n_ins = len(fabricated) - mut

per_clause = defaultdict(lambda: {"theta": 0, "found": 0, "extra": 0})
for k, (v, cid) in T.items():
    per_clause[cid]["theta"] += 1
    if k in C:
        per_clause[cid]["found"] += 1
for k in fabricated:
    per_clause[C[k][1]]["extra"] += 1

out = {
    "theta_rules": len(T), "candidate_rules_unique": len(C), "duplicates": dups,
    "exact_matches": len(exact), "recall_pct": round(100 * len(exact) / len(T), 2),
    "precision_pct": round(100 * len(exact) / max(len(C), 1), 2),
    "version_errors": len(version_err),
    "distance": {"insertions": n_ins, "deletions": n_del, "guard_mutations": mut,
                 "d_total": n_ins + n_del + mut + len(version_err)},
    "fabricated_examples": [list(k) for k in fabricated[:8]],
    "omitted_examples": [list(k) for k in omitted[:8]],
    "per_clause": {c: v for c, v in sorted(per_clause.items())},
}
print(json.dumps(out, indent=1))
