"""Step 3: derive candidate reference policies theta* for UNSW-NB15 (Option A).

Rule key: (source role, destination, protocol, service).
  destination = server host IP for 149.171.126.x, otherwise the role.
A key is permitted in theta*_tau when at least tau normal flows use it.

Reports, for several tau:
  - number of permit rules
  - normal flows denied by theta* (disagreement with dataset labels)
  - attack flows permitted by theta* (observation-equivalent class)
  - drift: policy built from session 0 applied to session 1
Writes all keys with per-session counts to theta_keys_unsw.csv for later steps.

Usage:
    python step3_theta_unsw.py --data-dir "PATH\\TO\\CSV Files"
"""
import argparse
import csv
import glob
import json
import os
from collections import Counter, defaultdict

import pandas as pd

NAMES = [
    "srcip", "sport", "dstip", "dsport", "proto", "state", "dur", "sbytes",
    "dbytes", "sttl", "dttl", "sloss", "dloss", "service", "Sload", "Dload",
    "Spkts", "Dpkts", "swin", "dwin", "stcpb", "dtcpb", "smeansz", "dmeansz",
    "trans_depth", "res_bdy_len", "Sjit", "Djit", "Stime", "Ltime", "Sintpkt",
    "Dintpkt", "tcprtt", "synack", "ackdat", "is_sm_ips_ports", "ct_state_ttl",
    "ct_flw_http_mthd", "is_ftp_login", "ct_ftp_cmd", "ct_srv_src",
    "ct_srv_dst", "ct_dst_ltm", "ct_src_ltm", "ct_src_dport_ltm",
    "ct_dst_sport_ltm", "ct_dst_src_ltm", "attack_cat", "Label",
]
USE = ["srcip", "dstip", "dsport", "proto", "service", "Stime", "attack_cat", "Label"]
ROLES = {"59.166.0.": "client", "149.171.126.": "server",
         "175.45.176.": "external", "224.0.0.": "multicast"}
SESSION_GAP_HOURS = 6
TAUS = [1, 5, 20, 100, 1000]


def clean_ip(ip):
    return str(ip).replace("﻿", "").replace("ï»¿", "").strip()


def role(ip):
    for p, r in ROLES.items():
        if ip.startswith(p):
            return r
    if ip.startswith("10.") or ip.startswith("192.168."):
        return "infra"
    return "other"


def port(v):
    s = str(v).strip()
    try:
        return int(s, 16) if s.startswith("0x") else int(float(s))
    except ValueError:
        return -1


def svc_key(service, dport):
    s = str(service).strip()
    if s not in ("-", "", "nan"):
        return s
    if dport < 0:
        return "port:?"
    return "port:%d" % dport if dport <= 49151 else "port:ephemeral"


def norm_cat(c, label):
    c = str(c).strip()
    if c in ("", "nan", "None"):
        return "Normal" if label == 0 else "Unknown"
    return {"Backdoors": "Backdoor"}.get(c, c)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data-dir", required=True)
    ap.add_argument("--keys-out", default="theta_keys_unsw.csv")
    ap.add_argument("--out", default="step3_unsw.json")
    ap.add_argument("--chunksize", type=int, default=200_000)
    args = ap.parse_args()

    files = sorted(glob.glob(os.path.join(args.data_dir, "UNSW-NB15_[1-4].csv")))
    if not files:
        raise SystemExit("No UNSW-NB15_[1-4].csv files found in " + args.data_dir)

    # counts[key] = Counter of (session, cat)
    counts = defaultdict(Counter)
    first_t = None
    for path in files:
        for ch in pd.read_csv(path, header=None, names=NAMES, usecols=USE,
                              chunksize=args.chunksize, dtype=str,
                              encoding="latin-1", low_memory=False):
            ch["Label"] = pd.to_numeric(ch["Label"], errors="coerce").fillna(0).astype(int)
            ch["Stime"] = pd.to_numeric(ch["Stime"], errors="coerce")
            ch = ch.dropna(subset=["Stime"])
            tmin = ch["Stime"].min()
            first_t = tmin if first_t is None else min(first_t, tmin)
            src = ch["srcip"].map(clean_ip)
            dst = ch["dstip"].map(clean_ip)
            sr = src.map(role)
            dr = dst.map(role)
            dkey = [d if r == "server" else r for d, r in zip(dst, dr)]
            svc = [svc_key(s, port(p)) for s, p in zip(ch["service"], ch["dsport"])]
            cat = [norm_cat(c, l) for c, l in zip(ch["attack_cat"], ch["Label"])]
            hrs = (ch["Stime"] // 3600).astype(int)
            for a, b, pr, sv, c, h in zip(sr, dkey, ch["proto"].str.strip(), svc, cat, hrs):
                counts[(a, b, pr, sv)][(h, c)] += 1
            print("chunk done:", os.path.basename(path), len(ch), flush=True)

    # Session assignment from active hours.
    hours = sorted({h for c in counts.values() for (h, _) in c})
    sess_of, s, prev = {}, 0, hours[0]
    for h in hours:
        if h - prev > SESSION_GAP_HOURS:
            s += 1
        sess_of[h] = s
        prev = h

    # Collapse to per-session normal/attack counts.
    table = {}
    cats_total = Counter()
    for k, c in counts.items():
        row = {"n0": 0, "n1": 0, "a0": 0, "a1": 0, "acat": Counter()}
        for (h, ct), n in c.items():
            ses = min(sess_of[h], 1)
            if ct == "Normal":
                row["n%d" % ses] += n
            else:
                row["a%d" % ses] += n
                row["acat"][ct] += n
                cats_total[ct] += n
        table[k] = row

    N_norm = sum(r["n0"] + r["n1"] for r in table.values())
    N_att = sum(r["a0"] + r["a1"] for r in table.values())
    N_norm1 = sum(r["n1"] for r in table.values())
    N_att1 = sum(r["a1"] for r in table.values())

    results = {}
    for tau in TAUS:
        rules = [k for k, r in table.items() if r["n0"] + r["n1"] >= tau]
        rs = set(rules)
        norm_denied = sum(r["n0"] + r["n1"] for k, r in table.items() if k not in rs)
        att_perm = sum(r["a0"] + r["a1"] for k, r in table.items() if k in rs)
        cat_perm = Counter()
        for k in rs:
            cat_perm.update(table[k]["acat"])
        # drift: policy from session-0 normal traffic only, applied to session 1
        rs0 = {k for k, r in table.items() if r["n0"] >= tau}
        drift_norm_denied = sum(r["n1"] for k, r in table.items() if k not in rs0)
        drift_att_perm = sum(r["a1"] for k, r in table.items() if k in rs0)
        by_pair = Counter((k[0], "server" if k[1].startswith("149.") else k[1]) for k in rules)
        results["tau=%d" % tau] = {
            "permit_rules": len(rules),
            "rules_by_role_pair": {"%s->%s" % p: n for p, n in by_pair.most_common(8)},
            "normal_denied": norm_denied,
            "normal_denied_pct": round(100 * norm_denied / max(N_norm, 1), 3),
            "attack_permitted_obs_equiv": att_perm,
            "attack_permitted_pct": round(100 * att_perm / max(N_att, 1), 2),
            "attack_permitted_pct_by_cat": {c: round(100 * cat_perm[c] / cats_total[c], 2)
                                            for c, _ in cats_total.most_common()},
            "drift_session0_policy_on_session1": {
                "permit_rules_s0": len(rs0),
                "s1_normal_denied_pct": round(100 * drift_norm_denied / max(N_norm1, 1), 3),
                "s1_attack_permitted_pct": round(100 * drift_att_perm / max(N_att1, 1), 2),
            },
        }

    with open(args.keys_out, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["src_role", "dst", "proto", "service", "normal_s0", "normal_s1",
                    "attack_s0", "attack_s1", "attack_cats"])
        for k, r in sorted(table.items(), key=lambda x: -(x[1]["n0"] + x[1]["n1"] + x[1]["a0"] + x[1]["a1"])):
            w.writerow(list(k) + [r["n0"], r["n1"], r["a0"], r["a1"],
                                  ";".join("%s=%d" % kv for kv in r["acat"].most_common())])

    out = {
        "sessions_found": max(sess_of.values()) + 1,
        "totals": {"normal": N_norm, "attack": N_att, "normal_s1": N_norm1, "attack_s1": N_att1,
                   "keys": len(table)},
        **results,
    }
    with open(args.out, "w") as f:
        json.dump(out, f, indent=1)
    print("\n===== RESULT =====")
    for k, v in out.items():
        print(k + ":", json.dumps(v))
    print("\nKeys written to", args.keys_out, "(keep this file for the next step)")


if __name__ == "__main__":
    main()
