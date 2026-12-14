"""Step 2: UNSW-NB15 roles, onboarding hosts, chronology, and observation-equivalence.

Measures how many attack flows share their observable key with normal flows
(the empirical counterpart of Theorem 1), at three key granularities.

Usage:
    python step2_separability_unsw.py --data-dir "PATH\\TO\\CSV Files" [--out step2_unsw.json]
"""
import argparse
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
USE = ["srcip", "dstip", "dsport", "proto", "state", "service", "Stime",
       "attack_cat", "Label"]

# Documented UNSW-NB15 testbed address plan.
ROLES = {
    "59.166.0.": "client",
    "149.171.126.": "server",
    "175.45.176.": "external",
    "224.0.0.": "multicast",
}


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


def summarise(counter_by_key):
    """counter_by_key: key -> Counter(cat -> n). Returns separability stats."""
    att_pure = att_mixed = norm_mixed = norm_total = 0
    per_cat = defaultdict(lambda: [0, 0])  # cat -> [pure, mixed]
    mixed_keys = 0
    for key, c in counter_by_key.items():
        n_norm = c.get("Normal", 0)
        n_att = sum(v for k, v in c.items() if k != "Normal")
        norm_total += n_norm
        if n_att == 0:
            continue
        if n_norm == 0:
            att_pure += n_att
            for k, v in c.items():
                per_cat[k][0] += v
        else:
            mixed_keys += 1
            att_mixed += n_att
            norm_mixed += n_norm
            for k, v in c.items():
                if k != "Normal":
                    per_cat[k][1] += v
    att_total = att_pure + att_mixed
    return {
        "keys": len(counter_by_key),
        "mixed_keys": mixed_keys,
        "attack_flows": att_total,
        "attack_in_pure_keys_pct": round(100 * att_pure / max(att_total, 1), 2),
        "attack_in_mixed_keys_pct": round(100 * att_mixed / max(att_total, 1), 2),
        "normal_in_mixed_keys_pct": round(100 * norm_mixed / max(norm_total, 1), 2),
        "per_category_pure_pct": {
            k: round(100 * v[0] / max(v[0] + v[1], 1), 2)
            for k, v in sorted(per_cat.items(), key=lambda x: -(x[1][0] + x[1][1]))
        },
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data-dir", required=True)
    ap.add_argument("--out", default="step2_unsw.json")
    ap.add_argument("--chunksize", type=int, default=200_000)
    args = ap.parse_args()

    files = sorted(glob.glob(os.path.join(args.data_dir, "UNSW-NB15_[1-4].csv")))
    if not files:
        raise SystemExit("No UNSW-NB15_[1-4].csv files found in " + args.data_dir)

    t0 = None
    L1 = defaultdict(Counter)   # (src_role, dst_role, proto, svc)
    L2 = defaultdict(Counter)   # L1 + dst host
    L3 = defaultdict(Counter)   # L2 + state
    host_in = defaultdict(Counter)        # server host -> Counter(kind)
    host_first = {}                       # ip -> first Stime (any flow)
    role_pair = defaultdict(Counter)      # (src_role,dst_role) -> Counter(cat)
    cat_session_hours = defaultdict(lambda: defaultdict(set))  # cat -> session -> hours
    session_rows = Counter()

    for path in files:
        for ch in pd.read_csv(path, header=None, names=NAMES, usecols=USE,
                              chunksize=args.chunksize, dtype=str,
                              encoding="latin-1", low_memory=False):
            ch["Label"] = pd.to_numeric(ch["Label"], errors="coerce").fillna(0).astype(int)
            ch["Stime"] = pd.to_numeric(ch["Stime"], errors="coerce")
            ch = ch.dropna(subset=["Stime"])
            if t0 is None:
                t0 = ch["Stime"].min()
            t0 = min(t0, ch["Stime"].min())
            ch["srcip"] = ch["srcip"].map(clean_ip)
            ch["dstip"] = ch["dstip"].map(clean_ip)
            ch["sr"] = ch["srcip"].map(role)
            ch["dr"] = ch["dstip"].map(role)
            ch["dport"] = ch["dsport"].map(port)
            ch["svc"] = [svc_key(s, d) for s, d in zip(ch["service"], ch["dport"])]
            ch["cat"] = [norm_cat(c, l) for c, l in zip(ch["attack_cat"], ch["Label"])]
            ch["proto"] = ch["proto"].str.strip()
            ch["state"] = ch["state"].str.strip()
            for sr, dr, pr, sv, dip, st, c in zip(ch["sr"], ch["dr"], ch["proto"], ch["svc"],
                                                  ch["dstip"], ch["state"], ch["cat"]):
                k1 = (sr, dr, pr, sv)
                L1[k1][c] += 1
                L2[k1 + (dip,)][c] += 1
                L3[k1 + (dip, st)][c] += 1
                role_pair[(sr, dr)][c] += 1
            for dip, sr, c in zip(ch["dstip"], ch["sr"], ch["cat"]):
                if dip.startswith("149.171.126."):
                    host_in[dip]["attack" if c != "Normal" else "normal_from_" + sr] += 1
            for ip_col in ("srcip", "dstip"):
                g = ch.groupby(ip_col)["Stime"].min()
                for ip, t in g.items():
                    if ip not in host_first or t < host_first[ip]:
                        host_first[ip] = t
            ch["hour_abs"] = (ch["Stime"] // 3600).astype(int)
            for h, c in zip(ch["hour_abs"], ch["cat"]):
                cat_session_hours[c][h].add(h)
            print("chunk done:", os.path.basename(path), len(ch), flush=True)

    # Sessions: split on gaps > 6 hours between active hours.
    all_hours = sorted({h for c in cat_session_hours.values() for h in c})
    sessions, cur = [], [all_hours[0]]
    for h in all_hours[1:]:
        if h - cur[-1] > 6:
            sessions.append(cur)
            cur = [h]
        else:
            cur.append(h)
    sessions.append(cur)
    hour_to_session = {h: i for i, s in enumerate(sessions) for h in s}

    cat_timeline = {}
    for c, hs in cat_session_hours.items():
        per_s = defaultdict(list)
        for h in hs:
            s = hour_to_session[h]
            per_s[s].append(h - sessions[s][0])
        cat_timeline[c] = {"session%d" % s: [min(v), max(v), len(v)] for s, v in sorted(per_s.items())}

    first_by_session = defaultdict(list)
    for ip, t in host_first.items():
        h = int(t // 3600)
        s = hour_to_session.get(h, -1)
        first_by_session["session%d" % s].append(ip)
    late_hosts = {}
    for s in range(1, len(sessions)):
        for ip in first_by_session.get("session%d" % s, []):
            late_hosts[ip] = {"session": s, "role": role(ip)}

    out = {
        "sessions": [{"start_hour_abs": s[0], "active_hours": len(s)} for s in sessions],
        "role_pair_counts": {"%s->%s" % k: dict(v.most_common(6)) for k, v in
                             sorted(role_pair.items(), key=lambda x: -sum(x[1].values()))[:12]},
        "server_hosts": {ip: dict(c) for ip, c in sorted(host_in.items())},
        "hosts_first_seen_after_session0": late_hosts,
        "category_timeline_rel_hours": cat_timeline,
        "separability_L1_role_proto_service": summarise(L1),
        "separability_L2_plus_dst_host": summarise(L2),
        "separability_L3_plus_state": summarise(L3),
    }
    with open(args.out, "w") as f:
        json.dump(out, f, indent=1, default=str)
    print("\n===== RESULT =====")
    for k, v in out.items():
        print(k + ":", json.dumps(v, default=str))


if __name__ == "__main__":
    main()
