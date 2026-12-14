"""Step 1: profile the raw UNSW-NB15 CSVs (UNSW-NB15_1.csv ... _4.csv).

Streams the files in chunks and prints a compact summary that is used to
derive the topology-based policy (E_t) and reference specification theta*.

Usage:
    python step1_profile_unsw.py --data-dir PATH_TO_FOLDER [--out profile_unsw.json]

The folder must contain UNSW-NB15_1.csv ... UNSW-NB15_4.csv.
NUSW-NB15_features.csv is optional (used for column names if present).
"""
import argparse
import glob
import json
import os
from collections import Counter, defaultdict

import pandas as pd

DEFAULT_COLS = [
    "srcip", "sport", "dstip", "dsport", "proto", "state", "dur", "sbytes",
    "dbytes", "sttl", "dttl", "sloss", "dloss", "service", "Sload", "Dload",
    "Spkts", "Dpkts", "swin", "dwin", "stcpb", "dtcpb", "smeansz", "dmeansz",
    "trans_depth", "res_bdy_len", "Sjit", "Djit", "Stime", "Ltime", "Sintpkt",
    "Dintpkt", "tcprtt", "synack", "ackdat", "is_sm_ips_ports", "ct_state_ttl",
    "ct_flw_http_mthd", "is_ftp_login", "ct_ftp_cmd", "ct_srv_src",
    "ct_srv_dst", "ct_dst_ltm", "ct_src_ltm", "ct_src_dport_ltm",
    "ct_dst_sport_ltm", "ct_dst_src_ltm", "attack_cat", "Label",
]
USE = ["srcip", "sport", "dstip", "dsport", "proto", "service", "Stime",
       "Ltime", "attack_cat", "Label"]


def column_names(data_dir):
    path = os.path.join(data_dir, "NUSW-NB15_features.csv")
    if os.path.exists(path):
        f = pd.read_csv(path, encoding="latin-1")
        name_col = [c for c in f.columns if c.strip().lower() == "name"][0]
        names = [str(n).strip() for n in f[name_col]]
        if len(names) == 49:
            # normalise to the names used below
            fix = {n.lower(): n for n in DEFAULT_COLS}
            return [fix.get(n.lower().replace(" ", ""), n) for n in names]
    return DEFAULT_COLS


def subnet(ip):
    parts = str(ip).strip().split(".")
    return ".".join(parts[:3]) + ".0/24" if len(parts) == 4 else "other"


def port(v):
    s = str(v).strip()
    if s.startswith("0x"):
        try:
            return int(s, 16)
        except ValueError:
            return -1
    try:
        return int(float(s))
    except ValueError:
        return -1


def norm_cat(c, label):
    c = str(c).strip()
    if c in ("", "nan", "None"):
        return "Normal" if int(label) == 0 else "Unknown"
    return {"Backdoors": "Backdoor"}.get(c, c)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data-dir", required=True)
    ap.add_argument("--out", default="profile_unsw.json")
    ap.add_argument("--chunksize", type=int, default=200_000)
    args = ap.parse_args()

    files = sorted(glob.glob(os.path.join(args.data_dir, "UNSW-NB15_[1-4].csv")))
    if not files:
        raise SystemExit("No UNSW-NB15_[1-4].csv files found in " + args.data_dir)
    names = column_names(args.data_dir)

    rows = 0
    per_file = {}
    tmin, tmax = float("inf"), float("-inf")
    cat = Counter()
    hosts = defaultdict(set)            # subnet -> hosts
    pair = Counter()                    # (src subnet, dst subnet, label)
    pair_cat = Counter()                # (src subnet, dst subnet, cat) for attacks
    svc_by_pair = defaultdict(Counter)  # benign (src sn, dst sn) -> service/port
    attack_src_hosts = Counter()
    attack_dst_hosts = Counter()
    benign_new_host_day = Counter()     # first-seen day of each benign host
    first_seen = {}
    cat_hour = defaultdict(Counter)     # hour index -> category counts

    for path in files:
        n_file = 0
        for ch in pd.read_csv(path, header=None, names=names, usecols=USE,
                              chunksize=args.chunksize, dtype=str,
                              encoding="latin-1", low_memory=False):
            ch["Label"] = pd.to_numeric(ch["Label"], errors="coerce").fillna(0).astype(int)
            ch["Stime"] = pd.to_numeric(ch["Stime"], errors="coerce")
            ch = ch.dropna(subset=["Stime"])
            ch["cat"] = [norm_cat(c, l) for c, l in zip(ch["attack_cat"], ch["Label"])]
            ch["ssn"] = ch["srcip"].map(subnet)
            ch["dsn"] = ch["dstip"].map(subnet)
            ch["dport"] = ch["dsport"].map(port)
            n_file += len(ch)
            tmin = min(tmin, ch["Stime"].min())
            tmax = max(tmax, ch["Stime"].max())
            cat.update(ch["cat"])
            for sn, ip in zip(ch["ssn"], ch["srcip"]):
                hosts[sn].add(ip.strip())
            for sn, ip in zip(ch["dsn"], ch["dstip"]):
                hosts[sn].add(ip.strip())
            pair.update(zip(ch["ssn"], ch["dsn"], ch["Label"]))
            att = ch[ch["Label"] == 1]
            pair_cat.update(zip(att["ssn"], att["dsn"], att["cat"]))
            attack_src_hosts.update(att["srcip"].str.strip())
            attack_dst_hosts.update(att["dstip"].str.strip())
            ben = ch[ch["Label"] == 0]
            for s, d, svc, dp in zip(ben["ssn"], ben["dsn"], ben["service"], ben["dport"]):
                key = svc.strip() if svc.strip() not in ("-", "") else "port:%d" % dp
                svc_by_pair[(s, d)][key] += 1
            for ip, t in zip(ben["srcip"].str.strip(), ben["Stime"]):
                if ip not in first_seen or t < first_seen[ip]:
                    first_seen[ip] = t
            hr = ((ch["Stime"] // 3600)).astype(int)
            for h, c in zip(hr, ch["cat"]):
                cat_hour[h][c] += 1
        per_file[os.path.basename(path)] = n_file
        rows += n_file
        print("read", os.path.basename(path), n_file, "rows", flush=True)

    for ip, t in first_seen.items():
        benign_new_host_day[int((t - tmin) // 86400)] += 1

    out = {
        "rows": rows,
        "rows_per_file": per_file,
        "time_range_unix": [tmin, tmax],
        "duration_hours": round((tmax - tmin) / 3600, 2),
        "category_counts": dict(cat.most_common()),
        "hosts_per_subnet": {k: len(v) for k, v in sorted(hosts.items(), key=lambda x: -len(x[1]))[:25]},
        "flows_by_subnet_pair_label": [[s, d, int(l), n] for (s, d, l), n in pair.most_common(40)],
        "attack_cats_by_subnet_pair": [[s, d, c, n] for (s, d, c), n in pair_cat.most_common(40)],
        "top_benign_services_by_pair": {
            "%s -> %s" % k: dict(v.most_common(12))
            for k, v in sorted(svc_by_pair.items(), key=lambda x: -sum(x[1].values()))[:10]
        },
        "top_attack_src_hosts": dict(attack_src_hosts.most_common(15)),
        "top_attack_dst_hosts": dict(attack_dst_hosts.most_common(15)),
        "benign_hosts_first_seen_by_day": dict(sorted(benign_new_host_day.items())),
        "hours_with_traffic": len(cat_hour),
        "category_by_hour": {str(h): dict(c) for h, c in sorted(cat_hour.items())},
    }
    with open(args.out, "w") as f:
        json.dump(out, f, indent=1, default=str)

    # Short printed summary (category_by_hour stays in the JSON).
    print("\n===== RESULT =====")
    for k, v in out.items():
        if k != "category_by_hour":
            print(k + ":", json.dumps(v, default=str))
    print("\nFull profile written to", args.out)


if __name__ == "__main__":
    main()
