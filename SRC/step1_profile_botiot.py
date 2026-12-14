"""Step 1 (Bot-IoT): profile the full Bot-IoT CSVs (UNSW_2018_IoT_Botnet_Dataset_<n>.csv).

Streams every file in chunks and prints a compact summary used to design the policy (E_t, theta*).

Usage:
    python step1_profile_botiot.py --data-dir "PATH\\TO\\Entire Dataset" [--max-files 0]
"""
import argparse
import glob
import json
import os
import re
from collections import Counter, defaultdict

import pandas as pd

DEFAULT = ["pkSeqID", "stime", "flgs", "proto", "saddr", "sport", "daddr", "dport", "pkts", "bytes",
           "state", "ltime", "seq", "dur", "mean", "stddev", "smac", "dmac", "sum", "min", "max",
           "soui", "doui", "sco", "dco", "spkts", "dpkts", "sbytes", "dbytes", "rate", "srate",
           "drate", "attack", "category", "subcategory"]
USE = ["stime", "proto", "saddr", "daddr", "dport", "attack", "category", "subcategory"]


def names(data_dir):
    p = glob.glob(os.path.join(data_dir, "*Feature_Names*.csv"))
    if p:
        txt = open(p[0], encoding="latin-1").read().replace("\n", ",").replace(";", ",")
        n = [x.strip().strip('"') for x in txt.split(",") if x.strip()]
        if len(n) >= 30:
            return n
    return DEFAULT


def subnet(ip):
    ip = str(ip).strip()
    if ":" in ip:
        return "ipv6"
    p = ip.split(".")
    return ".".join(p[:3]) + ".0/24" if len(p) == 4 else "other"


def port(v):
    s = str(v).strip()
    try:
        return int(s, 16) if s.lower().startswith("0x") else int(float(s))
    except ValueError:
        return -1


def svc(proto, dport):
    if dport < 0:
        return "%s/?" % proto
    return "%s/%d" % (proto, dport) if dport <= 49151 else "%s/ephemeral" % proto


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data-dir", required=True)
    ap.add_argument("--out", default="profile_botiot.json")
    ap.add_argument("--chunksize", type=int, default=1_000_000)
    ap.add_argument("--max-files", type=int, default=0, help="0 = all files")
    args = ap.parse_args()

    files = glob.glob(os.path.join(args.data_dir, "UNSW_2018_IoT_Botnet_Dataset_*.csv"))
    files = sorted([f for f in files if re.search(r"_(\d+)\.csv$", f)],
                   key=lambda f: int(re.search(r"_(\d+)\.csv$", f).group(1)))
    if args.max_files:
        files = files[: args.max_files]
    if not files:
        raise SystemExit("No UNSW_2018_IoT_Botnet_Dataset_<n>.csv files in " + args.data_dir)
    cols = names(args.data_dir)
    print("columns:", cols, flush=True)

    rows, tmin, tmax = 0, float("inf"), float("-inf")
    cat, sub = Counter(), Counter()
    hosts = defaultdict(set)
    pair = Counter()
    pair_cat = Counter()
    ben_svc = defaultdict(Counter)
    att_src, att_dst = Counter(), Counter()
    ben_src, ben_dst = Counter(), Counter()
    hour_cat = defaultdict(Counter)
    first_seen = {}
    for i, path in enumerate(files, 1):
        for ch in pd.read_csv(path, header=None, names=cols, usecols=USE, dtype=str,
                              chunksize=args.chunksize, encoding="latin-1", low_memory=False):
            ch["stime"] = pd.to_numeric(ch["stime"], errors="coerce")
            ch = ch.dropna(subset=["stime"])
            ch["attack"] = pd.to_numeric(ch["attack"], errors="coerce").fillna(1).astype(int)
            ch["saddr"] = ch["saddr"].astype(str).str.strip()
            ch["daddr"] = ch["daddr"].astype(str).str.strip()
            ch["cat"] = ch["category"].astype(str).str.strip()
            ch.loc[ch["attack"] == 0, "cat"] = "Normal"
            ch["ssn"] = ch["saddr"].map(subnet)
            ch["dsn"] = ch["daddr"].map(subnet)
            rows += len(ch)
            tmin, tmax = min(tmin, ch["stime"].min()), max(tmax, ch["stime"].max())
            cat.update(ch["cat"])
            sub.update(ch["category"].astype(str).str.strip() + "/" + ch["subcategory"].astype(str).str.strip())
            for sn, g in ch.groupby("ssn")["saddr"]:
                hosts[sn].update(g.unique())
            for sn, g in ch.groupby("dsn")["daddr"]:
                hosts[sn].update(g.unique())
            pair.update(zip(ch["ssn"], ch["dsn"], ch["attack"]))
            att = ch[ch["attack"] == 1]
            pair_cat.update(zip(att["ssn"], att["dsn"], att["cat"]))
            att_src.update(att["saddr"])
            att_dst.update(att["daddr"])
            ben = ch[ch["attack"] == 0]
            ben_src.update(ben["saddr"])
            ben_dst.update(ben["daddr"])
            for s, d, p, dp in zip(ben["ssn"], ben["dsn"], ben["proto"], ben["dport"]):
                ben_svc[(s, d)][svc(str(p).strip(), port(dp))] += 1
            hrs = (ch["stime"] // 3600).astype(int)
            for (h, c), n in Counter(zip(hrs, ch["cat"])).items():
                hour_cat[h][c] += n
            for col in ("saddr", "daddr"):
                g = ch.groupby(col)["stime"].min()
                for ip, t in g.items():
                    if ip not in first_seen or t < first_seen[ip]:
                        first_seen[ip] = t
        print("file %d/%d done: %s | rows so far %d" % (i, len(files), os.path.basename(path), rows), flush=True)

    hrs = sorted(hour_cat)
    sessions, cur = [], [hrs[0]]
    for h in hrs[1:]:
        if h - cur[-1] > 6:
            sessions.append(cur)
            cur = [h]
        else:
            cur.append(h)
    sessions.append(cur)
    out = {
        "files": len(files), "rows": rows, "time_range_unix": [tmin, tmax],
        "active_hours": len(hrs),
        "sessions": [{"start_hour_abs": s[0], "active_hours": len(s),
                      "categories": dict(sum((hour_cat[h] for h in s), Counter()))} for s in sessions],
        "category_counts": dict(cat.most_common()),
        "subcategory_counts": dict(sub.most_common(20)),
        "hosts_per_subnet": {k: len(v) for k, v in sorted(hosts.items(), key=lambda x: -len(x[1]))[:15]},
        "flows_by_subnet_pair_label": [[s, d, int(l), n] for (s, d, l), n in pair.most_common(25)],
        "attack_cats_by_subnet_pair": [[s, d, c, n] for (s, d, c), n in pair_cat.most_common(25)],
        "top_benign_services_by_pair": {"%s -> %s" % k: dict(v.most_common(12))
                                        for k, v in sorted(ben_svc.items(), key=lambda x: -sum(x[1].values()))[:8]},
        "top_attack_src_hosts": dict(att_src.most_common(12)),
        "top_attack_dst_hosts": dict(att_dst.most_common(12)),
        "top_benign_src_hosts": dict(ben_src.most_common(15)),
        "top_benign_dst_hosts": dict(ben_dst.most_common(15)),
    }
    json.dump(out, open(args.out, "w"), indent=1, default=str)
    print("\n===== RESULT =====")
    for k, v in out.items():
        print(k + ":", json.dumps(v, default=str))


if __name__ == "__main__":
    main()
