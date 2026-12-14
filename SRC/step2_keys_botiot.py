"""Bot-IoT Step 2: rule keys per session for policy design (one pass over the full dataset).

Rule key = (source role, destination, protocol, service). Destinations on the LAN keep their host
address; other destinations use their role. Roles follow the documented Bot-IoT testbed.

Writes keys_botiot.csv.gz with normal and attack counts per session (S0..S5) and the main attack
category of each key. The policy analysis is done on this file.

Usage:
    python step2_keys_botiot.py --data-dir "PATH\\TO\\Entire Dataset"
"""
import argparse
import glob
import gzip
import csv
import json
import os
import re
from collections import Counter, defaultdict

import pandas as pd

DEFAULT = ["pkSeqID", "stime", "flgs", "proto", "saddr", "sport", "daddr", "dport", "pkts", "bytes",
           "state", "ltime", "seq", "dur", "mean", "stddev", "smac", "dmac", "sum", "min", "max",
           "soui", "doui", "sco", "dco", "spkts", "dpkts", "sbytes", "dbytes", "rate", "srate",
           "drate", "attack", "category", "subcategory"]
USE = ["stime", "proto", "saddr", "daddr", "dport", "attack", "category"]
PEERS = {"192.168.100.147", "192.168.100.148", "192.168.100.149", "192.168.100.150"}
SESSION_GAP_HOURS = 6


def names(data_dir):
    p = glob.glob(os.path.join(data_dir, "*Feature_Names*.csv"))
    if p:
        txt = open(p[0], encoding="latin-1").read().replace("\n", ",").replace(";", ",")
        n = [x.strip().strip('"') for x in txt.split(",") if x.strip()]
        if len(n) >= 30:
            return n
    return DEFAULT


def role(ip):
    if ip in PEERS:
        return "peer"
    if ip == "192.168.100.1":
        return "gateway"
    if ip.endswith(".255") or ip == "255.255.255.255":
        return "broadcast"
    if ip.startswith("192.168.100."):
        return "device"
    if ip.startswith("224.") or ip.startswith("239.") or ip.lower().startswith("ff0"):
        return "multicast"
    if ip.lower().startswith("fe80"):
        return "linklocal"
    if ":" in ip:
        return "ipv6"
    return "internet"


def dst_key(ip, r):
    return ip if r in ("peer", "gateway", "device") else r


def port(v):
    s = str(v).strip()
    try:
        return int(s, 16) if s.lower().startswith("0x") else int(float(s))
    except ValueError:
        return -1


def svc(dp):
    if dp < 0:
        return "port:?"
    return "port:%d" % dp if dp <= 49151 else "port:ephemeral"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data-dir", required=True)
    ap.add_argument("--chunksize", type=int, default=1_000_000)
    ap.add_argument("--max-files", type=int, default=0)
    args = ap.parse_args()
    files = glob.glob(os.path.join(args.data_dir, "UNSW_2018_IoT_Botnet_Dataset_*.csv"))
    files = sorted([f for f in files if re.search(r"_(\d+)\.csv$", f)],
                   key=lambda f: int(re.search(r"_(\d+)\.csv$", f).group(1)))
    if args.max_files:
        files = files[: args.max_files]
    cols = names(args.data_dir)

    counts = defaultdict(Counter)       # key -> Counter((hour, cat))
    for i, path in enumerate(files, 1):
        for ch in pd.read_csv(path, header=None, names=cols, usecols=USE, dtype=str,
                              chunksize=args.chunksize, encoding="latin-1", low_memory=False):
            ch["stime"] = pd.to_numeric(ch["stime"], errors="coerce")
            ch = ch.dropna(subset=["stime"])
            att = pd.to_numeric(ch["attack"], errors="coerce").fillna(1).astype(int)
            cat = ch["category"].astype(str).str.strip().where(att == 1, "Normal")
            s = ch["saddr"].astype(str).str.strip()
            d = ch["daddr"].astype(str).str.strip()
            sr = s.map(role)
            dr = d.map(role)
            dk = [dst_key(x, r) for x, r in zip(d, dr)]
            sv = ch["dport"].map(port).map(svc)
            pr = ch["proto"].astype(str).str.strip()
            hr = (ch["stime"] // 3600).astype(int)
            grp = pd.DataFrame({"sr": sr, "dk": dk, "pr": pr, "sv": sv, "hr": hr, "cat": cat})
            for (a, b, c, e, h, k), n in grp.value_counts().items():
                counts[(a, b, c, e)][(h, k)] += n
        print("file %d/%d done (%d keys so far)" % (i, len(files), len(counts)), flush=True)

    hours = sorted({h for c in counts.values() for (h, _) in c})
    sess, s, prev = {}, 0, hours[0]
    for h in hours:
        if h - prev > SESSION_GAP_HOURS:
            s += 1
        sess[h] = s
        prev = h
    nS = s + 1
    with gzip.open("keys_botiot.csv.gz", "wt", newline="") as f:
        w = csv.writer(f)
        w.writerow(["src_role", "dst", "proto", "service"] + ["n_s%d" % i for i in range(nS)]
                   + ["a_s%d" % i for i in range(nS)] + ["attack_cats"])
        for k, c in counts.items():
            n = [0] * nS
            a = [0] * nS
            cats = Counter()
            for (h, ct), v in c.items():
                if ct == "Normal":
                    n[sess[h]] += v
                else:
                    a[sess[h]] += v
                    cats[ct] += v
            w.writerow(list(k) + n + a + [";".join("%s=%d" % kv for kv in cats.most_common())])
    summary = {"keys": len(counts), "sessions": nS,
               "session_start_hours": [min(h for h in hours if sess[h] == i) for i in range(nS)]}
    print("\n===== RESULT =====")
    print(json.dumps(summary))
    print("Attach keys_botiot.csv.gz")


if __name__ == "__main__":
    main()
