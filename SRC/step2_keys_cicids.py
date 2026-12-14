"""CICIDS2018 Step 2: rule keys per session for policy design (20-02-2018 file).

Rule key = (source role, destination, protocol, service).
Roles follow the documented CSE-CIC-IDS2018 victim network (AWS VPC 172.31.0.0/16):
  named infrastructure keeps its address: VPC DNS resolver 172.31.0.2, instance metadata
  169.254.169.254, web server 172.31.69.25, proxy 172.31.64.103;
  other internal hosts use their department subnet role (lan64 ... lan69);
  everything else is external, multicast or broadcast.
Sessions: S0 = before --split-hour (default 08:00), S1 = from it on (the day has a traffic gap
at 06:00-07:59).

Writes keys_cicids.csv.gz with benign and attack flow counts, and distinct source hosts, per session.

Usage:
    python step2_keys_cicids.py --file "PATH\\TO\\Thuesday-20-02-2018_TrafficForML_CICFlowMeter.csv"
"""
import argparse
import csv
import gzip
import json
import time
from collections import defaultdict

import pandas as pd

COLS = ["Src IP", "Dst IP", "Dst Port", "Protocol", "Timestamp", "Label"]
NAMED = {"172.31.0.2": "dns", "169.254.169.254": "metadata", "172.31.69.25": "webserver",
         "172.31.64.103": "proxy"}


def role(ip):
    if ip in NAMED:
        return NAMED[ip]
    if ip.startswith("172.31."):
        parts = ip.split(".")
        return "lan%s" % parts[2] if len(parts) == 4 and 64 <= int(parts[2]) <= 69 else "vpc"
    if ip.startswith(("224.", "239.")):
        return "multicast"
    if ip == "255.255.255.255":
        return "broadcast"                       # x.x.x.255 can be an ordinary host in a /16 or /20
    if ip.startswith("169.254."):
        return "linklocal"
    return "external"


def dst_key(ip):
    return ip if ip in NAMED else role(ip)


def service(proto, port):
    if proto == "0":
        return "noport"
    try:
        p = int(float(port))
    except ValueError:
        return "port:?"
    return "port:%d" % p if p <= 49151 else "port:ephemeral"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--file", required=True)
    ap.add_argument("--split-hour", type=int, default=8)
    ap.add_argument("--chunksize", type=int, default=1_000_000)
    args = ap.parse_args()
    t0 = time.time()
    cnt = defaultdict(lambda: [0, 0, 0, 0])            # key -> [benign s0, benign s1, attack s0, attack s1]
    srcs = defaultdict(lambda: (set(), set()))          # key -> benign source hosts per session
    rows = 0
    reader = pd.read_csv(args.file, usecols=lambda c: c.strip() in COLS, dtype=str,
                         chunksize=args.chunksize, low_memory=False)
    for i, ch in enumerate(reader):
        ch.columns = [c.strip() for c in ch.columns]
        ch = ch[ch["Label"].astype(str).str.strip() != "Label"]
        for c in COLS:
            ch[c] = ch[c].astype(str).str.strip()
        ts = pd.to_datetime(ch["Timestamp"], format="%d/%m/%Y %H:%M:%S", errors="coerce")
        ch = ch.assign(sess=(ts.dt.hour >= args.split_hour).astype(int)).dropna(subset=["Timestamp"])
        rows += len(ch)
        sr = ch["Src IP"].map(role)
        dk = ch["Dst IP"].map(dst_key)
        sv = [service(p, q) for p, q in zip(ch["Protocol"], ch["Dst Port"])]
        k = pd.DataFrame({"src_role": sr, "dst": dk, "proto": ch["Protocol"], "service": sv,
                          "sess": ch["sess"], "att": (ch["Label"] != "Benign").astype(int), "src": ch["Src IP"]})
        for (a, b, c, d, s, at), n in k.groupby(["src_role", "dst", "proto", "service", "sess", "att"]).size().items():
            cnt[(a, b, c, d)][2 * at + s] += int(n)
        ben = k[k["att"] == 0].drop_duplicates(["src_role", "dst", "proto", "service", "sess", "src"])
        for a, b, c, d, s, src in ben[["src_role", "dst", "proto", "service", "sess", "src"]].itertuples(index=False):
            srcs[(a, b, c, d)][s].add(src)
        print("chunk %d: %d rows, %d keys (%.0fs)" % (i + 1, rows, len(cnt), time.time() - t0), flush=True)

    with gzip.open("keys_cicids.csv.gz", "wt", newline="") as f:
        w = csv.writer(f)
        w.writerow(["src_role", "dst", "proto", "service", "n_s0", "n_s1", "a_s0", "a_s1", "src_s0", "src_s1"])
        for key, v in sorted(cnt.items()):
            s0, s1 = srcs[key] if key in srcs else (set(), set())
            w.writerow(list(key) + v + [len(s0), len(s1)])
    att = {"%s|%s|%s|%s" % k: v[2:] + v[:2] for k, v in cnt.items() if v[2] or v[3]}
    out = {"rows": rows, "keys": len(cnt), "attack_keys_[a_s0,a_s1,n_s0,n_s1]": att,
           "seconds": round(time.time() - t0, 1)}
    print("\n===== RESULT =====")
    print(json.dumps(out))


if __name__ == "__main__":
    main()
