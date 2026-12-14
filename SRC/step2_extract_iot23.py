"""IoT-23 Step 2: build one home-LAN capture from scenarios 34-1 and 36-1.

Both captures come from 192.168.1.0/24 behind gateway 192.168.1.1, with different infected
devices (.195 in 34-1, .198 in 36-1), recorded over overlapping days. The script streams the two
conn.log.labeled members out of iot_23_datasets_small.tar.gz (no extraction), keeps the time
window both captures cover, and writes:

  iot23_lan.csv.gz      one row per flow (columns below), both scenarios merged
  step2_summary_iot23.json
      - window, rows per scenario, hourly counts per (label, detailed label)
      - rule keys (src role, dst, proto, service) with benign and malicious counts per hour
Roles: the two devices -> "device" (their address is kept as a destination), 192.168.1.1 ->
"gateway", other addresses -> "external", multicast / broadcast by prefix.

Usage:
    python step2_extract_iot23.py --archive "PATH\\TO\\iot_23_datasets_small.tar.gz"
"""
import argparse
import gzip
import io
import json
import tarfile
import time
from collections import Counter, defaultdict

import pandas as pd

SCENARIOS = ["CTU-IoT-Malware-Capture-34-1", "CTU-IoT-Malware-Capture-36-1"]
FIELDS = ["ts", "uid", "orig_h", "orig_p", "resp_h", "resp_p", "proto", "service", "duration",
          "orig_bytes", "resp_bytes", "conn_state", "local_orig", "local_resp", "missed_bytes",
          "history", "orig_pkts", "orig_ip_bytes", "resp_pkts", "resp_ip_bytes", "tail"]
KEEP = ["ts", "orig_h", "orig_p", "resp_h", "resp_p", "proto", "service", "duration", "orig_bytes",
        "resp_bytes", "conn_state", "orig_pkts", "orig_ip_bytes", "resp_pkts", "resp_ip_bytes"]
DEVICES = {"192.168.1.195", "192.168.1.198"}
GATEWAY = "192.168.1.1"


class _Raw(io.RawIOBase):
    def __init__(self, f):
        self.f = f

    def readable(self):
        return True

    def seekable(self):
        return False

    def readinto(self, b):
        data = self.f.read(len(b))
        b[:len(data)] = data
        return len(data)


def text_stream(f):
    return io.TextIOWrapper(io.BufferedReader(_Raw(f), 1 << 20), encoding="utf-8", errors="replace")


def role(ip):
    if ip in DEVICES:
        return "device"
    if ip == GATEWAY:
        return "gateway"
    if ip.startswith(("224.", "239.", "ff0")):
        return "multicast"
    if ip == "255.255.255.255" or ip == "192.168.1.255":
        return "broadcast"
    return "external"


def dst_key(ip):
    r = role(ip)
    return ip if r in ("device", "gateway") else r


def service(proto, port):
    if proto == "icmp":
        return "icmp:%s" % port          # Zeek keeps the ICMP type/code in the port fields
    try:
        p = int(port)
    except ValueError:
        return "port:?"
    return "port:%d" % p if p <= 49151 else "port:ephemeral"


# Shared window of the two captures (from step 1: 34-1 starts 2018-12-21 14:50:16 UTC,
# 36-1 ends 2018-12-22 12:36:39 UTC).
WINDOW = (1545403816.8709, 1545482199.2681)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--archive", required=True)
    ap.add_argument("--chunksize", type=int, default=1_000_000)
    args = ap.parse_args()
    t0 = time.time()
    lo, hi = WINDOW
    rows = Counter()
    labels = Counter()
    hourly = defaultdict(Counter)
    keys = defaultdict(lambda: {"benign": Counter(), "malicious": Counter()})
    seen = set()
    first = True
    with gzip.open("iot23_lan.csv.gz", "wt", newline="") as out_f, tarfile.open(args.archive, "r|gz") as tar:
        for m in tar:
            sc = next((s for s in SCENARIOS if s in m.name), None)
            if not sc or not m.isfile() or "conn.log.labeled" not in m.name:
                continue
            print("reading %s (%.1f MB) ..." % (sc, m.size / 1e6), flush=True)
            for ch in pd.read_csv(text_stream(tar.extractfile(m)), sep="\t", comment="#", header=None,
                                  names=FIELDS, dtype=str, chunksize=args.chunksize, na_filter=False,
                                  on_bad_lines="skip"):
                t = pd.to_numeric(ch["ts"], errors="coerce")
                ok = t.notna() & (t >= lo) & (t <= hi)
                ch, t = ch[ok], t[ok]
                if not len(ch):
                    continue
                tail = ch["tail"].str.split(r"\s+", n=2, expand=True).reindex(columns=[0, 1, 2]).fillna("-")
                x = ch[KEEP].copy()
                x["label"] = tail[1].str.strip().str.capitalize().to_numpy()
                x["detailed"] = tail[2].str.strip().to_numpy()
                x["scenario"] = sc
                x.to_csv(out_f, index=False, header=first)
                first = False
                rows[sc] += len(x)
                hour = ((t - lo) // 3600).astype(int).to_numpy()
                for (h, l, d), n in x.groupby([hour, x["label"], x["detailed"]]).size().items():
                    hourly[int(h)]["%s|%s" % (l, d)] += int(n)
                    labels["%s|%s" % (l, d)] += int(n)
                key = (x["orig_h"].map(role) + "|" + x["resp_h"].map(dst_key) + "|" + x["proto"] + "|"
                       + pd.Series([service(p, q) for p, q in zip(x["proto"], x["resp_p"])], index=x.index))
                mal = x["label"].eq("Malicious")
                g = pd.DataFrame({"k": key.to_numpy(), "m": mal.to_numpy(), "h": hour})
                for (k, m_, h), n in g.groupby(["k", "m", "h"]).size().items():
                    keys[k]["malicious" if m_ else "benign"][int(h)] += int(n)
                print("  %s: %d rows kept (%.0fs)" % (sc, rows[sc], time.time() - t0), flush=True)
            seen.add(sc)
            if seen == set(SCENARIOS):
                break
    missing = [s for s in SCENARIOS if s not in seen]
    if missing:
        raise SystemExit("not found in the archive: %s" % missing)
    out = {"window": [pd.to_datetime(lo, unit="s").isoformat(), pd.to_datetime(hi, unit="s").isoformat()],
           "window_start_epoch": lo, "window_hours": round((hi - lo) / 3600, 2),
           "rows_in_window": dict(rows), "labels": dict(labels.most_common()),
           "hourly": {h: dict(c) for h, c in sorted(hourly.items())},
           "keys": {k: {"benign_total": sum(v["benign"].values()), "malicious_total": sum(v["malicious"].values()),
                        "benign_by_hour": dict(sorted(v["benign"].items())),
                        "malicious_by_hour": dict(sorted(v["malicious"].items()))}
                    for k, v in sorted(keys.items(), key=lambda kv: -sum(kv[1]["benign"].values()))},
           "seconds": round(time.time() - t0, 1)}
    json.dump(out, open("step2_summary_iot23.json", "w"), indent=1)
    print("\n===== RESULT =====")
    print(json.dumps({k: out[k] for k in ("window", "window_hours", "rows_in_window", "labels", "seconds")}))
    print("keys: %d | benign keys: %d | malicious keys: %d" % (
        len(keys), sum(1 for v in keys.values() if v["benign"]), sum(1 for v in keys.values() if v["malicious"])))


if __name__ == "__main__":
    main()
