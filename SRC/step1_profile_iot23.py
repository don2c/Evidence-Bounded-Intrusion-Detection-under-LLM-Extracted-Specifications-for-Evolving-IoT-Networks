"""IoT-23 Step 1: profile every scenario straight from iot_23_datasets_small.tar.gz (no extraction).

Each scenario is one capture (CTU-IoT-Malware-Capture-N-M or CTU-Honeypot-Capture-N-M) with a
Zeek conn.log.labeled. The script streams the archive member by member and reports, per scenario:
  rows, time span and hours covered, label and detailed-label counts,
  internal hosts (private addresses), the hosts that originate malicious flows,
  the top responder services in benign traffic,
  key-level overlap: (source, destination, protocol, responder port) keys used by both benign and
  malicious flows, where internal addresses keep their identity and others become "external".

Usage:
    python step1_profile_iot23.py --archive "PATH\\TO\\iot_23_datasets_small.tar.gz"
Output: profile_iot23.json (and a short table on screen)
"""
import argparse
import io
import ipaddress
import json
import tarfile
import time
from collections import Counter

import pandas as pd

FIELDS = ["ts", "uid", "orig_h", "orig_p", "resp_h", "resp_p", "proto", "service", "duration",
          "orig_bytes", "resp_bytes", "conn_state", "local_orig", "local_resp", "missed_bytes",
          "history", "orig_pkts", "orig_ip_bytes", "resp_pkts", "resp_ip_bytes", "tail"]
USE = ["ts", "orig_h", "resp_h", "resp_p", "proto", "tail"]


def private(ip):
    try:
        a = ipaddress.ip_address(ip)
        return a.is_private and not (a.is_multicast or a.is_link_local or a.is_loopback or a.is_unspecified)
    except ValueError:
        return False


class _Raw(io.RawIOBase):
    """Read-only, non-seekable view of a streamed tar member (pandas needs a plain stream)."""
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


def scenario_of(name):
    parts = name.replace("\\", "/").split("/")
    for p in parts:
        if p.startswith("CTU-"):
            return p
    return parts[-2] if len(parts) > 1 else name


def profile_member(fobj, chunksize):
    rows = 0
    tmin = tmax = None
    labels, detailed, hours = Counter(), Counter(), set()
    mal_src, int_hosts = Counter(), set()
    key_b, key_m, svc_b = Counter(), Counter(), Counter()
    priv_cache = {}

    def P(ip):
        v = priv_cache.get(ip)
        if v is None:
            v = priv_cache[ip] = private(ip)
        return v

    reader = pd.read_csv(fobj, sep="\t", comment="#", header=None, names=FIELDS, usecols=USE,
                         dtype=str, chunksize=chunksize, na_filter=False, on_bad_lines="skip",
                         engine="c")
    for ch in reader:
        ts = pd.to_numeric(ch["ts"], errors="coerce")
        ok = ts.notna()
        ch, ts = ch[ok], ts[ok]
        if not len(ch):
            continue
        rows += len(ch)
        tmin = ts.min() if tmin is None else min(tmin, ts.min())
        tmax = ts.max() if tmax is None else max(tmax, ts.max())
        hours.update((ts // 3600).astype("int64").unique().tolist())
        tail = ch["tail"].str.split(r"\s+", n=2, expand=True).reindex(columns=[0, 1, 2]).fillna("-")
        lab = tail[1].str.strip()
        det = tail[2].str.strip()
        labels.update(lab.value_counts().to_dict())
        detailed.update((lab + "|" + det).value_counts().to_dict())
        mal = lab.str.lower().eq("malicious")
        src = ch["orig_h"].where(ch["orig_h"].map(P), "external")
        dst = ch["resp_h"].where(ch["resp_h"].map(P), "external")
        int_hosts.update(src[src != "external"].unique().tolist())
        int_hosts.update(dst[dst != "external"].unique().tolist())
        key = src + "|" + dst + "|" + ch["proto"] + "|" + ch["resp_p"]
        key_m.update(key[mal].value_counts().to_dict())
        key_b.update(key[~mal].value_counts().to_dict())
        mal_src.update(ch.loc[mal, "orig_h"].value_counts().to_dict())
        svc_b.update((dst[~mal] + "|" + ch.loc[~mal, "proto"] + "|" + ch.loc[~mal, "resp_p"]).value_counts().to_dict())
    shared = set(key_m) & set(key_b)
    m_total = sum(key_m.values())
    return {
        "rows": rows,
        "start": None if tmin is None else pd.to_datetime(tmin, unit="s").isoformat(),
        "end": None if tmax is None else pd.to_datetime(tmax, unit="s").isoformat(),
        "hours_with_traffic": len(hours),
        "labels": dict(labels.most_common()),
        "detailed_labels": dict(detailed.most_common(12)),
        "internal_hosts": len(int_hosts),
        "internal_hosts_list": sorted(int_hosts)[:30],
        "malicious_sources_top": dict(mal_src.most_common(8)),
        "benign_services_top": dict(svc_b.most_common(15)),
        "keys_benign": len(key_b), "keys_malicious": len(key_m), "keys_shared": len(shared),
        "malicious_flows_on_shared_keys_pct": round(100 * sum(key_m[k] for k in shared) / m_total, 2) if m_total else None,
        "shared_keys_top": {k: [key_m[k], key_b[k]] for k in sorted(shared, key=lambda k: -key_m[k])[:8]},
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--archive", required=True)
    ap.add_argument("--chunksize", type=int, default=1_000_000)
    args = ap.parse_args()
    t0 = time.time()
    out = {}
    with tarfile.open(args.archive, "r|gz") as tar:          # streaming: one pass, no extraction
        for m in tar:
            if not m.isfile() or "conn.log.labeled" not in m.name:
                continue
            sc = scenario_of(m.name)
            print("profiling %s (%.1f MB) ..." % (sc, m.size / 1e6), flush=True)
            out[sc] = profile_member(text_stream(tar.extractfile(m)), args.chunksize)
            r = out[sc]
            print("  rows %d | labels %s | internal hosts %d | malicious on shared keys %s%% | %.0fs"
                  % (r["rows"], r["labels"], r["internal_hosts"], r["malicious_flows_on_shared_keys_pct"],
                     time.time() - t0), flush=True)
            json.dump(out, open("profile_iot23.json", "w"), indent=1)   # keep partial results
    print("\n===== RESULT =====")
    print("%-34s %12s %10s %10s %6s %8s %9s" % ("scenario", "rows", "benign", "malicious", "hosts", "hours", "shared%"))
    for sc, r in sorted(out.items()):
        lab = {k.lower(): v for k, v in r["labels"].items()}
        print("%-34s %12d %10d %10d %6d %8d %9s" % (sc, r["rows"], lab.get("benign", 0), lab.get("malicious", 0),
                                                    r["internal_hosts"], r["hours_with_traffic"],
                                                    r["malicious_flows_on_shared_keys_pct"]))
    print("total seconds: %.0f" % (time.time() - t0))


if __name__ == "__main__":
    main()
