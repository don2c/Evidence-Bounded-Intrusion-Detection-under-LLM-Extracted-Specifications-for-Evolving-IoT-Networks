"""CICIDS2018 Step 1: profile the 20-02-2018 CICFlowMeter file (the day file that keeps IPs).

Reports what the semi-synthetic setup needs:
  - rows, labels, time span (hour-by-hour benign/attack counts, to choose sessions)
  - address layout: internal (172.31.x.x) vs external hosts, /24 prefixes, top hosts
  - attackers and victims, and whether attackers also send benign traffic
  - key-level overlap: (src role, dst IP, protocol, dst port) keys seen in both attack and
    benign flows, which bounds the recall a policy monitor can reach
  - the main internal services (dst IP, protocol, port) in benign traffic

Usage:
    python step1_profile_cicids.py --file "PATH\\TO\\Thuesday-20-02-2018_TrafficForML_CICFlowMeter.csv"
Output: profile_cicids.json
"""
import argparse
import json
import time
from collections import Counter, defaultdict

import pandas as pd

COLS = ["Src IP", "Dst IP", "Dst Port", "Protocol", "Timestamp", "Label"]
INTERNAL = ("172.31.", "10.", "192.168.")


def role(ip):
    if ip.startswith(INTERNAL):
        return "internal"
    if ip.startswith(("224.", "239.", "255.")) or ip.endswith(".255"):
        return "broadcast_multicast"
    return "external"


def p24(ip):
    return ".".join(ip.split(".")[:3]) + ".0/24" if ip.count(".") == 3 else ip


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--file", required=True)
    ap.add_argument("--chunksize", type=int, default=1_000_000)
    ap.add_argument("--max-chunks", type=int, default=0)
    args = ap.parse_args()
    t0 = time.time()

    rows = headers = bad_time = 0
    labels = Counter()
    hour = defaultdict(Counter)                    # hour -> Counter(label)
    prefix = defaultdict(Counter)                  # 'src'/'dst' -> Counter(/24 + benign/attack)
    host_src, host_dst = defaultdict(Counter), defaultdict(Counter)
    attack_src_labels = defaultdict(Counter)
    key_b, key_a = Counter(), Counter()
    svc_b = Counter()
    proto = Counter()
    tmin, tmax = {}, {}

    reader = pd.read_csv(args.file, usecols=lambda c: c.strip() in COLS, dtype=str,
                         chunksize=args.chunksize, low_memory=False)
    for i, ch in enumerate(reader):
        ch.columns = [c.strip() for c in ch.columns]
        hdr = ch["Label"].astype(str).str.strip() == "Label"
        headers += int(hdr.sum())
        ch = ch[~hdr]
        ch = ch.assign(**{c: ch[c].astype(str).str.strip() for c in COLS})
        ts = pd.to_datetime(ch["Timestamp"], format="%d/%m/%Y %H:%M:%S", errors="coerce")
        bad_time += int(ts.isna().sum())
        ch = ch.assign(ts=ts).dropna(subset=["ts"])
        rows += len(ch)
        lab = ch["Label"]
        labels.update(lab.value_counts().to_dict())
        isatt = lab != "Benign"
        for (h, l), n in ch.groupby([ch["ts"].dt.floor("h").astype(str), lab]).size().items():
            hour[h][l] += int(n)
        for l, g in ch.groupby(lab)["ts"]:
            tmin[l] = min(tmin.get(l, g.min()), g.min())
            tmax[l] = max(tmax.get(l, g.max()), g.max())
        proto.update(ch["Protocol"].value_counts().to_dict())
        cls = isatt.map({True: "attack", False: "benign"})
        for side, col in (("src", "Src IP"), ("dst", "Dst IP")):
            prefix[side].update((ch[col].map(p24) + "|" + cls).value_counts().to_dict())
        for c, g in ch.groupby(cls):
            host_src[c].update(g["Src IP"].value_counts().to_dict())
            host_dst[c].update(g["Dst IP"].value_counts().to_dict())
        a = ch[isatt]
        for (s, l), n in a.groupby(["Src IP", "Label"]).size().items():
            attack_src_labels[s][l] += int(n)
        key = ch["Src IP"].map(role) + "|" + ch["Dst IP"] + "|" + ch["Protocol"] + "|" + ch["Dst Port"]
        key_a.update(key[isatt].value_counts().to_dict())
        key_b.update(key[~isatt].value_counts().to_dict())
        b = ch[~isatt & ch["Dst IP"].map(role).eq("internal")]
        svc_b.update((b["Dst IP"] + "|" + b["Protocol"] + "|" + b["Dst Port"]).value_counts().to_dict())
        print("chunk %d: %d rows so far (%.0fs)" % (i + 1, rows, time.time() - t0), flush=True)
        if args.max_chunks and i + 1 >= args.max_chunks:
            break

    attackers = set(attack_src_labels)
    attacker_benign = Counter({s: host_src["benign"][s] for s in attackers if host_src["benign"][s]})
    shared = set(key_a) & set(key_b)
    att_flows_shared = sum(key_a[k] for k in shared)
    victims = Counter()
    for k, n in key_a.items():
        victims[k.split("|")[1]] += n
    internal_hosts = {h for c in host_src.values() for h in c if role(h) == "internal"} | \
                     {h for c in host_dst.values() for h in c if role(h) == "internal"}
    out = {
        "rows": rows, "repeated_header_rows": headers, "unparsed_timestamps": bad_time,
        "labels": dict(labels.most_common()),
        "time_span_by_label": {l: [str(tmin[l]), str(tmax[l])] for l in tmin},
        "hourly": {h: dict(c) for h, c in sorted(hour.items())},
        "protocols": dict(proto.most_common()),
        "top_prefixes": {s: dict(c.most_common(25)) for s, c in prefix.items()},
        "internal_hosts": len(internal_hosts),
        "top_benign_src": dict(host_src["benign"].most_common(20)),
        "top_benign_dst": dict(host_dst["benign"].most_common(20)),
        "attackers": {s: dict(c) for s, c in sorted(attack_src_labels.items(), key=lambda x: -sum(x[1].values()))[:30]},
        "attackers_count": len(attackers),
        "attackers_benign_flows": dict(attacker_benign.most_common(30)),
        "victims": dict(victims.most_common(20)),
        "keys_attack": len(key_a), "keys_benign": len(key_b), "keys_shared": len(shared),
        "attack_flows_on_shared_keys": att_flows_shared,
        "attack_flows_on_shared_keys_pct": round(100 * att_flows_shared / max(1, sum(key_a.values())), 2),
        "shared_keys_top": {k: [key_a[k], key_b[k]] for k in sorted(shared, key=lambda k: -key_a[k])[:25]},
        "top_internal_services_benign": dict(svc_b.most_common(40)),
        "distinct_internal_services_benign": len(svc_b),
        "seconds": round(time.time() - t0, 1),
    }
    json.dump(out, open("profile_cicids.json", "w"), indent=1)
    print("\n===== RESULT =====")
    short = {k: out[k] for k in ("rows", "repeated_header_rows", "unparsed_timestamps", "labels", "time_span_by_label",
                                 "protocols", "internal_hosts", "attackers_count", "keys_attack", "keys_benign",
                                 "keys_shared", "attack_flows_on_shared_keys_pct", "seconds")}
    short["attackers_top"] = dict(list(out["attackers"].items())[:10])
    short["attackers_benign_flows"] = dict(list(out["attackers_benign_flows"].items())[:10])
    short["victims"] = dict(list(out["victims"].items())[:10])
    print(json.dumps(short))


if __name__ == "__main__":
    main()
