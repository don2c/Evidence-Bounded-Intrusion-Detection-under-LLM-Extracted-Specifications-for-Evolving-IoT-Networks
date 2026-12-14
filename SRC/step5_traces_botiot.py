"""Bot-IoT Step 5: trace windows, signed evidence (inventory + address plan) and injected changes.

Vectorised version of step5_traces_unsw.py for the full Bot-IoT dataset (73M flows).

Injected events, all in the injection session (default S3, the first policy-v2 session):
  approved onboarding    : new device .60 replays the most active device       (inventory record)
  rogue_onboarding       : device .61 replays the second most active device    (no record)
  approved failover      : traffic for device server .3 moves to standby .30   (failover record)
  unapproved_failover    : traffic for device .5 moves to .31                  (no record)
  approved rotation      : the third most active device becomes .70            (rotation record)
  identity_replay        : its flows from the hour before rotation replayed after it, old identity

Usage:
    python step5_traces_botiot.py --data-dir "PATH\\TO\\Entire Dataset"
Outputs: traces_botiot.csv.gz, evidence_botiot.json, step5_summary_botiot.json
"""
import argparse
import glob
import gzip
import csv
import hashlib
import hmac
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
VICTIMS = {"192.168.100.3", "192.168.100.5", "192.168.100.6", "192.168.100.7"}   # attacked devices
LAN = "192.168.100."
SIGNING_KEY = b"botiot-semi-synthetic-evidence-authority"
SESSION_GAP_HOURS = 6
ADDRESS_PLAN = {"type": "address_plan", "lan_prefix": LAN, "issuer": "network-office",
                "rules": [["192.168.100.255", "broadcast"], ["255.255.255.255", "broadcast"],
                          ["224.", "multicast"], ["239.", "multicast"], ["ff0", "multicast"],
                          ["fe80", "linklocal"]],
                "default_ipv6": "ipv6", "default_external": "internet",
                "host_roles": ["device", "peer", "gateway"],
                "internal_src": ["device", "gateway", "linklocal"],
                "internal_dst": ["device", "gateway", "peer", "broadcast", "multicast"],
                "approval": "approved"}


def names(data_dir):
    p = glob.glob(os.path.join(data_dir, "*Feature_Names*.csv"))
    if p:
        txt = open(p[0], encoding="latin-1").read().replace("\n", ",").replace(";", ",")
        n = [x.strip().strip('"') for x in txt.split(",") if x.strip()]
        if len(n) >= 30:
            return n
    return DEFAULT


def lan_role(ip):
    if ip in PEERS:
        return "peer"
    if ip == LAN + "1":
        return "gateway"
    if ip == LAN + "255":
        return None
    return "device"


def port(v):
    s = str(v).strip()
    try:
        return int(s, 16) if s.lower().startswith("0x") else int(float(s))
    except ValueError:
        return -1


def svc_of(p):
    return "port:?" if p < 0 else ("port:%d" % p if p <= 49151 else "port:ephemeral")


def sign(rec):
    body = json.dumps({k: v for k, v in rec.items() if k not in ("content_hash", "signature")},
                      sort_keys=True).encode()
    rec["content_hash"] = hashlib.sha256(body).hexdigest()
    rec["signature"] = hmac.new(SIGNING_KEY, body, hashlib.sha256).hexdigest()
    return rec


def chunks(files, cols, chunksize):
    for path in files:
        for ch in pd.read_csv(path, header=None, names=cols, usecols=USE, dtype=str,
                              chunksize=chunksize, encoding="latin-1", low_memory=False):
            ch["stime"] = pd.to_numeric(ch["stime"], errors="coerce")
            ch = ch.dropna(subset=["stime"])
            att = pd.to_numeric(ch["attack"], errors="coerce").fillna(1).astype(int)
            out = pd.DataFrame({
                "t": ch["stime"].to_numpy(),
                "src": ch["saddr"].astype(str).str.strip().to_numpy(),
                "dst": ch["daddr"].astype(str).str.strip().to_numpy(),
                "key": (ch["proto"].astype(str).str.strip() + "|" + ch["dport"].map(port).map(svc_of)).to_numpy(),
                "cat": ch["category"].astype(str).str.strip().where(att == 1, "Normal").to_numpy(),
            })
            yield path, out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data-dir", required=True)
    ap.add_argument("--h", type=int, default=60)
    ap.add_argument("--chunksize", type=int, default=1_000_000)
    ap.add_argument("--v2-session", type=int, default=3)
    ap.add_argument("--max-files", type=int, default=0)
    args = ap.parse_args()
    files = glob.glob(os.path.join(args.data_dir, "UNSW_2018_IoT_Botnet_Dataset_*.csv"))
    files = sorted([f for f in files if re.search(r"_(\d+)\.csv$", f)],
                   key=lambda f: int(re.search(r"_(\d+)\.csv$", f).group(1)))
    if args.max_files:
        files = files[: args.max_files]
    cols = names(args.data_dir)

    # Pass 1: sessions, normal activity, first-seen LAN hosts.
    hours, first_seen = set(), {}
    src_norm = defaultdict(Counter)   # hour -> Counter(src) for normal flows from devices
    dst_norm = defaultdict(Counter)
    for path, df in chunks(files, cols, args.chunksize):
        hr = (df["t"] // 3600).astype(int)
        hours.update(hr.unique().tolist())
        n = df[df["cat"] == "Normal"]
        nh = (n["t"] // 3600).astype(int)
        for (h, s), c in pd.Series(1, index=pd.MultiIndex.from_arrays([nh, n["src"]])).groupby(level=[0, 1]).sum().items():
            src_norm[h][s] += c
        for (h, d), c in pd.Series(1, index=pd.MultiIndex.from_arrays([nh, n["dst"]])).groupby(level=[0, 1]).sum().items():
            dst_norm[h][d] += c
        for col in ("src", "dst"):
            g = n.groupby(col)["t"].min()
            for ip, t in g.items():
                if ip.startswith(LAN) and (ip not in first_seen or t < first_seen[ip]):
                    first_seen[ip] = t
        print("pass 1:", os.path.basename(path), flush=True)
    hours = sorted(hours)
    sessions, cur = [], [hours[0]]
    for x in hours[1:]:
        if x - cur[-1] > SESSION_GAP_HOURS:
            sessions.append(cur)
            cur = [x]
        else:
            cur.append(x)
    sessions.append(cur)
    vs = min(args.v2_session, len(sessions) - 1)
    s_start = [s[0] * 3600 for s in sessions]
    v2_start = s_start[vs]
    inj = sessions[vs]
    inj_src, inj_dst = Counter(), Counter()
    for h in inj:
        inj_src.update({k: v for k, v in src_norm[h].items() if k.startswith(LAN) and lan_role(k) == "device"})
        inj_dst.update({k: v for k, v in dst_norm[h].items() if k.startswith(LAN) and lan_role(k) == "device"})
    # Rotation and onboarding use non-victim devices only, so no attack flow is renamed or copied.
    clean = [s for s, _ in inj_src.most_common() if s not in VICTIMS]
    if not clean:                                  # fallback: any device with normal traffic
        clean = [s for s, _ in inj_src.most_common()] or [LAN + "4"]
    victim_src = [s for s, _ in inj_src.most_common() if s in VICTIMS]
    A = clean[0]                                  # onboarding base
    C = clean[1] if len(clean) > 1 else clean[0]  # rotated device
    B = victim_src[0] if victim_src else clean[-1]  # rogue twin copies this device's normal flows
    top_dst = [d for d, _ in inj_dst.most_common()]
    F = top_dst[0] if top_dst else LAN + "3"      # failover primary
    G = top_dst[1] if len(top_dst) > 1 else LAN + "5"
    T0 = inj[0] * 3600
    inj_end = (inj[-1] + 1) * 3600
    half = (inj_end - T0) // 2
    # Onboarding and failover cover the whole injection session; rotation splits it in half.
    T_onb, T_fail, T_rot, DUR = T0, T0, T0 + half, inj_end - T0
    NEW = {"onb": LAN + "60", "rogue": LAN + "61", "standby": LAN + "30", "rogue_standby": LAN + "31", "rot": LAN + "70"}

    ev = [sign(dict(ADDRESS_PLAN, valid_from=s_start[0], valid_to=None))]
    for ip, t in sorted(first_seen.items()):
        r = lan_role(ip)
        if r is None:
            continue
        ev.append(sign({"type": "inventory", "host": ip, "role": r, "issuer": "asset-registry",
                        "valid_from": s_start[0] if t < v2_start else v2_start, "valid_to": None,
                        "policy_version": "v1" if t < v2_start else "v2", "approval": "approved"}))
    for ip in PEERS:
        if ip not in first_seen:
            ev.append(sign({"type": "inventory", "host": ip, "role": "peer", "issuer": "asset-registry",
                            "valid_from": s_start[0], "valid_to": None, "policy_version": "v1", "approval": "approved"}))
    ev.append(sign({"type": "policy_version", "version": "v1", "issuer": "policy-board",
                    "valid_from": s_start[0], "valid_to": v2_start, "approval": "approved"}))
    ev.append(sign({"type": "policy_version", "version": "v2", "issuer": "policy-board",
                    "valid_from": v2_start, "valid_to": None, "approval": "approved"}))
    ev.append(sign({"type": "inventory", "host": NEW["onb"], "role": "device", "issuer": "asset-registry",
                    "valid_from": T_onb, "valid_to": None, "policy_version": "v2", "approval": "approved",
                    "change": "onboarding"}))
    ev.append(sign({"type": "failover", "standby": NEW["standby"], "primary": F, "issuer": "noc",
                    "valid_from": T_fail, "valid_to": T_fail + DUR, "approval": "approved", "change": "failover"}))
    ev.append(sign({"type": "rotation", "old": C, "new": NEW["rot"], "role": "device", "issuer": "identity-service",
                    "valid_from": T_rot, "valid_to": None, "approval": "approved", "change": "rotation"}))

    # Pass 2: traces.
    h = args.h
    info = {}                    # (w, src, dst, fam) -> [n, na]
    cats = defaultdict(Counter)
    keys = defaultdict(set)
    inj_count = Counter()

    def absorb(df, fam_counter=None):
        df = df.assign(w=(df["t"] // h).astype("int64") * h)
        g = df.groupby(["w", "src", "dst", "fam"]).agg(n=("cat", "size"), na=("cat", lambda c: int((c != "Normal").sum())))
        for k, r in g.iterrows():
            x = info.get(k)
            if x is None:
                info[k] = [int(r["n"]), int(r["na"])]
            else:
                x[0] += int(r["n"])
                x[1] += int(r["na"])
        a = df[df["cat"] != "Normal"]
        if len(a):
            for (w, s, d, f, c), n in a.groupby(["w", "src", "dst", "fam", "cat"]).size().items():
                cats[(w, s, d, f)][c] += n
        for (w, s, d, f), ks in df[["w", "src", "dst", "fam", "key"]].drop_duplicates().groupby(["w", "src", "dst", "fam"])["key"]:
            keys[(w, s, d, f)].update(ks.tolist())

    pre_rot = []
    for path, df in chunks(files, cols, args.chunksize):
        df["fam"] = ""
        rot = (df["src"] == C) & (df["t"] >= T_rot) & (df["t"] < inj_end)
        df.loc[rot, "src"] = NEW["rot"]
        df.loc[rot, "fam"] = "rotation"
        inj_count["rotation"] += int(rot.sum())
        nm = df["cat"] == "Normal"
        parts = [df]
        for name, mask, col, new in (
                ("onboarding", nm & (df["src"] == A) & (df["t"] >= T_onb) & (df["t"] < T_onb + DUR), "src", NEW["onb"]),
                ("rogue_onboarding", nm & (df["src"] == B) & (df["t"] >= T_onb) & (df["t"] < T_onb + DUR), "src", NEW["rogue"]),
                ("failover", nm & (df["dst"] == F) & (df["t"] >= T_fail) & (df["t"] < T_fail + DUR), "dst", NEW["standby"]),
                ("unapproved_failover", nm & (df["dst"] == G) & (df["t"] >= T_fail) & (df["t"] < T_fail + DUR), "dst", NEW["rogue_standby"])):
            x = df[mask].copy()
            x[col] = new
            x["fam"] = name
            inj_count[name] += len(x)
            parts.append(x)
        pr = df[nm & (df["src"] == C) & (df["t"] >= T0) & (df["t"] < T_rot)].copy()
        if len(pr):
            pr["t"] = pr["t"] + half
            pr["fam"] = "identity_replay"
            inj_count["identity_replay"] += len(pr)
            pre_rot.append(pr)
        absorb(pd.concat(parts, ignore_index=True))
        print("pass 2:", os.path.basename(path), "| traces so far", len(info), flush=True)
    if pre_rot:
        absorb(pd.concat(pre_rot, ignore_index=True))

    with gzip.open("traces_botiot.csv.gz", "wt", newline="") as f:
        w = csv.writer(f)
        w.writerow(["trace_id", "session", "window_start", "src_ip", "dst_ip", "injected", "keys",
                    "n_flows", "n_attack_flows", "attack_cats"])
        for i, k in enumerate(sorted(info)):
            win, s, d, fam = k
            sess = max(j for j, st in enumerate(s_start) if win >= st)
            w.writerow(["T%07d" % i, sess, win, s, d, fam, ";".join(sorted(keys[k])), info[k][0], info[k][1],
                        ";".join("%s=%d" % kv for kv in cats[k].most_common())])
    json.dump({"signing": "HMAC-SHA256 (demo authority key)", "records": ev},
              open("evidence_botiot.json", "w"), indent=1)
    kinds = Counter(k[3] or ("attack" if v[1] else "normal") for k, v in info.items())
    summary = {"h_seconds": h, "sessions": len(sessions), "session_starts": s_start, "v2_start": v2_start,
               "traces": len(info), "traces_by_kind": dict(kinds), "injected_flows": dict(inj_count),
               "injection_window": {"start": T0, "rotation_at": T_rot, "end": inj_end},
               "injection_hosts": {"onboarding_base": A, "rogue_base": B, "rotation_old": C,
                                   "failover_primary": F, "unapproved_failover_primary": G, **NEW},
               "evidence_records": len(ev)}
    json.dump(summary, open("step5_summary_botiot.json", "w"), indent=1)
    print("\n===== RESULT =====")
    print(json.dumps(summary))


if __name__ == "__main__":
    main()
