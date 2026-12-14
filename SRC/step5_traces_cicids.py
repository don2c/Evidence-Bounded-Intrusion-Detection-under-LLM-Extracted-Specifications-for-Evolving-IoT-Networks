"""CICIDS2018 Step 5: trace windows, signed evidence and injected changes (20-02-2018 file).

Same design as step5_traces_botiot.py. Sessions: S0 before --split-hour (08:00), S1 after;
policy v2 and every injected change are in S1.

Evidence (HMAC-SHA256, demo authority key):
  address plan   : 172.31.0.0/16 is internal; multicast 224/4; every other address is external;
                   named hosts keep their address as destination; RDP (3389) and the web proxy
                   port (3128) are kept, other ports above 1023 fold into the registered range
  inventory      : every internal host seen in benign traffic, with its role
                   (lan64 ... lan69 by subnet, or dns / metadata / proxy / webserver)
  policy versions: v1 = S0, v2 = S1

Injected events in S1 (hosts are chosen from benign department hosts only; the attacked web
server and the attackers are never touched):
  approved onboarding  : new host replays the most active department host        (inventory record)
  rogue_onboarding     : another new host replays the second most active one     (no record)
  approved failover    : traffic for the web proxy moves to a standby            (failover record)
  unapproved_failover  : traffic for the busiest department destination moves to another address
  approved rotation    : the third most active department host gets a new address mid-session
  identity_replay      : its flows from before the rotation, replayed after it under the old address

Usage:
    python step5_traces_cicids.py --file "PATH\\TO\\Thuesday-20-02-2018_TrafficForML_CICFlowMeter.csv"
Outputs: traces_cicids.csv.gz, evidence_cicids.json, step5_summary_cicids.json
"""
import argparse
import csv
import gzip
import hashlib
import hmac
import json
import time
from collections import Counter, defaultdict

import pandas as pd

COLS = ["Src IP", "Dst IP", "Dst Port", "Protocol", "Timestamp", "Label"]
SIGNING_KEY = b"cicids-semi-synthetic-evidence-authority"
NAMED = {"172.31.0.2": "dns", "169.254.169.254": "metadata", "172.31.69.25": "webserver",
         "172.31.64.103": "proxy"}
PROTO = {"6": "tcp", "17": "udp", "0": "ip0"}
ALL_ROLES = ["lan64", "lan65", "lan66", "lan67", "lan68", "lan69", "vpc", "dns", "metadata", "proxy",
             "webserver", "external", "multicast", "broadcast"]
ADDRESS_PLAN = {"type": "address_plan", "lan_prefix": "172.31.", "issuer": "network-office",
                "rules": [["224.", "multicast"], ["239.", "multicast"], ["255.255.255.255", "broadcast"]],
                "default_ipv6": "external", "default_external": "external",
                "host_roles": ["dns", "metadata", "proxy", "webserver"],
                "internal_src": ALL_ROLES, "internal_dst": ALL_ROLES,     # every pair uses port ranges
                "keep_ports": [3389, 3128], "approval": "approved"}


def role(ip):
    if ip in NAMED:
        return NAMED[ip]
    if ip.startswith("172.31."):
        p = ip.split(".")
        return "lan%s" % p[2] if len(p) == 4 and p[2].isdigit() and 64 <= int(p[2]) <= 69 else "vpc"
    return None


def svc(proto, port):
    if proto == "0":
        return "noport"
    try:
        p = int(float(port))
    except ValueError:
        return "port:?"
    return "port:%d" % p if p <= 49151 else "port:ephemeral"


def sign(rec):
    body = json.dumps({k: v for k, v in rec.items() if k not in ("content_hash", "signature")},
                      sort_keys=True).encode()
    rec["content_hash"] = hashlib.sha256(body).hexdigest()
    rec["signature"] = hmac.new(SIGNING_KEY, body, hashlib.sha256).hexdigest()
    return rec


def chunks(path, chunksize):
    reader = pd.read_csv(path, usecols=lambda c: c.strip() in COLS, dtype=str, chunksize=chunksize,
                         low_memory=False)
    for ch in reader:
        ch.columns = [c.strip() for c in ch.columns]
        ch = ch[ch["Label"].astype(str).str.strip() != "Label"]
        ts = pd.to_datetime(ch["Timestamp"].str.strip(), format="%d/%m/%Y %H:%M:%S", errors="coerce")
        ok = ts.notna()
        ch, ts = ch[ok], ts[ok]
        pr = ch["Protocol"].astype(str).str.strip()
        lab = ch["Label"].astype(str).str.strip()
        yield pd.DataFrame({
            "t": ((ts - pd.Timestamp("1970-01-01")) // pd.Timedelta(seconds=1)).astype("int64").to_numpy(),
            "hour": ts.dt.hour.to_numpy(),
            "src": ch["Src IP"].astype(str).str.strip().to_numpy(),
            "dst": ch["Dst IP"].astype(str).str.strip().to_numpy(),
            "key": [PROTO.get(p, p) + "|" + svc(p, q) for p, q in zip(pr, ch["Dst Port"].astype(str).str.strip())],
            "cat": lab.where(lab != "Benign", "Normal").to_numpy(),
        })


def free_ip(subnet, used, start=250):
    for last in range(start, 1, -1):
        ip = "172.31.%d.%d" % (subnet, last)
        if ip not in used:
            used.add(ip)
            return ip
    raise SystemExit("no free address in 172.31.%d.0/24" % subnet)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--file", required=True)
    ap.add_argument("--h", type=int, default=60)
    ap.add_argument("--split-hour", type=int, default=8)
    ap.add_argument("--chunksize", type=int, default=1_000_000)
    args = ap.parse_args()
    t0 = time.time()

    # Pass 1: time span, first-seen internal hosts, activity in S1.
    first_seen, seen = {}, set()
    src_s1, dst_s1 = Counter(), Counter()
    tmin = tmax = None
    s1_start = None
    for df in chunks(args.file, args.chunksize):
        seen.update(df["src"].unique().tolist())
        seen.update(df["dst"].unique().tolist())
        tmin = df["t"].min() if tmin is None else min(tmin, df["t"].min())
        tmax = df["t"].max() if tmax is None else max(tmax, df["t"].max())
        s1 = df[df["hour"] >= args.split_hour]
        if len(s1):
            st = s1["t"].min()
            s1_start = st if s1_start is None else min(s1_start, st)
        n = df[df["cat"] == "Normal"]
        for col in ("src", "dst"):
            g = n.groupby(col)["t"].min()
            for ip, t in g.items():
                if role(ip) and (ip not in first_seen or t < first_seen[ip]):
                    first_seen[ip] = int(t)
        ns1 = n[n["hour"] >= args.split_hour]
        src_s1.update(ns1["src"].value_counts().to_dict())
        dst_s1.update(ns1["dst"].value_counts().to_dict())
        print("pass 1: %.0fs" % (time.time() - t0), flush=True)
    s0_start = int(tmin) // 3600 * 3600
    v2_start = int(s1_start) // 3600 * 3600
    end = (int(tmax) // 3600 + 1) * 3600

    dept = lambda ip: role(ip) and role(ip).startswith("lan") and ip not in NAMED
    act_src = [ip for ip, _ in src_s1.most_common() if dept(ip)]
    act_dst = [ip for ip, _ in dst_s1.most_common() if dept(ip)]
    A, B, C = act_src[0], act_src[1], act_src[2]
    F = "172.31.64.103"                                   # web proxy (named host)
    G = next(ip for ip in act_dst if ip not in (A, B, C))
    used = set(seen)
    NEW = {"onb": free_ip(int(A.split(".")[2]), used), "rogue": free_ip(int(B.split(".")[2]), used),
           "standby": free_ip(64, used), "rogue_standby": free_ip(int(G.split(".")[2]), used),
           "rot": free_ip(int(C.split(".")[2]), used)}
    T0, inj_end = v2_start, end
    half = (inj_end - T0) // 2
    T_rot = T0 + half

    ev = [sign(dict(ADDRESS_PLAN, valid_from=s0_start, valid_to=None))]
    for ip, t in sorted(first_seen.items()):
        ev.append(sign({"type": "inventory", "host": ip, "role": role(ip), "issuer": "asset-registry",
                        "valid_from": s0_start if t < v2_start else v2_start, "valid_to": None,
                        "policy_version": "v1" if t < v2_start else "v2", "approval": "approved"}))
    ev.append(sign({"type": "policy_version", "version": "v1", "issuer": "policy-board",
                    "valid_from": s0_start, "valid_to": v2_start, "approval": "approved"}))
    ev.append(sign({"type": "policy_version", "version": "v2", "issuer": "policy-board",
                    "valid_from": v2_start, "valid_to": None, "approval": "approved"}))
    ev.append(sign({"type": "inventory", "host": NEW["onb"], "role": role(A), "issuer": "asset-registry",
                    "valid_from": T0, "valid_to": None, "policy_version": "v2", "approval": "approved",
                    "change": "onboarding"}))
    ev.append(sign({"type": "failover", "standby": NEW["standby"], "primary": F, "issuer": "noc",
                    "valid_from": T0, "valid_to": inj_end, "approval": "approved", "change": "failover"}))
    ev.append(sign({"type": "rotation", "old": C, "new": NEW["rot"], "role": role(C), "issuer": "identity-service",
                    "valid_from": T_rot, "valid_to": None, "approval": "approved", "change": "rotation"}))

    # Pass 2: traces.
    h = args.h
    info, cats, keys = {}, defaultdict(Counter), defaultdict(set)
    inj_count = Counter()

    def absorb(df):
        df = df.assign(w=(df["t"] // h).astype("int64") * h)
        g = df.groupby(["w", "src", "dst", "fam"])["cat"].agg(["size", lambda c: int((c != "Normal").sum())])
        for k, (n, na) in zip(g.index, g.to_numpy()):
            x = info.get(k)
            if x is None:
                info[k] = [int(n), int(na)]
            else:
                x[0] += int(n)
                x[1] += int(na)
        a = df[df["cat"] != "Normal"]
        if len(a):
            for (w, s, d, f, c), n in a.groupby(["w", "src", "dst", "fam", "cat"]).size().items():
                cats[(w, s, d, f)][c] += n
        u = df[["w", "src", "dst", "fam", "key"]].drop_duplicates()
        for w, s, d, f, k in u.itertuples(index=False):
            keys[(w, s, d, f)].add(k)

    pre_rot = []
    for df in chunks(args.file, args.chunksize):
        df["fam"] = ""
        rot = (df["src"] == C) & (df["t"] >= T_rot) & (df["t"] < inj_end)
        df.loc[rot, "src"] = NEW["rot"]
        df.loc[rot, "fam"] = "rotation"
        inj_count["rotation"] += int(rot.sum())
        nm = (df["cat"] == "Normal") & (df["t"] >= T0) & (df["t"] < inj_end)
        parts = [df.drop(columns="hour")]
        for name, mask, col, new in (
                ("onboarding", nm & (df["src"] == A), "src", NEW["onb"]),
                ("rogue_onboarding", nm & (df["src"] == B), "src", NEW["rogue"]),
                ("failover", nm & (df["dst"] == F), "dst", NEW["standby"]),
                ("unapproved_failover", nm & (df["dst"] == G), "dst", NEW["rogue_standby"])):
            x = df.loc[mask].drop(columns="hour").copy()
            x[col] = new
            x["fam"] = name
            inj_count[name] += len(x)
            parts.append(x)
        pr = df.loc[nm & (df["src"] == C) & (df["t"] < T_rot)].drop(columns="hour").copy()
        if len(pr):
            pr["t"] = pr["t"] + half
            pr["fam"] = "identity_replay"
            inj_count["identity_replay"] += len(pr)
            pre_rot.append(pr)
        absorb(pd.concat(parts, ignore_index=True))
        print("pass 2: traces so far %d (%.0fs)" % (len(info), time.time() - t0), flush=True)
    if pre_rot:
        absorb(pd.concat(pre_rot, ignore_index=True))

    with gzip.open("traces_cicids.csv.gz", "wt", newline="") as f:
        w = csv.writer(f)
        w.writerow(["trace_id", "session", "window_start", "src_ip", "dst_ip", "injected", "keys",
                    "n_flows", "n_attack_flows", "attack_cats"])
        for i, k in enumerate(sorted(info)):
            win, s, d, fam = k
            w.writerow(["T%07d" % i, int(win >= v2_start), win, s, d, fam, ";".join(sorted(keys[k])),
                        info[k][0], info[k][1], ";".join("%s=%d" % kv for kv in cats[k].most_common())])
    json.dump({"signing": "HMAC-SHA256 (demo authority key)", "records": ev},
              open("evidence_cicids.json", "w"), indent=1)
    kinds = Counter(k[3] or ("attack" if v[1] else "normal") for k, v in info.items())
    summary = {"h_seconds": h, "sessions": 2, "session_starts": [s0_start, v2_start], "v2_start": v2_start,
               "traces": len(info), "traces_by_kind": dict(kinds), "injected_flows": dict(inj_count),
               "injection_window": {"start": T0, "rotation_at": T_rot, "end": inj_end},
               "injection_hosts": {"onboarding_base": A, "rogue_base": B, "rotation_old": C,
                                   "failover_primary": F, "unapproved_failover_primary": G, **NEW},
               "evidence_records": len(ev), "seconds": round(time.time() - t0, 1)}
    json.dump(summary, open("step5_summary_cicids.json", "w"), indent=1)
    print("\n===== RESULT =====")
    print(json.dumps(summary))


if __name__ == "__main__":
    main()
