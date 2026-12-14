"""IoT-23 Step 5: trace windows, signed evidence and injected changes for the merged home LAN
(scenarios 34-1 + 36-1, from step2_extract_iot23.py).

Sessions: S0 = first --split-hours hours of the shared window, S1 = the rest. Policy v2 and every
injected change are in S1.

Okiru scanning (12.4M single-flow traces to random Internet hosts) is sampled at --okiru-rate
(default 1%) with a fixed hash of (window, destination), so attack recall stays unbiased; every
other flow is kept. The sampling rate is recorded in the summary.

Evidence (HMAC-SHA256, demo authority key): address plan (192.168.1.0/24 internal, everything else
external, device and gateway addresses kept as destinations), inventory (.195 and .198 devices,
.1 gateway), policy versions, and the approved changes below.

Injected events in S1 (benign flows only):
  approved onboarding  : new device replays the benign flows of 192.168.1.195   (inventory record)
  rogue_onboarding     : another new address replays those of 192.168.1.198      (no record)
  approved failover    : traffic for the gateway 192.168.1.1 moves to a standby  (failover record)
  unapproved_failover  : traffic for 192.168.1.198 moves to an unknown address
  approved rotation    : 192.168.1.195 gets a new address halfway through S1     (rotation record)
  identity_replay      : its benign flows from before the rotation, replayed after it under the old address

Usage:
    python step5_traces_iot23.py --flows iot23_lan.csv.gz
Outputs: traces_iot23.csv.gz, evidence_iot23.json, step5_summary_iot23.json
"""
import argparse
import csv
import gzip
import hashlib
import hmac
import json
import time
import zlib
from collections import Counter, defaultdict

import pandas as pd

SIGNING_KEY = b"iot23-semi-synthetic-evidence-authority"
WINDOW_START = 1545403816.8709
DEV = ["192.168.1.195", "192.168.1.198"]
GW = "192.168.1.1"
NEW = {"onb": "192.168.1.200", "rogue": "192.168.1.201", "standby": "192.168.1.2",
       "rogue_standby": "192.168.1.202", "rot": "192.168.1.203"}
ADDRESS_PLAN = {"type": "address_plan", "lan_prefix": "192.168.1.", "issuer": "network-office",
                "rules": [["224.", "multicast"], ["239.", "multicast"], ["255.255.255.255", "broadcast"],
                          ["192.168.1.255", "broadcast"]],
                "default_ipv6": "external", "default_external": "external",
                "host_roles": ["device", "gateway"], "internal_src": [], "internal_dst": [],
                "approval": "approved"}


def svc(proto, port):
    if proto == "icmp":
        return "noport"
    try:
        p = int(port)
    except ValueError:
        return "port:?"
    return "port:%d" % p if p <= 49151 else "port:ephemeral"


def sign(rec):
    body = json.dumps({k: v for k, v in rec.items() if k not in ("content_hash", "signature")},
                      sort_keys=True).encode()
    rec["content_hash"] = hashlib.sha256(body).hexdigest()
    rec["signature"] = hmac.new(SIGNING_KEY, body, hashlib.sha256).hexdigest()
    return rec


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--flows", default="iot23_lan.csv.gz")
    ap.add_argument("--h", type=int, default=60)
    ap.add_argument("--split-hours", type=int, default=11)
    ap.add_argument("--okiru-rate", type=float, default=0.01)
    ap.add_argument("--chunksize", type=int, default=1_000_000)
    ap.add_argument("--devices", default=",".join(DEV), help="devices present (one scenario: one device)")
    args = ap.parse_args()
    t0 = time.time()
    h = args.h
    s0_start = int(WINDOW_START) // h * h
    v2_start = int(WINDOW_START + args.split_hours * 3600) // h * h
    cut = int(round(args.okiru_rate * 10000))
    info, cats, keys = {}, defaultdict(Counter), defaultdict(set)
    inj_count, okiru = Counter(), Counter()
    tmax = 0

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
        for (w, s, d, f, c), n in a.groupby(["w", "src", "dst", "fam", "cat"]).size().items():
            cats[(w, s, d, f)][c] += n
        for w, s, d, f, k in df[["w", "src", "dst", "fam", "key"]].drop_duplicates().itertuples(index=False):
            keys[(w, s, d, f)].add(k)

    chunks = []
    for ch in pd.read_csv(args.flows, usecols=["ts", "orig_h", "resp_h", "resp_p", "proto", "label", "detailed"],
                          dtype=str, chunksize=args.chunksize):
        t = pd.to_numeric(ch["ts"]).astype("int64")
        is_ok = ch["detailed"].eq("Okiru")
        w = (t // h) * h
        if is_ok.any():
            sel = [zlib.crc32(("%d|%s" % (a, b)).encode()) % 10000 < cut
                   for a, b in zip(w[is_ok], ch.loc[is_ok, "resp_h"])]
            keep = pd.Series(True, index=ch.index)
            keep[is_ok] = sel
            okiru["seen"] += int(is_ok.sum())
            okiru["kept"] += int(sum(sel))
            ch, t = ch[keep], t[keep]
        mal = ch["label"].eq("Malicious")
        df = pd.DataFrame({"t": t.to_numpy(), "src": ch["orig_h"].to_numpy(), "dst": ch["resp_h"].to_numpy(),
                           "key": [p + "|" + svc(p, q) for p, q in zip(ch["proto"], ch["resp_p"])],
                           "cat": ch["detailed"].where(mal, "Normal").to_numpy()})
        tmax = max(tmax, int(df["t"].max()))
        chunks.append(df)
        print("read %d flows (%.0fs)" % (sum(len(c) for c in chunks), time.time() - t0), flush=True)
    df = pd.concat(chunks, ignore_index=True)
    end = (tmax // h + 1) * h
    T0, inj_end = v2_start, end
    half = (inj_end - T0) // 2 // h * h                  # keep the rotation on the window grid
    T_rot = T0 + half
    devs = args.devices.split(",")
    A, B = devs[0], devs[-1]                             # one device: onboarding and rogue replay the same flows
    C, F, G = devs[0], GW, devs[-1]

    df["fam"] = ""
    # Rotation first: every flow of C after T_rot carries the new address (the device changed
    # identity); only its benign flows are labelled as the approved change.
    rot = (df["src"] == C) & (df["t"] >= T_rot) & (df["t"] < inj_end)
    df.loc[rot, "src"] = NEW["rot"]
    df.loc[rot & (df["cat"] == "Normal"), "fam"] = "rotation"
    inj_count["rotation"] += int((rot & (df["cat"] == "Normal")).sum())
    nm = (df["cat"] == "Normal") & (df["t"] >= T0) & (df["t"] < inj_end)
    if not (nm & (df["dst"] == G)).any():               # device never contacted: twin the gateway failover
        G = GW
    base = df["fam"] == ""
    parts = []
    for name, mask, col, new in (
            ("onboarding", nm & base & (df["src"] == A), "src", NEW["onb"]),
            ("rogue_onboarding", nm & base & (df["src"] == B), "src", NEW["rogue"]),
            ("failover", nm & (df["dst"] == F), "dst", NEW["standby"]),
            ("unapproved_failover", nm & (df["dst"] == G), "dst", NEW["rogue_standby"])):
        x = df[mask].copy()
        x[col] = new
        x["fam"] = name
        inj_count[name] += len(x)
        parts.append(x)
    pr = df[nm & (df["src"] == C) & (df["t"] < T_rot)].copy()
    pr["t"] = pr["t"] + half
    pr["fam"] = "identity_replay"
    inj_count["identity_replay"] += len(pr)
    parts.append(pr)
    absorb(pd.concat([df] + parts, ignore_index=True))

    ev = [sign(dict(ADDRESS_PLAN, valid_from=s0_start, valid_to=None))]
    for ip, r in [(d, "device") for d in devs] + [(GW, "gateway")]:
        ev.append(sign({"type": "inventory", "host": ip, "role": r, "issuer": "asset-registry",
                        "valid_from": s0_start, "valid_to": None, "policy_version": "v1", "approval": "approved"}))
    ev.append(sign({"type": "policy_version", "version": "v1", "issuer": "policy-board",
                    "valid_from": s0_start, "valid_to": v2_start, "approval": "approved"}))
    ev.append(sign({"type": "policy_version", "version": "v2", "issuer": "policy-board",
                    "valid_from": v2_start, "valid_to": None, "approval": "approved"}))
    ev.append(sign({"type": "inventory", "host": NEW["onb"], "role": "device", "issuer": "asset-registry",
                    "valid_from": T0, "valid_to": None, "policy_version": "v2", "approval": "approved",
                    "change": "onboarding"}))
    ev.append(sign({"type": "failover", "standby": NEW["standby"], "primary": F, "issuer": "noc",
                    "valid_from": T0, "valid_to": inj_end, "approval": "approved", "change": "failover"}))
    ev.append(sign({"type": "rotation", "old": C, "new": NEW["rot"], "role": "device", "issuer": "identity-service",
                    "valid_from": T_rot, "valid_to": None, "approval": "approved", "change": "rotation"}))

    with gzip.open("traces_iot23.csv.gz", "wt", newline="") as f:
        w = csv.writer(f)
        w.writerow(["trace_id", "session", "window_start", "src_ip", "dst_ip", "injected", "keys",
                    "n_flows", "n_attack_flows", "attack_cats"])
        for i, k in enumerate(sorted(info)):
            win, s, d, fam = k
            w.writerow(["T%07d" % i, int(win >= v2_start), win, s, d, fam, ";".join(sorted(keys[k])),
                        info[k][0], info[k][1], ";".join("%s=%d" % kv for kv in cats[k].most_common())])
    json.dump({"signing": "HMAC-SHA256 (demo authority key)", "records": ev},
              open("evidence_iot23.json", "w"), indent=1)
    kinds = Counter(k[3] or ("attack" if v[1] else "normal") for k, v in info.items())
    acat = Counter()
    for k, c in list(cats.items()):
        if not k[3] and c:
            acat[c.most_common(1)[0][0]] += 1
    summary = {"h_seconds": h, "sessions": 2, "session_starts": [s0_start, v2_start], "v2_start": v2_start,
               "okiru_sampling": {"rate": args.okiru_rate, "flows_seen": okiru["seen"], "flows_kept": okiru["kept"]},
               "traces": len(info), "traces_by_kind": dict(kinds), "attack_traces_by_category": dict(acat),
               "injected_flows": dict(inj_count),
               "injection_window": {"start": T0, "rotation_at": T_rot, "end": inj_end},
               "injection_hosts": {"onboarding_base": A, "rogue_base": B, "rotation_old": C,
                                   "failover_primary": F, "unapproved_failover_primary": G, **NEW},
               "evidence_records": len(ev), "seconds": round(time.time() - t0, 1)}
    json.dump(summary, open("step5_summary_iot23.json", "w"), indent=1)
    print("\n===== RESULT =====")
    print(json.dumps(summary))


if __name__ == "__main__":
    main()
