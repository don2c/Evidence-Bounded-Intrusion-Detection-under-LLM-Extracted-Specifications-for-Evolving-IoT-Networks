"""Step 5: trace windows, signed trusted evidence E_t, and injected legitimate changes
with unapproved attack twins for UNSW-NB15 (semi-synthetic evaluation).

Trace = all flows from one source IP to one destination IP in a window of h seconds.
Each trace stores its distinct (protocol, service) pairs; the monitor maps hosts to roles
using the inventory in E_t at the trace time.

Injected events (session 1 only, copies of real benign flows):
  approved   onboarding : new client 59.166.0.10 replays client .3     (inventory record)
  twin       rogue_onboarding : 59.166.0.11 replays client .6          (no record)
  approved   failover   : traffic for server .4 moves to standby .20    (failover record)
  twin       unapproved_failover : traffic for server .7 moves to .21   (no record)
  approved   rotation   : client .5 becomes .12 from time T_r           (rotation record, .5 revoked)
  twin       identity_replay : .5 flows from before T_r replayed after T_r under the revoked identity

Usage:
    python step5_traces_unsw.py --data-dir "PATH\\TO\\CSV Files" [--h 60]
Outputs: traces_unsw.csv, evidence_unsw.json, step5_summary_unsw.json
"""
import argparse
import csv
import glob
import hashlib
import hmac
import json
import os
from collections import Counter, defaultdict

import pandas as pd

NAMES = [
    "srcip", "sport", "dstip", "dsport", "proto", "state", "dur", "sbytes",
    "dbytes", "sttl", "dttl", "sloss", "dloss", "service", "Sload", "Dload",
    "Spkts", "Dpkts", "swin", "dwin", "stcpb", "dtcpb", "smeansz", "dmeansz",
    "trans_depth", "res_bdy_len", "Sjit", "Djit", "Stime", "Ltime", "Sintpkt",
    "Dintpkt", "tcprtt", "synack", "ackdat", "is_sm_ips_ports", "ct_state_ttl",
    "ct_flw_http_mthd", "is_ftp_login", "ct_ftp_cmd", "ct_srv_src",
    "ct_srv_dst", "ct_dst_ltm", "ct_src_ltm", "ct_src_dport_ltm",
    "ct_dst_sport_ltm", "ct_dst_src_ltm", "attack_cat", "Label",
]
USE = ["srcip", "dstip", "dsport", "proto", "service", "Stime", "attack_cat", "Label"]
SIGNING_KEY = b"unsw-semi-synthetic-evidence-authority"   # demo authority key (documented in paper)
SESSION_GAP_HOURS = 6


def clean_ip(ip):
    return str(ip).replace("﻿", "").replace("ï»¿", "").strip()


def port(v):
    s = str(v).strip()
    try:
        return int(s, 16) if s.startswith("0x") else int(float(s))
    except ValueError:
        return -1


def svc_key(service, dport):
    s = str(service).strip()
    if s not in ("-", "", "nan"):
        return s
    if dport < 0:
        return "port:?"
    return "port:%d" % dport if dport <= 49151 else "port:ephemeral"


def norm_cat(c, label):
    c = str(c).strip()
    if c in ("", "nan", "None"):
        return "Normal" if label == 0 else "Unknown"
    return {"Backdoors": "Backdoor"}.get(c, c)


def role_of_subnet(ip):
    for p, r in (("59.166.0.", "client"), ("149.171.126.", "server"),
                 ("175.45.176.", "external"), ("224.0.0.", "multicast")):
        if ip.startswith(p):
            return r
    if ip.startswith("10.") or ip.startswith("192.168."):
        return "infra"
    return None


def sign(rec):
    body = json.dumps({k: v for k, v in rec.items() if k not in ("content_hash", "signature")},
                      sort_keys=True).encode()
    rec["content_hash"] = hashlib.sha256(body).hexdigest()
    rec["signature"] = hmac.new(SIGNING_KEY, body, hashlib.sha256).hexdigest()
    return rec


def read_chunks(files, chunksize):
    for path in files:
        for ch in pd.read_csv(path, header=None, names=NAMES, usecols=USE, chunksize=chunksize,
                              dtype=str, encoding="latin-1", low_memory=False):
            ch["Label"] = pd.to_numeric(ch["Label"], errors="coerce").fillna(0).astype(int)
            ch["Stime"] = pd.to_numeric(ch["Stime"], errors="coerce")
            ch = ch.dropna(subset=["Stime"])
            ch["srcip"] = ch["srcip"].map(clean_ip)
            ch["dstip"] = ch["dstip"].map(clean_ip)
            ch["proto"] = ch["proto"].str.strip()
            ch["svc"] = [svc_key(s, port(p)) for s, p in zip(ch["service"], ch["dsport"])]
            ch["cat"] = [norm_cat(c, l) for c, l in zip(ch["attack_cat"], ch["Label"])]
            yield path, ch


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data-dir", required=True)
    ap.add_argument("--h", type=int, default=60, help="trace window in seconds")
    ap.add_argument("--chunksize", type=int, default=200_000)
    args = ap.parse_args()
    files = sorted(glob.glob(os.path.join(args.data_dir, "UNSW-NB15_[1-4].csv")))
    if not files:
        raise SystemExit("No UNSW-NB15_[1-4].csv files found in " + args.data_dir)

    # Pass 1: sessions, inventory of hosts seen in normal traffic, injection anchor times.
    hours, first_seen = set(), {}
    for _, ch in read_chunks(files, args.chunksize):
        hours.update((ch["Stime"] // 3600).astype(int).unique().tolist())
        ben = ch[ch["Label"] == 0]
        for col in ("srcip", "dstip"):
            g = ben.groupby(col)["Stime"].min()
            for ip, t in g.items():
                if ip not in first_seen or t < first_seen[ip]:
                    first_seen[ip] = t
    hours = sorted(hours)
    sessions, cur = [], [hours[0]]
    for h in hours[1:]:
        if h - cur[-1] > SESSION_GAP_HOURS:
            sessions.append(cur)
            cur = [h]
        else:
            cur.append(h)
    sessions.append(cur)
    s0_start, s1_start = sessions[0][0] * 3600, sessions[1][0] * 3600
    s1_end = (sessions[1][-1] + 1) * 3600
    T_onb, T_fail, T_rot = s1_start + 3 * 3600, s1_start + 5 * 3600, s1_start + 7 * 3600
    DUR = 3600

    # Trusted evidence E_t.
    ev = []
    for ip, t in sorted(first_seen.items()):
        r = role_of_subnet(ip)
        if r is None or ip.endswith(".255"):
            continue
        ev.append(sign({"type": "inventory", "host": ip, "role": r, "issuer": "asset-registry",
                        "valid_from": s0_start if t < s1_start else s1_start, "valid_to": None,
                        "policy_version": "v1" if t < s1_start else "v2", "approval": "approved"}))
    ev.append(sign({"type": "policy_version", "version": "v1", "issuer": "policy-board",
                    "valid_from": s0_start, "valid_to": s1_start, "approval": "approved"}))
    ev.append(sign({"type": "policy_version", "version": "v2", "issuer": "policy-board",
                    "valid_from": s1_start, "valid_to": None, "approval": "approved"}))
    ev.append(sign({"type": "inventory", "host": "59.166.0.10", "role": "client", "issuer": "asset-registry",
                    "valid_from": T_onb, "valid_to": None, "policy_version": "v2",
                    "approval": "approved", "change": "onboarding"}))
    ev.append(sign({"type": "failover", "standby": "149.171.126.20", "primary": "149.171.126.4",
                    "issuer": "noc", "valid_from": T_fail, "valid_to": T_fail + DUR,
                    "approval": "approved", "change": "failover"}))
    ev.append(sign({"type": "rotation", "old": "59.166.0.5", "new": "59.166.0.12", "role": "client",
                    "issuer": "identity-service", "valid_from": T_rot, "valid_to": None,
                    "approval": "approved", "change": "rotation"}))

    # Pass 2: traces with injected copies.
    traces = defaultdict(lambda: {"keys": set(), "n": 0, "na": 0, "cats": Counter()})
    inj_count = Counter()
    rot_pre = []  # .5 flows before T_rot in session 1, for the identity replay twin

    def add(t, src, dst, proto, svc, cat, fam):
        w = int(t // args.h) * args.h
        k = (w, src, dst, fam)
        tr = traces[k]
        tr["keys"].add(proto + "|" + svc)
        tr["n"] += 1
        if cat != "Normal":
            tr["na"] += 1
            tr["cats"][cat] += 1

    for path, ch in read_chunks(files, args.chunksize):
        for t, s, d, p, v, c in zip(ch["Stime"], ch["srcip"], ch["dstip"], ch["proto"], ch["svc"], ch["cat"]):
            # rotation: real .5 flows after T_rot are renamed to .12 (approved change)
            if s == "59.166.0.5" and T_rot <= t < s1_end:
                add(t, "59.166.0.12", d, p, v, c, "rotation")
                inj_count["rotation"] += 1
                continue
            add(t, s, d, p, v, c, "")
            if c != "Normal":
                continue
            if s == "59.166.0.3" and T_onb <= t < T_onb + DUR:
                add(t, "59.166.0.10", d, p, v, c, "onboarding"); inj_count["onboarding"] += 1
            if s == "59.166.0.6" and T_onb <= t < T_onb + DUR:
                add(t, "59.166.0.11", d, p, v, c, "rogue_onboarding"); inj_count["rogue_onboarding"] += 1
            if d == "149.171.126.4" and T_fail <= t < T_fail + DUR:
                add(t, s, "149.171.126.20", p, v, c, "failover"); inj_count["failover"] += 1
            if d == "149.171.126.7" and T_fail <= t < T_fail + DUR:
                add(t, s, "149.171.126.21", p, v, c, "unapproved_failover"); inj_count["unapproved_failover"] += 1
            if s == "59.166.0.5" and T_rot - DUR <= t < T_rot:
                rot_pre.append((t + DUR, d, p, v))
        print("chunk done:", os.path.basename(path), len(ch), flush=True)
    for t, d, p, v in rot_pre:
        add(t, "59.166.0.5", d, p, v, "Normal", "identity_replay")
        inj_count["identity_replay"] += 1

    with open("traces_unsw.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["trace_id", "session", "window_start", "src_ip", "dst_ip", "injected", "keys",
                    "n_flows", "n_attack_flows", "attack_cats"])
        for i, ((win, s, d, fam), tr) in enumerate(sorted(traces.items())):
            w.writerow(["T%07d" % i, 0 if win < s1_start else 1, win, s, d, fam,
                        ";".join(sorted(tr["keys"])), tr["n"], tr["na"],
                        ";".join("%s=%d" % kv for kv in tr["cats"].most_common())])
    json.dump({"signing": "HMAC-SHA256 (demo authority key)", "records": ev},
              open("evidence_unsw.json", "w"), indent=1)

    fam_tr = Counter(k[3] or ("attack" if v["na"] else "normal") for k, v in traces.items())
    summary = {"h_seconds": args.h, "session_starts": [s0_start, s1_start], "traces": len(traces),
               "traces_by_kind": dict(fam_tr), "injected_flows": dict(inj_count),
               "evidence_records": len(ev),
               "times_rel_session1_h": {"onboarding": 3, "failover": 5, "rotation": 7}}
    json.dump(summary, open("step5_summary_unsw.json", "w"), indent=1)
    print("\n===== RESULT =====")
    print(json.dumps(summary))
    print("Keep traces_unsw.csv and evidence_unsw.json for Step 6.")


if __name__ == "__main__":
    main()
