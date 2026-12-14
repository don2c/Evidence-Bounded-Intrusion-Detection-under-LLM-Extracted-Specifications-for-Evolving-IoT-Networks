"""Step 8: anomaly-detection baselines on the same UNSW-NB15 traces as the monitor.

KAIROS, MAGIC and ORTHRUS were designed for host provenance graphs. Here each method's
detection principle is re-implemented on the typed network event graph (adaptations, not the
original systems):
  kairos_style  : temporal node memory (decayed edge-type histograms) + edge-type prediction;
                  score = -log p(observed edge type)                       [KAIROS]
  magic_style   : masked feature autoencoder over trace graph features; embedding outlier
                  score = mean kNN distance to benign training embeddings  [MAGIC]
  orthrus_style : edge-level reconstruction of flow attributes from edge type and node
                  context; score = reconstruction error                     [ORTHRUS]
  bilot_style   : simple MLP edge-type predictor on static node descriptors, no temporal
                  memory; score = -log p                                    [Bilot et al.]
  iforest       : Isolation Forest on trace features
  autoencoder   : MLP autoencoder on trace features; score = reconstruction error
  supervised_loafo : gradient boosting trained on labelled session-0 traces with one
                  attack family withheld, tested on that family in session 1

Unsupervised detectors train on benign session-0 traces only; thresholds are the 99th
percentile of scores on a held-out 20% of benign session-0 traces. Evaluation is on session 1.
An alert counts as an intrusion verdict and no alert as authorized, so FDV against theta*
is comparable with the monitor (verdicts_main.csv).

Usage:
    pip install scikit-learn
    python step8_baselines.py --data-dir "PATH\\TO\\CSV Files"
Outputs: step8_summary_unsw.json, baseline_scores_unsw.csv
"""
import argparse
import csv
import glob
import json
import os
import time
from collections import Counter, defaultdict

import numpy as np
import pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier, IsolationForest
from sklearn.neighbors import NearestNeighbors
from sklearn.neural_network import MLPClassifier, MLPRegressor
from sklearn.preprocessing import StandardScaler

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
NUM = ["dur", "sbytes", "dbytes", "sttl", "dttl", "Spkts", "Dpkts", "smeansz", "dmeansz", "Sload", "Dload"]
USE = ["srcip", "dstip", "dsport", "proto", "state", "service", "Stime", "attack_cat", "Label"] + NUM
TWINS = ("rogue_onboarding", "unapproved_failover", "identity_replay")
APPROVED = ("onboarding", "failover", "rotation")
TOPK = 40
SEED = 7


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


def role(ip):
    for p, r in (("59.166.0.", "client"), ("149.171.126.", "server"), ("175.45.176.", "external"), ("224.0.0.", "multicast")):
        if ip.startswith(p):
            return r
    return "infra" if ip.startswith("10.") or ip.startswith("192.168.") else "other"


def read_chunks(files, chunksize):
    for path in files:
        for ch in pd.read_csv(path, header=None, names=NAMES, usecols=USE, chunksize=chunksize,
                              dtype=str, encoding="latin-1", low_memory=False):
            ch["Label"] = pd.to_numeric(ch["Label"], errors="coerce").fillna(0).astype(int)
            ch["Stime"] = pd.to_numeric(ch["Stime"], errors="coerce")
            ch = ch.dropna(subset=["Stime"])
            for c in NUM:
                ch[c] = pd.to_numeric(ch[c], errors="coerce").fillna(0).astype(np.float32)
            ch["srcip"] = ch["srcip"].map(clean_ip)
            ch["dstip"] = ch["dstip"].map(clean_ip)
            ch["proto"] = ch["proto"].str.strip()
            ch["state"] = ch["state"].astype(str).str.strip()
            ch["svc"] = [svc_key(s, port(p)) for s, p in zip(ch["service"], ch["dsport"])]
            ch["cat"] = [norm_cat(c, l) for c, l in zip(ch["attack_cat"], ch["Label"])]
            yield path, ch


def build_traces(files, h, chunksize):
    """Same trace windows and injected events as step5_traces_unsw.py, with flow attributes."""
    hours = set()
    for _, ch in read_chunks(files, chunksize):
        hours.update((ch["Stime"] // 3600).astype(int).unique().tolist())
    hours = sorted(hours)
    sessions, cur = [], [hours[0]]
    for x in hours[1:]:
        if x - cur[-1] > 6:
            sessions.append(cur)
            cur = [x]
        else:
            cur.append(x)
    sessions.append(cur)
    s1_start = sessions[1][0] * 3600
    s1_end = (sessions[1][-1] + 1) * 3600
    T_onb, T_fail, T_rot, DUR = s1_start + 3 * 3600, s1_start + 5 * 3600, s1_start + 7 * 3600, 3600

    tr = {}
    edges = defaultdict(lambda: np.zeros(len(NUM) + 1, dtype=np.float64))  # (trace key, etype) -> [count, sums]
    rot_pre = []

    def add(t, s, d, p, v, st, c, num, fam):
        k = (int(t // h) * h, s, d, fam)
        x = tr.get(k)
        if x is None:
            x = tr[k] = {"n": 0, "na": 0, "cats": Counter(), "states": Counter()}
        x["n"] += 1
        x["states"][st] += 1
        if c != "Normal":
            x["na"] += 1
            x["cats"][c] += 1
        e = edges[(k, p + "|" + v)]
        e[0] += 1
        e[1:] += num

    for path, ch in read_chunks(files, chunksize):
        nums = ch[NUM].to_numpy(dtype=np.float64)
        for i, (t, s, d, p, v, st, c) in enumerate(zip(ch["Stime"], ch["srcip"], ch["dstip"], ch["proto"],
                                                       ch["svc"], ch["state"], ch["cat"])):
            num = nums[i]
            if s == "59.166.0.5" and T_rot <= t < s1_end:
                add(t, "59.166.0.12", d, p, v, st, c, num, "rotation")
                continue
            add(t, s, d, p, v, st, c, num, "")
            if c != "Normal":
                continue
            if s == "59.166.0.3" and T_onb <= t < T_onb + DUR:
                add(t, "59.166.0.10", d, p, v, st, c, num, "onboarding")
            if s == "59.166.0.6" and T_onb <= t < T_onb + DUR:
                add(t, "59.166.0.11", d, p, v, st, c, num, "rogue_onboarding")
            if d == "149.171.126.4" and T_fail <= t < T_fail + DUR:
                add(t, s, "149.171.126.20", p, v, st, c, num, "failover")
            if d == "149.171.126.7" and T_fail <= t < T_fail + DUR:
                add(t, s, "149.171.126.21", p, v, st, c, num, "unapproved_failover")
            if s == "59.166.0.5" and T_rot - DUR <= t < T_rot:
                rot_pre.append((t + DUR, d, p, v, st, num.copy()))
        print("read", os.path.basename(path), len(ch), flush=True)
    for t, d, p, v, st, num in rot_pre:
        add(t, "59.166.0.5", d, p, v, st, "Normal", num, "identity_replay")
    return tr, edges, s1_start


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data-dir", required=True)
    ap.add_argument("--verdicts", default="verdicts_main.csv", help="monitor verdicts from Step 6")
    ap.add_argument("--h", type=int, default=60)
    ap.add_argument("--chunksize", type=int, default=200_000)
    ap.add_argument("--max-train-edges", type=int, default=150_000)
    args = ap.parse_args()
    files = sorted(glob.glob(os.path.join(args.data_dir, "UNSW-NB15_[1-4].csv")))
    if not files:
        raise SystemExit("No UNSW-NB15_[1-4].csv files found in " + args.data_dir)
    rng = np.random.default_rng(SEED)
    t_start = time.time()

    tr, edges, s1_start = build_traces(files, args.h, args.chunksize)
    keys = sorted(tr)                                      # same order as step5 -> same trace ids
    idx = {k: i for i, k in enumerate(keys)}
    N = len(keys)
    tid = np.array(["T%07d" % i for i in range(N)])
    win = np.array([k[0] for k in keys])
    fam = np.array([k[3] for k in keys])
    session = (win >= s1_start).astype(int)
    n_att = np.array([tr[k]["na"] for k in keys])
    attack = (n_att > 0) | np.isin(fam, TWINS)
    kind = np.where(fam != "", fam, np.where(n_att > 0, "attack", "normal"))
    topcat = np.array([tr[k]["cats"].most_common(1)[0][0] if tr[k]["cats"] else "" for k in keys])
    print("traces:", N, flush=True)

    # Edge table.
    ek = list(edges.keys())
    e_tr = np.array([idx[k[0]] for k in ek])
    e_type_str = [k[1] for k in ek]
    E = np.vstack([edges[k] for k in ek])
    e_cnt = E[:, 0]
    e_num = np.log1p(np.maximum(E[:, 1:] / e_cnt[:, None], 0))
    type_freq = Counter(t for t, s in zip(e_type_str, session[e_tr]) if s == 0)
    top = [t for t, _ in type_freq.most_common(TOPK)]
    tmap = {t: i for i, t in enumerate(top)}
    e_type = np.array([tmap.get(t, TOPK) for t in e_type_str])
    src_ip = [keys[i][1] for i in e_tr]
    dst_ip = [keys[i][2] for i in e_tr]
    del edges

    # Trace features: edge-type histogram, attribute means, size, states.
    F_hist = np.zeros((N, TOPK + 1))
    np.add.at(F_hist, (e_tr, e_type), e_cnt)
    n_flows = F_hist.sum(1, keepdims=True)
    F_num = np.zeros((N, len(NUM)))
    np.add.at(F_num, e_tr, E[:, 1:])
    F_num = np.log1p(np.maximum(F_num / n_flows, 0))
    states = ["FIN", "CON", "INT", "REQ", "RST", "ECO", "CLO"]
    F_st = np.array([[tr[k]["states"].get(s, 0) for s in states] for k in keys]) / n_flows
    X = np.hstack([F_hist / n_flows, F_num, np.log1p(n_flows), F_st]).astype(np.float32)

    benign0 = np.where((session == 0) & (~attack) & (fam == ""))[0]
    rng.shuffle(benign0)
    cut = int(0.8 * len(benign0))
    train_tr, calib_tr = benign0[:cut], benign0[cut:]
    test = np.where(session == 1)[0]
    is_train_tr = np.zeros(N, bool)
    is_train_tr[train_tr] = True
    scores = {}

    # --- trace-level detectors
    sc = StandardScaler().fit(X[train_tr])
    Xs = sc.transform(X).astype(np.float32)
    t0 = time.time()
    iso = IsolationForest(n_estimators=200, random_state=SEED).fit(Xs[train_tr])
    scores["iforest"] = -iso.score_samples(Xs)
    print("iforest done %.0fs" % (time.time() - t0), flush=True)

    t0 = time.time()
    sub = rng.choice(train_tr, min(len(train_tr), 60000), replace=False)
    ae = MLPRegressor(hidden_layer_sizes=(64, 16, 64), max_iter=40, random_state=SEED).fit(Xs[sub], Xs[sub])
    scores["autoencoder"] = ((ae.predict(Xs) - Xs) ** 2).mean(1)
    print("autoencoder done %.0fs" % (time.time() - t0), flush=True)

    t0 = time.time()                                    # MAGIC-style masked autoencoder + kNN
    reps = 3
    Xin = np.vstack([Xs[sub] * (rng.random(Xs[sub].shape) > 0.5) for _ in range(reps)])
    mae = MLPRegressor(hidden_layer_sizes=(64, 16, 64), max_iter=40, random_state=SEED).fit(Xin, np.vstack([Xs[sub]] * reps))

    def embed(Z):
        a = Z
        for W, b in list(zip(mae.coefs_, mae.intercepts_))[:2]:
            a = np.maximum(a @ W + b, 0)
        return a
    knn_ref = embed(Xs[rng.choice(train_tr, min(len(train_tr), 20000), replace=False)])
    nn = NearestNeighbors(n_neighbors=10).fit(knn_ref)
    dist, _ = nn.kneighbors(embed(Xs))
    scores["magic_style"] = dist.mean(1)
    print("magic_style done %.0fs" % (time.time() - t0), flush=True)

    # --- edge-level detectors
    # KAIROS-style node memory: decayed histogram of edge types per node, updated per window.
    order = np.argsort(win[e_tr], kind="stable")
    mem = defaultdict(lambda: np.zeros(TOPK + 1, dtype=np.float32))
    S_src = np.zeros((len(ek), TOPK + 1), dtype=np.float32)
    S_dst = np.zeros((len(ek), TOPK + 1), dtype=np.float32)
    last_w = {}
    pending = []
    cur_w = None
    for j in order:
        w = win[e_tr[j]]
        if w != cur_w:
            for (node, et, c) in pending:                  # commit previous window
                mem[node][et] += c
            pending, cur_w = [], w
        for node, M in ((src_ip[j], S_src), (dst_ip[j], S_dst)):
            if node in last_w and last_w[node] != w:
                mem[node] *= 0.5 ** ((w - last_w[node]) / 600.0)
            last_w[node] = w
            v = mem[node]
            M[j] = v / (v.sum() + 1e-6)
        pending.append((src_ip[j], e_type[j], e_cnt[j]))
        pending.append((dst_ip[j], e_type[j], e_cnt[j]))
    roles = ["client", "server", "external", "infra", "multicast", "other"]
    R_src = np.array([[role(s) == r for r in roles] for s in src_ip], dtype=np.float32)
    R_dst = np.array([[role(d) == r for r in roles] for d in dst_ip], dtype=np.float32)
    train_e = np.where(is_train_tr[e_tr])[0]
    if len(train_e) > args.max_train_edges:
        train_e = rng.choice(train_e, args.max_train_edges, replace=False)

    def trace_max(edge_scores):
        out = np.full(N, -np.inf)
        np.maximum.at(out, e_tr, edge_scores)
        return out

    def nll(clf, Z, y):
        P = clf.predict_proba(Z)
        col = {c: i for i, c in enumerate(clf.classes_)}
        p = np.array([P[i, col[t]] if t in col else 1e-6 for i, t in enumerate(y)])
        return -np.log(np.clip(p, 1e-6, 1))

    t0 = time.time()
    Zk = np.hstack([S_src, S_dst, R_src, R_dst])
    kai = MLPClassifier(hidden_layer_sizes=(64,), max_iter=30, random_state=SEED).fit(Zk[train_e], e_type[train_e])
    scores["kairos_style"] = trace_max(nll(kai, Zk, e_type))
    print("kairos_style done %.0fs" % (time.time() - t0), flush=True)

    t0 = time.time()
    hosts = sorted({h for h, s in zip(src_ip + dst_ip, list(session[e_tr]) * 2) if s == 0})[:200]
    hmap = {h: i for i, h in enumerate(hosts)}
    H_src = np.zeros((len(ek), len(hosts) + 1), dtype=np.float32)
    H_dst = np.zeros((len(ek), len(hosts) + 1), dtype=np.float32)
    H_src[np.arange(len(ek)), [hmap.get(s, len(hosts)) for s in src_ip]] = 1
    H_dst[np.arange(len(ek)), [hmap.get(d, len(hosts)) for d in dst_ip]] = 1
    Zb = np.hstack([H_src, H_dst, R_src, R_dst])
    bil = MLPClassifier(hidden_layer_sizes=(32,), max_iter=30, random_state=SEED).fit(Zb[train_e], e_type[train_e])
    scores["bilot_style"] = trace_max(nll(bil, Zb, e_type))
    print("bilot_style done %.0fs" % (time.time() - t0), flush=True)

    t0 = time.time()
    T1 = np.zeros((len(ek), TOPK + 1), dtype=np.float32)
    T1[np.arange(len(ek)), e_type] = 1
    Zo = np.hstack([T1, S_src, S_dst, R_src, R_dst])
    esc = StandardScaler().fit(e_num[train_e])
    Yo = esc.transform(e_num)
    orr = MLPRegressor(hidden_layer_sizes=(64, 32), max_iter=30, random_state=SEED).fit(Zo[train_e], Yo[train_e])
    scores["orthrus_style"] = trace_max(((orr.predict(Zo) - Yo) ** 2).mean(1))
    print("orthrus_style done %.0fs" % (time.time() - t0), flush=True)

    # --- thresholds and evaluation
    tstar_auth = None
    mon = {}
    if os.path.exists(args.verdicts):
        with open(args.verdicts) as f:
            for r in csv.DictReader(f):
                mon[r["trace_id"]] = (r["verdict"], int(r["theta_star_auth"]))
        tstar_auth = np.array([mon.get(t, (None, -1))[1] for t in tid])

    def evaluate(alert):
        out = {}
        t = test
        out["alert_rate_normal_pct"] = round(100 * alert[t][kind[t] == "normal"].mean(), 2)
        out["alert_rate_approved_changes_pct"] = round(100 * alert[t][np.isin(kind[t], APPROVED)].mean(), 2)
        out["recall_attacks_pct"] = round(100 * alert[t][attack[t]].mean(), 2)
        out["recall_twins_pct"] = round(100 * alert[t][np.isin(kind[t], TWINS)].mean(), 2)
        out["per_family_recall_pct"] = {c: round(100 * alert[t][topcat[t] == c].mean(), 2)
                                        for c in sorted(set(topcat[t]) - {""})}
        for fm in APPROVED + TWINS:
            out["alert_%s_pct" % fm] = round(100 * alert[t][kind[t] == fm].mean(), 2)
        if tstar_auth is not None:
            ok = tstar_auth[t] >= 0
            out["fdv_vs_theta_star_pct"] = round(100 * ((alert[t] == 1) == (tstar_auth[t] == 1))[ok].mean(), 2)
        return out

    summary = {"traces": int(N), "test_traces_session1": int(len(test)), "train_benign": int(len(train_tr)),
               "calibration_benign": int(len(calib_tr)), "threshold": "99th percentile of benign calibration scores",
               "methods": {}}
    rows = {"trace_id": tid, "session": session, "kind": kind, "attack": attack.astype(int)}
    for name, s in scores.items():
        thr = np.quantile(s[calib_tr], 0.99)
        alert = (s > thr).astype(int)
        summary["methods"][name] = evaluate(alert)
        rows[name + "_score"] = s
        rows[name + "_alert"] = alert

    # Supervised chronological LOAFO: train on session 0 with one family withheld.
    t0 = time.time()
    fams = sorted(set(topcat[(session == 0) & (n_att > 0)]) - {""})
    lo = {}
    for f_out in fams + list(TWINS):
        tr_idx = np.where((session == 0) & (fam == "") & (topcat != f_out))[0]
        y = attack[tr_idx].astype(int)
        if y.sum() == 0:
            continue
        clf = HistGradientBoostingClassifier(max_iter=200, random_state=SEED).fit(X[tr_idx], y)
        te = np.where((session == 1) & ((kind == "normal") | np.isin(kind, APPROVED) |
                                        (topcat == f_out) | (kind == f_out)))[0]
        a = clf.predict(X[te])
        tgt = (topcat[te] == f_out) | (kind[te] == f_out)
        lo[f_out] = {"recall_withheld_pct": round(100 * a[tgt].mean(), 2),
                     "alert_rate_normal_pct": round(100 * a[kind[te] == "normal"].mean(), 2),
                     "alert_rate_approved_changes_pct": round(100 * a[np.isin(kind[te], APPROVED)].mean(), 2)}
    summary["methods"]["supervised_loafo"] = lo
    print("supervised LOAFO done %.0fs" % (time.time() - t0), flush=True)

    if mon:
        v = np.array([mon.get(t, ("", -1))[0] for t in tid])
        alert = (v == "intrusion").astype(int)
        summary["methods"]["monitor_main_for_reference"] = evaluate(alert)
    summary["seconds"] = round(time.time() - t_start, 1)
    json.dump(summary, open("step8_summary_unsw.json", "w"), indent=1)
    pd.DataFrame(rows).to_csv("baseline_scores_unsw.csv", index=False)
    print("\n===== RESULT =====")
    print(json.dumps(summary))


if __name__ == "__main__":
    main()
