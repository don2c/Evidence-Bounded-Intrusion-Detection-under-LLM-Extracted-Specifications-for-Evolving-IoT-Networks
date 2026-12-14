"""Bot-IoT Step 8: anomaly-detection baselines on the same Bot-IoT traces as the monitor.

Same detectors as step8_baselines.py (UNSW). They are re-implementations of each method's
detection principle on the typed network event graph, not the original systems:
  kairos_style  : temporal node memory (decayed edge-type histograms) + edge-type prediction
  magic_style   : masked feature autoencoder + kNN distance to benign embeddings
  orthrus_style : edge-level reconstruction of flow attributes
  bilot_style   : MLP edge-type predictor on static node descriptors, no temporal memory
  iforest, autoencoder : trace-level feature detectors
  supervised_chrono : gradient boosting trained on labelled traces before the test sessions.
                  Bot-IoT sessions 0-2 hold only Reconnaissance, so DoS, DDoS and Theft in the
                  test sessions are unseen families (a chronological leave-family-out split).

Trace identity, labels and injected changes are read from traces_botiot.csv.gz and
step5_summary_botiot.json (Step 5), so every detector scores exactly the monitor's traces.
The raw files are read once more only to collect flow attributes.

Unsupervised detectors train on benign traces before the test sessions; thresholds are the
99th percentile of scores on a held-out 20% of those benign traces.

Usage (folder with the Step 5 and Step 6 outputs):
    python step8_baselines_botiot.py --data-dir "PATH\\TO\\Entire Dataset"
Outputs: step8_summary_botiot.json, baseline_scores_botiot.csv
"""
import argparse
import csv
import glob
import gzip
import json
import os
import re
import time
from collections import Counter

import numpy as np
import pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier, IsolationForest
from sklearn.neighbors import NearestNeighbors
from sklearn.neural_network import MLPClassifier, MLPRegressor
from sklearn.preprocessing import StandardScaler

DEFAULT = ["pkSeqID", "stime", "flgs", "proto", "saddr", "sport", "daddr", "dport", "pkts", "bytes",
           "state", "ltime", "seq", "dur", "mean", "stddev", "smac", "dmac", "sum", "min", "max",
           "soui", "doui", "sco", "dco", "spkts", "dpkts", "sbytes", "dbytes", "rate", "srate",
           "drate", "attack", "category", "subcategory"]
NUM = ["pkts", "bytes", "dur", "mean", "stddev", "sum", "min", "max", "spkts", "dpkts", "sbytes",
       "dbytes", "rate", "srate", "drate"]
USE = ["stime", "proto", "saddr", "daddr", "dport", "state", "attack", "category"] + NUM
STATES = ["CON", "INT", "REQ", "RST", "FIN", "URP", "ECO", "ACC", "CLO", "TST", "NRS"]
PEERS = {"192.168.100.147", "192.168.100.148", "192.168.100.149", "192.168.100.150"}
LAN = "192.168.100."
TWINS = ("rogue_onboarding", "unapproved_failover", "identity_replay")
APPROVED = ("onboarding", "failover", "rotation")
TOPK = 40
SEED = 7


def names(data_dir):
    p = glob.glob(os.path.join(data_dir, "*Feature_Names*.csv"))
    if p:
        txt = open(p[0], encoding="latin-1").read().replace("\n", ",").replace(";", ",")
        n = [x.strip().strip('"') for x in txt.split(",") if x.strip()]
        if len(n) >= 30:
            return n
    return DEFAULT


def port(v):
    s = str(v).strip()
    try:
        return int(s, 16) if s.lower().startswith("0x") else int(float(s))
    except ValueError:
        return -1


def svc_of(p):
    return "port:?" if p < 0 else ("port:%d" % p if p <= 49151 else "port:ephemeral")


def role(ip):
    if ip in PEERS:
        return "peer"
    if ip == LAN + "1":
        return "gateway"
    if ip == LAN + "255" or ip == "255.255.255.255":
        return "broadcast"
    if ip.startswith(LAN):
        return "device"
    if ip.startswith("224.") or ip.startswith("239.") or ip.lower().startswith("ff0"):
        return "multicast"
    return "external"


ROLES = ["device", "peer", "gateway", "broadcast", "multicast", "external"]


def load_traces(path):
    csv.field_size_limit(2 ** 31 - 1)          # flood traces list thousands of service keys
    rows = list(csv.DictReader(gzip.open(path, "rt", newline="")))
    keys = [(int(r["window_start"]), r["src_ip"], r["dst_ip"], r["injected"]) for r in rows]
    return rows, keys


def chunks(files, cols, chunksize, tmap):
    for path in files:
        for ch in pd.read_csv(path, header=None, names=cols, usecols=USE, dtype=str,
                              chunksize=chunksize, encoding="latin-1", low_memory=False):
            ch["stime"] = pd.to_numeric(ch["stime"], errors="coerce")
            ch = ch.dropna(subset=["stime"])
            att = pd.to_numeric(ch["attack"], errors="coerce").fillna(1).astype(int)
            key = ch["proto"].astype(str).str.strip() + "|" + ch["dport"].map(port).map(svc_of)
            st = ch["state"].astype(str).str.strip()
            out = pd.DataFrame({
                "t": ch["stime"].to_numpy(),
                "src": ch["saddr"].astype(str).str.strip().to_numpy(),
                "dst": ch["daddr"].astype(str).str.strip().to_numpy(),
                "et": key.map(tmap).fillna(TOPK).astype(int).to_numpy(),
                "st": st.where(st.isin(STATES), "other").to_numpy(),
                "normal": (att == 0).to_numpy(),
            })
            for c in NUM:
                v = pd.to_numeric(ch[c], errors="coerce").fillna(0).to_numpy(dtype=np.float64)
                out[c] = np.maximum(v, 0)
            yield path, out


def collect_features(files, cols, args, inj, tmap):
    """Replays the Step 5 injections on the raw flows and sums flow attributes per (trace, edge type)."""
    h = args.h
    hosts = inj["injection_hosts"]
    A, B, C = hosts["onboarding_base"], hosts["rogue_base"], hosts["rotation_old"]
    F, G = hosts["failover_primary"], hosts["unapproved_failover_primary"]
    T0 = inj["injection_window"]["start"]
    T_rot = inj["injection_window"]["rotation_at"]
    inj_end = inj["injection_window"]["end"]
    half = T_rot - T0
    T_onb = T_fail = T0
    DUR = inj_end - T0
    edge_parts, state_parts = [], []

    def absorb(df):
        df = df.assign(w=(df["t"] // h).astype("int64") * h)
        g = df.groupby(["w", "src", "dst", "fam", "et"])
        e = g[NUM].sum()
        e["cnt"] = g.size()
        edge_parts.append(e)
        state_parts.append(df.groupby(["w", "src", "dst", "fam", "st"]).size())

    pre_rot = []
    for path, df in chunks(files, cols, args.chunksize, tmap):
        df["fam"] = ""
        rot = (df["src"] == C) & (df["t"] >= T_rot) & (df["t"] < inj_end)
        df.loc[rot, "src"] = hosts["rot"]
        df.loc[rot, "fam"] = "rotation"
        nm = df["normal"]
        parts = [df]
        for name, mask, col, new in (
                ("onboarding", nm & (df["src"] == A) & (df["t"] >= T_onb) & (df["t"] < T_onb + DUR), "src", hosts["onb"]),
                ("rogue_onboarding", nm & (df["src"] == B) & (df["t"] >= T_onb) & (df["t"] < T_onb + DUR), "src", hosts["rogue"]),
                ("failover", nm & (df["dst"] == F) & (df["t"] >= T_fail) & (df["t"] < T_fail + DUR), "dst", hosts["standby"]),
                ("unapproved_failover", nm & (df["dst"] == G) & (df["t"] >= T_fail) & (df["t"] < T_fail + DUR), "dst", hosts["rogue_standby"])):
            x = df[mask].copy()
            x[col] = new
            x["fam"] = name
            parts.append(x)
        pr = df[nm & (df["src"] == C) & (df["t"] >= T0) & (df["t"] < T_rot)].copy()
        if len(pr):
            pr["t"] = pr["t"] + half
            pr["fam"] = "identity_replay"
            pre_rot.append(pr)
        absorb(pd.concat(parts, ignore_index=True))
        if len(edge_parts) > 50:                              # keep memory flat on the full dataset
            edge_parts[:] = [pd.concat(edge_parts).groupby(level=[0, 1, 2, 3, 4]).sum()]
            state_parts[:] = [pd.concat(state_parts).groupby(level=[0, 1, 2, 3, 4]).sum()]
        print("read", os.path.basename(path), len(df), flush=True)
    if pre_rot:
        absorb(pd.concat(pre_rot, ignore_index=True))
    E = pd.concat(edge_parts).groupby(level=[0, 1, 2, 3, 4]).sum()
    S = pd.concat(state_parts).groupby(level=[0, 1, 2, 3, 4]).sum()
    return E, S


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data-dir", required=True)
    ap.add_argument("--traces", default="traces_botiot.csv.gz")
    ap.add_argument("--step5-summary", default="step5_summary_botiot.json")
    ap.add_argument("--verdicts", default="verdicts_botiot_main.csv", help="monitor verdicts from Step 6")
    ap.add_argument("--test-from-session", type=int, default=3)
    ap.add_argument("--h", type=int, default=60)
    ap.add_argument("--chunksize", type=int, default=1_000_000)
    ap.add_argument("--max-train-edges", type=int, default=150_000)
    ap.add_argument("--max-files", type=int, default=0)
    args = ap.parse_args()
    files = glob.glob(os.path.join(args.data_dir, "UNSW_2018_IoT_Botnet_Dataset_*.csv"))
    files = sorted([f for f in files if re.search(r"_(\d+)\.csv$", f)],
                   key=lambda f: int(re.search(r"_(\d+)\.csv$", f).group(1)))
    if args.max_files:
        files = files[: args.max_files]
    if not files:
        raise SystemExit("No UNSW_2018_IoT_Botnet_Dataset_N.csv files found in " + args.data_dir)
    cols = names(args.data_dir)
    inj = json.load(open(args.step5_summary))
    rng = np.random.default_rng(SEED)
    t_start = time.time()

    rows, keys = load_traces(args.traces)
    N = len(rows)
    idx = {k: i for i, k in enumerate(keys)}
    tid = np.array([r["trace_id"] for r in rows])
    session = np.array([int(r["session"]) for r in rows])
    fam = np.array([r["injected"] for r in rows])
    n_att = np.array([int(r["n_attack_flows"]) for r in rows])
    attack = (n_att > 0) | np.isin(fam, TWINS)
    kind = np.where(fam != "", fam, np.where(n_att > 0, "attack", "normal"))
    topcat = np.array([r["attack_cats"].split(";")[0].split("=")[0] if r["attack_cats"] else "" for r in rows])
    train_sess = session < args.test_from_session
    print("traces:", N, flush=True)

    # Edge types: the TOPK most frequent service keys in benign training traces (others pooled).
    tf = Counter()
    for r, tr_ok, a in zip(rows, train_sess, attack):
        if tr_ok and not a and r["injected"] == "":
            tf.update(r["keys"].split(";"))
    top = [t for t, _ in tf.most_common(TOPK)]
    tmap = {t: i for i, t in enumerate(top)}

    E, S = collect_features(files, cols, args, inj, tmap)
    tkey = list(zip(E.index.get_level_values(0), E.index.get_level_values(1),
                    E.index.get_level_values(2), E.index.get_level_values(3)))
    e_tr = np.array([idx.get(k, -1) for k in tkey])
    missing = int((e_tr < 0).sum())
    keep = e_tr >= 0
    e_tr = e_tr[keep]
    e_type = E.index.get_level_values(4).to_numpy()[keep]
    e_cnt = E["cnt"].to_numpy(dtype=np.float64)[keep]
    e_sum = E[NUM].to_numpy(dtype=np.float64)[keep]
    e_num = np.log1p(e_sum / e_cnt[:, None])
    src_ip = [keys[i][1] for i in e_tr]
    dst_ip = [keys[i][2] for i in e_tr]
    win = np.array([k[0] for k in keys])
    n_edges = len(e_tr)
    print("edges:", n_edges, "| edge groups not matched to a trace:", missing, flush=True)

    # Trace features: edge-type histogram, attribute means, size, connection states.
    F_hist = np.zeros((N, TOPK + 1))
    np.add.at(F_hist, (e_tr, e_type), e_cnt)
    n_flows = np.maximum(F_hist.sum(1, keepdims=True), 1)
    F_num = np.zeros((N, len(NUM)))
    np.add.at(F_num, e_tr, e_sum)
    F_num = np.log1p(F_num / n_flows)
    st_cols = STATES + ["other"]
    F_st = np.zeros((N, len(st_cols)))
    for (w, s, d, f, st), c in S.items():
        i = idx.get((w, s, d, f))
        if i is not None:
            F_st[i, st_cols.index(st)] += c
    F_st /= n_flows
    X = np.hstack([F_hist / n_flows, F_num, np.log1p(n_flows), F_st]).astype(np.float32)

    benign0 = np.where(train_sess & (~attack) & (fam == ""))[0]
    rng.shuffle(benign0)
    cut = int(0.8 * len(benign0))
    train_tr, calib_tr = benign0[:cut], benign0[cut:]
    test = np.where(~train_sess)[0]
    is_train_tr = np.zeros(N, bool)
    is_train_tr[train_tr] = True
    print("benign training traces:", len(train_tr), "| calibration:", len(calib_tr), "| test:", len(test), flush=True)
    scores = {}

    sc = StandardScaler().fit(X[train_tr])
    Xs = np.clip(sc.transform(X), -50, 50).astype(np.float32)
    t0 = time.time()
    iso = IsolationForest(n_estimators=200, random_state=SEED).fit(Xs[train_tr])
    scores["iforest"] = -iso.score_samples(Xs)
    print("iforest done %.0fs" % (time.time() - t0), flush=True)

    t0 = time.time()
    sub = train_tr
    ae = MLPRegressor(hidden_layer_sizes=(64, 16, 64), max_iter=200, random_state=SEED).fit(Xs[sub], Xs[sub])
    scores["autoencoder"] = ((ae.predict(Xs) - Xs) ** 2).mean(1)
    print("autoencoder done %.0fs" % (time.time() - t0), flush=True)

    t0 = time.time()
    reps = 5
    Xin = np.vstack([Xs[sub] * (rng.random(Xs[sub].shape) > 0.5) for _ in range(reps)])
    mae = MLPRegressor(hidden_layer_sizes=(64, 16, 64), max_iter=200, random_state=SEED).fit(Xin, np.vstack([Xs[sub]] * reps))

    def embed(Z):
        a = Z
        for W, b in list(zip(mae.coefs_, mae.intercepts_))[:2]:
            a = np.maximum(a @ W + b, 0)
        return a
    nn = NearestNeighbors(n_neighbors=min(10, len(train_tr))).fit(embed(Xs[train_tr]))
    dist, _ = nn.kneighbors(embed(Xs))
    scores["magic_style"] = dist.mean(1)
    print("magic_style done %.0fs" % (time.time() - t0), flush=True)

    # KAIROS-style node memory, committed per window, decayed with a 10-minute half-life.
    order = np.argsort(win[e_tr], kind="stable")
    mem = {}
    S_src = np.zeros((n_edges, TOPK + 1), dtype=np.float32)
    S_dst = np.zeros((n_edges, TOPK + 1), dtype=np.float32)
    last_w, pending, cur_w = {}, [], None
    for j in order:
        w = win[e_tr[j]]
        if w != cur_w:
            for (node, et, c) in pending:
                mem.setdefault(node, np.zeros(TOPK + 1, dtype=np.float32))[et] += c
            pending, cur_w = [], w
        for node, M in ((src_ip[j], S_src), (dst_ip[j], S_dst)):
            v = mem.setdefault(node, np.zeros(TOPK + 1, dtype=np.float32))
            if node in last_w and last_w[node] != w:
                v *= 0.5 ** ((w - last_w[node]) / 600.0)
            last_w[node] = w
            M[j] = v / (v.sum() + 1e-6)
        pending.append((src_ip[j], e_type[j], e_cnt[j]))
        pending.append((dst_ip[j], e_type[j], e_cnt[j]))
    R_src = np.array([[role(s) == r for r in ROLES] for s in src_ip], dtype=np.float32)
    R_dst = np.array([[role(d) == r for r in ROLES] for d in dst_ip], dtype=np.float32)
    train_e = np.where(is_train_tr[e_tr])[0]
    if len(train_e) > args.max_train_edges:
        train_e = rng.choice(train_e, args.max_train_edges, replace=False)

    def trace_max(edge_scores):
        out = np.full(N, -np.inf)
        np.maximum.at(out, e_tr, edge_scores)
        return np.where(np.isfinite(out), out, 0.0)

    def nll(clf, Z, y):
        P = clf.predict_proba(Z)
        col = {c: i for i, c in enumerate(clf.classes_)}
        p = np.array([P[i, col[t]] if t in col else 1e-6 for i, t in enumerate(y)])
        return -np.log(np.clip(p, 1e-6, 1))

    t0 = time.time()
    Zk = np.hstack([S_src, S_dst, R_src, R_dst])
    kai = MLPClassifier(hidden_layer_sizes=(64,), max_iter=200, random_state=SEED).fit(Zk[train_e], e_type[train_e])
    scores["kairos_style"] = trace_max(nll(kai, Zk, e_type))
    print("kairos_style done %.0fs" % (time.time() - t0), flush=True)

    t0 = time.time()
    hosts = sorted({x for x, i in zip(src_ip + dst_ip, list(e_tr) * 2) if train_sess[i]})[:200]
    hmap = {x: i for i, x in enumerate(hosts)}
    H_src = np.zeros((n_edges, len(hosts) + 1), dtype=np.float32)
    H_dst = np.zeros((n_edges, len(hosts) + 1), dtype=np.float32)
    H_src[np.arange(n_edges), [hmap.get(s, len(hosts)) for s in src_ip]] = 1
    H_dst[np.arange(n_edges), [hmap.get(d, len(hosts)) for d in dst_ip]] = 1
    Zb = np.hstack([H_src, H_dst, R_src, R_dst])
    bil = MLPClassifier(hidden_layer_sizes=(32,), max_iter=200, random_state=SEED).fit(Zb[train_e], e_type[train_e])
    scores["bilot_style"] = trace_max(nll(bil, Zb, e_type))
    print("bilot_style done %.0fs" % (time.time() - t0), flush=True)

    t0 = time.time()
    T1 = np.zeros((n_edges, TOPK + 1), dtype=np.float32)
    T1[np.arange(n_edges), e_type] = 1
    Zo = np.hstack([T1, S_src, S_dst, R_src, R_dst])
    esc = StandardScaler().fit(e_num[train_e])
    Yo = np.clip(esc.transform(e_num), -50, 50)
    orr = MLPRegressor(hidden_layer_sizes=(64, 32), max_iter=200, random_state=SEED).fit(Zo[train_e], Yo[train_e])
    scores["orthrus_style"] = trace_max(((orr.predict(Zo) - Yo) ** 2).mean(1))
    print("orthrus_style done %.0fs" % (time.time() - t0), flush=True)

    mon = {}
    tstar_auth = None
    if os.path.exists(args.verdicts):
        with open(args.verdicts) as f:
            for r in csv.DictReader(f):
                mon[r["trace_id"]] = (r["verdict"], int(r["theta_star_auth"]))
        tstar_auth = np.array([mon.get(t, (None, -1))[1] for t in tid])
    else:
        print("note:", args.verdicts, "not found; FDV against theta* is skipped", flush=True)

    def pct(x):
        return round(100 * float(x.mean()), 2) if len(x) else None

    def evaluate(alert):
        t = test
        out = {"alert_rate_normal_pct": pct(alert[t][kind[t] == "normal"]),
               "alert_rate_approved_changes_pct": pct(alert[t][np.isin(kind[t], APPROVED)]),
               "recall_attacks_pct": pct(alert[t][attack[t]]),
               "recall_dataset_attacks_pct": pct(alert[t][kind[t] == "attack"]),
               "recall_twins_pct": pct(alert[t][np.isin(kind[t], TWINS)]),
               "per_family_recall_pct": {c: pct(alert[t][topcat[t] == c]) for c in sorted(set(topcat[t]) - {""})}}
        for fm in APPROVED + TWINS:
            out["alert_%s_pct" % fm] = pct(alert[t][kind[t] == fm])
        if tstar_auth is not None:
            ok = tstar_auth[t] >= 0
            out["fdv_vs_theta_star_pct"] = pct(((alert[t] == 1) != (tstar_auth[t] == 0))[ok])
        return out

    summary = {"dataset": "Bot-IoT", "traces": int(N), "test_sessions_from": args.test_from_session,
               "test_traces": int(len(test)), "train_benign": int(len(train_tr)),
               "calibration_benign": int(len(calib_tr)), "edge_groups_unmatched": missing,
               "threshold": "99th percentile of benign calibration scores", "methods": {}}
    out_rows = {"trace_id": tid, "session": session, "kind": kind, "attack": attack.astype(int)}
    for name, s in scores.items():
        thr = np.quantile(s[calib_tr], 0.99)
        alert = (s > thr).astype(int)
        summary["methods"][name] = evaluate(alert)
        out_rows[name + "_score"] = s
        out_rows[name + "_alert"] = alert

    # Supervised, chronological: trained on all labelled traces before the test sessions.
    t0 = time.time()
    tr_idx = np.where(train_sess & (fam == ""))[0]
    y = attack[tr_idx].astype(int)
    if 0 < y.sum() < len(y):
        clf = HistGradientBoostingClassifier(max_iter=200, random_state=SEED).fit(X[tr_idx], y)
        a = clf.predict(X).astype(int)
        res = evaluate(a)
        res["families_seen_in_training"] = sorted(set(topcat[tr_idx]) - {""})
        summary["methods"]["supervised_chrono"] = res
        out_rows["supervised_chrono_alert"] = a
        out_rows["supervised_chrono_score"] = clf.predict_proba(X)[:, 1]
    print("supervised done %.0fs" % (time.time() - t0), flush=True)

    if mon:
        v = np.array([mon.get(t, ("", -1))[0] for t in tid])
        summary["methods"]["monitor_main_for_reference"] = evaluate((v == "intrusion").astype(int))
    summary["seconds"] = round(time.time() - t_start, 1)
    json.dump(summary, open("step8_summary_botiot.json", "w"), indent=1)
    pd.DataFrame(out_rows).to_csv("baseline_scores_botiot.csv", index=False)
    print("\n===== RESULT =====")
    print(json.dumps(summary))


if __name__ == "__main__":
    main()
