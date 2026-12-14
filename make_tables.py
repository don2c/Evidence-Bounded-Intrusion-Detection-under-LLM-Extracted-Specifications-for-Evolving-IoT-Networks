"""Build every table of the paper from the files in results/ (written by reproduce.py).

    python make_tables.py            -> tables/tables.md and tables/table_<n>.tex

A table whose inputs are missing is listed with the part of reproduce.py that produces them.
"""
import glob
import json
import os

ROOT = os.path.dirname(os.path.abspath(__file__))
RES = os.path.join(ROOT, "results")
OUT = os.path.join(ROOT, "tables")
DS = ["unsw", "botiot", "cicids", "iot23"]
NAME = {"unsw": "UNSW-NB15", "botiot": "Bot-IoT", "cicids": "CICIDS2018", "iot23": "IoT-23"}
MAIN = {"unsw": "main", "botiot": "botiot_main", "cicids": "cicids_main_cov", "iot23": "iot23_main"}
TWINS = ("rogue_onboarding", "unapproved_failover", "identity_replay")
APPROVED = ("onboarding", "failover", "rotation")
TABLES = []


def load(name):
    p = os.path.join(RES, name)
    return json.load(open(p)) if os.path.exists(p) else None


def fmt(v, nd=1):
    if v is None:
        return "--"
    if isinstance(v, float):
        return ("%." + str(nd) + "f") % v
    if isinstance(v, (list, tuple)):
        return "(" + ",".join(fmt(x, nd) for x in v) + ")"
    return str(v)


def table(num, title, header, rows, missing=None):
    TABLES.append((num, title, header, rows, missing))


def pct_kinds(s6, kinds, verdict):
    bk = s6["by_kind"]
    n = sum(bk[k]["traces"] for k in kinds if k in bk)
    return round(100 * sum(bk[k]["verdicts"].get(verdict, 0) for k in kinds if k in bk) / n, 1) if n else None


def final_verdict(s6):
    v = s6["overall"]["verdicts"]
    return max(v, key=v.get) if v else "--"


# ---------------------------------------------------------------- tables
def t3():
    import csv
    cnt, rows = {}, []
    for d in DS:
        f = os.path.join(ROOT, "data", "theta_rule_clause_%s.csv" % d)
        if os.path.exists(f):
            v = [r["version"] for r in csv.DictReader(open(f))]
            cnt[d] = {"rules": len(v), "v1": sum(x.startswith("v1") for x in v), "v2": sum(x.startswith("v2") for x in v)}
    s6 = {d: load("step6_summary_%s.json" % MAIN[d]) for d in DS}
    if len(cnt) < len(DS) or not any(s6.values()):
        return table("III", "Evaluation setups", [], [], "policy, traces, monitor")
    rows.append(["Traces evaluated"] + [fmt(s6[d]["overall"]["traces"]) if s6[d] else "--" for d in DS])
    rows.append(["Attack traces (dataset)"] + [fmt(s6[d]["by_kind"].get("attack", {}).get("traces")) if s6[d] else "--" for d in DS])
    rows.append(["Twin traces"] + [fmt(sum(s6[d]["by_kind"].get(k, {}).get("traces", 0) for k in TWINS)) if s6[d] else "--" for d in DS])
    rows.append(["Rules in theta* (v1/v2)"] + ["%d (%d/%d)" % (cnt[d]["rules"], cnt[d]["v1"], cnt[d]["v2"]) for d in DS])
    table("III", "Evaluation setups", [""] + [NAME[d] for d in DS], rows)


def t4():
    ex = load("extraction.json")
    if not ex:
        return table("IV", "Extraction distance and calibrated budget", [], [], "extraction")
    rows = [["Test document d (omissions/fabrications)"] + ["%d / %d" % tuple(ex[d]["test_dist"]) for d in DS],
            ["Held-out paraphrase"] + ["%d / %d" % tuple(ex[d]["para_dist"]) for d in DS],
            ["Budget (k_ins, k_del)"] + [fmt(ex[d]["budget"]) for d in DS],
            ["Test distance within budget"] + ["yes" if ex[d]["within_budget"] else "no" for d in DS],
            ["theta* in U_t"] + [ex[d]["universe"].split("theta*_in_U=")[1].split()[0] for d in DS]]
    rows[-1][3] += " (%s)" % ex["cicids"]["universe_srcmut"].split("theta*_in_U=")[1].split()[0]
    rows.append(["Accepted rules (test document)"] + [fmt(ex[d]["accepted_rules"]) for d in DS])
    table("IV", "Extraction distance (omissions / fabrications), calibrated budget and coverage of theta* by U_t "
                "(in brackets: with source-role mutation)", [""] + [NAME[d] for d in DS], rows)


def t5():
    runs = load("llm_runs.json")
    if not runs:
        return table("V", "Calibration and monitoring across three LLMs", [], [], "llms")
    rows = []
    for d in DS:
        for r in sorted((r for r in runs if r["dataset"] == d), key=lambda r: r["model"], reverse=True):
            fdv = r["false_definite"]
            if r["verdicts"].get("inconsistent", 0) > 0.5 * sum(r["verdicts"].values()):
                fdv = "inconsistent"
            extra = load("step6_summary_llm_cicids_srcmut_%s.json" % r["model"].split(":")[0]) if d == "cicids" else None
            if extra:
                fdv = "%s (%s with source-role mutation)" % (fdv, extra["overall"]["false_definite"])
            rows.append([NAME[d], r["model"], fmt(r["test_dist"]), fmt(r["budget"]), r["theta_in_U"],
                         fmt(r["initial_coverage_pct"]), fmt(r["validated"]), fmt(fdv)])
    table("V", "Calibration and monitoring across three LLMs", ["Dataset", "LLM", "Test d", "Budget", "theta* in U_t",
                                                                "Decided first (%)", "Validations", "FDV"], rows)


def t6():
    cols = [("unsw", "main"), ("botiot", "botiot_main"), ("cicids", "cicids_main"), ("cicids", "cicids_main_cov"),
            ("iot23", "iot23_main")]
    s = [load("step6_summary_%s.json" % t) for _, t in cols]
    if not any(s):
        return table("VI", "Monitor results over all sessions", [], [], "monitor")
    head = [""] + ["%s %s" % (NAME[d], fmt(x["config"]["k_ins"]) + "," + fmt(x["config"]["k_del"]) if x else "")
                   for (d, _), x in zip(cols, s)]
    g = lambda f: [f(x) if x else "--" for x in s]  # noqa: E731
    dfn = lambda f: (lambda x: "--" if final_verdict(x) == "inconsistent" else f(x))  # noqa: E731
    rows = [["Decided before evidence (%)"] + g(lambda x: fmt(x["initial_coverage_pct"])),
            ["Validations"] + g(lambda x: fmt(x["validated_rules"])),
            ["Final verdict"] + g(lambda x: "inconsistent" if final_verdict(x) == "inconsistent" else "definite"),
            ["False definite verdicts"] + g(lambda x: fmt(x["overall"]["false_definite"])),
            ["Twins detected (%)"] + g(dfn(lambda x: fmt(pct_kinds(x, TWINS, "intrusion")))),
            ["Approved changes authorized (%)"] + g(dfn(lambda x: fmt(pct_kinds(x, APPROVED, "authorized")))),
            ["Dataset-attack recall (%)"] + g(dfn(lambda x: fmt(x["by_kind"].get("attack", {}).get("attack_recall_pct")))),
            ["Recall incl. twins (%)"] + g(dfn(lambda x: fmt(x["overall"]["attack_recall_pct"]))),
            ["Attacks authorized by theta*"] + g(dfn(lambda x: fmt(x["overall"]["attack_authorized_by_theta_star"])))]
    table("VI", "Monitor results over all sessions (CICIDS2018 at the calibrated and the post hoc budget)", head, rows)
    extra = []
    for tag, label in (("cicids_srcmut", "CICIDS2018, post hoc budget, source-role mutation"),
                       ("cicids_internal", "CICIDS2018, internal-only web policy")):
        x = load("step6_summary_%s.json" % tag)
        if x:
            extra.append([label, fmt(x["validated_rules"]), fmt(x["overall"]["false_definite"]),
                          fmt(x["by_kind"].get("attack", {}).get("attack_recall_pct")),
                          fmt(x["by_kind"].get("attack", {}).get("traces"))])
    if extra:
        table("VI-b", "Further CICIDS2018 runs reported in the text", ["Run", "Validations", "FDV",
                                                                       "Dataset-attack recall (%)", "Attack traces"], extra)


def t7():
    a = {d: load("step14_acquisition_%s.json" % d) for d in ("unsw", "botiot", "cicids")}
    if not any(a.values()):
        return table("VII", "Evidence-acquisition strategies", [], [], "acquisition")
    rows = []
    for s, label in (("ilp", "Hitting set (ILP)"), ("greedy", "Greedy"), ("random", "Random (10 seeds)"),
                     ("sequential", "Sequential"), ("all", "Ask all")):
        row = [label]
        for d in ("unsw", "botiot", "cicids"):
            r = (a[d] or {}).get(s)
            if not r:
                row.append("--")
            elif s == "random":
                rr = r["rounds"]
                row.append("%s / %s / %s" % (fmt(r["validations"][0], 0), "%d--%d" % (rr[1], rr[2]) if rr[1] != rr[2]
                                             else fmt(rr[1]), fmt(r["wall_s"][0])))
            else:
                row.append("%s / %s / %s" % (r["validations"], r["rounds"], fmt(r["wall_s"])))
        rows.append(row)
    rows.append(["Pairs with one separating rule (%)"] + [fmt((a[d] or {}).get("ilp", {}).get("pairs_with_one_query_pct"), 0)
                                                          for d in ("unsw", "botiot", "cicids")])
    table("VII", "Evidence-acquisition strategies: validations / rounds / monitor time (s)",
          ["Strategy", "UNSW-NB15", "Bot-IoT", "CICIDS2018"], rows)


def t8():
    p = {d: load("step11_perf_%s.json" % d) for d in DS}
    if not any(p.values()):
        return table("VIII", "Monitor cost", [], [], "perf")
    g = lambda f: [f(p[d]) if p[d] else "--" for d in DS]  # noqa: E731
    share = lambda x: fmt(100 * x["check_ms"]["total_s"] / max(x["query_latency_ms"]["total_s"], 1e-9), 0)  # noqa: E731
    rows = [["Traces / distinct queries"] + g(lambda x: "%s / %s" % (x["traces"], x["distinct_queries"])),
            ["Latency p50 / p95 (ms)"] + g(lambda x: "%.2f / %.2f" % (x["query_latency_ms"]["p50"], x["query_latency_ms"]["p95"])),
            ["Latency p99 / max (ms)"] + g(lambda x: "%.2f / %.1f" % (x["query_latency_ms"]["p99"], x["query_latency_ms"]["max"])),
            ["Checking share of query time (%)"] + g(share),
            ["CNF clauses p99 / max"] + g(lambda x: "%s / %s" % (x["cnf_clauses"]["p99"], x["cnf_clauses"]["max"])),
            ["Abstentions"] + g(lambda x: fmt(x["abstain"])),
            ["Monitor wall time (s)"] + g(lambda x: fmt(x["monitor_wall_s"])),
            ["Peak memory (MB)"] + g(lambda x: fmt(x["peak_memory_mb"], 0))]
    table("VIII", "Monitor cost (latency per distinct query)", [""] + [NAME[d] for d in DS], rows)


def t9():
    rows = []
    for d in ("unsw", "botiot"):
        c = load("step11_faults_ci_%s.json" % d)
        if not c:
            continue
        cfgs = sorted({k.split("|")[1] for k in c})
        for cfg in cfgs:
            row = [NAME[d], cfg]
            for rate in ("0.05", "0.10", "0.20"):
                m = c.get("%s|%s" % (rate, cfg))
                row.append("%s [%s, %s]" % (fmt(m["fdv_pct"]["mean"], 2), fmt(m["fdv_pct"]["ci95"][0], 2),
                                            fmt(m["fdv_pct"]["ci95"][1], 2)) if m else "--")
            rows.append(row)
            rows.append([NAME[d], cfg + ": validations"] + [fmt(c.get("%s|%s" % (r, cfg), {}).get("validated_rules", {}).get("mean"), 0)
                                                            for r in ("0.05", "0.10", "0.20")])
    table("IX", "Fault injection (mean over ten seeds, 95% bootstrap interval): false definite verdicts (%)",
          ["Dataset", "Configuration", "5%", "10%", "20%"], rows, None if rows else "faults")


def t10():
    rows = []
    for d in DS:
        h = load("step9_hybrid_%s.json" % d)
        if not h:
            continue
        m = h["monitor_only"]
        rows.append([NAME[d], "Monitor", fmt(m["normal_alert_pct"], 2), fmt(m["approved_changes_alert_pct"], 2),
                     fmt(m["twins_detected_pct"], 2), fmt(m["all_attacks_detected_pct"])])
        for det, r in sorted(h["combined"].items()):
            a = r["detector_alone"]
            rows.append([NAME[d], det, fmt(a["normal_alert_pct"], 2), fmt(a["approved_changes_alert_pct"], 2),
                         fmt(a["twins_detected_pct"], 2), fmt(a["all_attacks_detected_pct"])])
    table("X", "Monitor against every anomaly detector (test sessions, %; attack columns include twins)",
          ["Dataset", "Method", "Normal flagged", "Approved flagged", "Twins", "All attacks"], rows,
          None if rows else "baselines, hybrid")


def t11():
    s = load("step13_select.json")
    if not s:
        return table("XI", "Monitor alone and combined with the detector chosen on validation sessions", [], [], "hybrid")
    rows = []
    for d in DS:
        r = s["global"].get(d)
        if not r:
            continue
        n_obs = (load("step9_hybrid_%s.json" % d) or {}).get("obs_equivalent_attack_traces")
        rows.append([NAME[d], fmt(n_obs), fmt(r["monitor"]["all_attacks_detected_pct"]),
                     fmt(r["combined"]["all_attacks_detected_pct"]), fmt(r["combined"]["obs_equivalent_attacks_detected_pct"]),
                     "%s -> %s" % (fmt(r["monitor"]["normal_alert_pct"], 2), fmt(r["combined"]["normal_alert_pct"], 2))])
    u = s["per_dataset"].get("unsw")
    if u and u["detector"] != s["global_detector"]:
        rows.append(["UNSW-NB15 + %s (chosen on UNSW-NB15 alone)" % u["detector"], "",
                     fmt(u["monitor"]["all_attacks_detected_pct"]), fmt(u["combined"]["all_attacks_detected_pct"]),
                     fmt(u["combined"]["obs_equivalent_attacks_detected_pct"]),
                     "%s -> %s" % (fmt(u["monitor"]["normal_alert_pct"], 2), fmt(u["combined"]["normal_alert_pct"], 2))])
    h = load("step9_hybrid_unsw.json")
    if h:
        best = max(((det, r["monitor_plus_detector"]["all_attacks_detected_pct"]) for det, r in h["combined"].items()
                    if not det.startswith("supervised")), key=lambda t: t[1] or 0)
        c = h["combined"][best[0]]["monitor_plus_detector"]
        rows.append(["UNSW-NB15 + %s (chosen on test results)" % best[0], "",
                     fmt(h["monitor_only"]["all_attacks_detected_pct"]), fmt(c["all_attacks_detected_pct"]),
                     fmt(c["obs_equivalent_attacks_detected_pct"]),
                     "%s -> %s" % (fmt(h["monitor_only"]["normal_alert_pct"], 2), fmt(c["normal_alert_pct"], 2))])
    table("XI", "Monitor alone and combined with the %s detector, chosen on validation sessions" % s["global_detector"],
          ["Dataset", "Policy-compl. attack traces", "Monitor attacks (%)", "Combined attacks (%)",
           "Policy-compl. detected (%)", "Normal alerts (%)"], rows)


def t12():
    a = {d: load("step10_ablation_%s.json" % d) for d in DS}
    if not any(a.values()):
        return table("XII", "Monitor against a mined allowlist", [], [], "ablation")
    v = lambda r, k: fmt(r[k][0], 2) if r.get(k) else "--"  # noqa: E731
    v3 = lambda r, k: fmt(r[k][0], 3) if r.get(k) else "--"  # noqa: E731
    g = lambda f: [f(a[d]) if a[d] else "--" for d in DS]  # noqa: E731
    rows = [["theta* rules unseen in training"] + g(lambda x: "%d/%d" % (x["theta_star_keys_unseen_in_training"], x["theta_star_keys"])),
            ["v2-only traces"] + g(lambda x: fmt(x["monitor"]["n_v2only"])),
            ["v2-only flagged"] + g(lambda x: "%s / %s" % (v(x["monitor"], "v2only_flagged"), v(x["mined_1"], "v2only_flagged"))),
            ["Normal flagged"] + g(lambda x: "%s / %s" % (v(x["monitor"], "normal_flagged"), v(x["mined_1"], "normal_flagged"))),
            ["False definite verdicts"] + g(lambda x: "%s / %s" % (v3(x["monitor"], "fdv"), v3(x["mined_1"], "fdv"))),
            ["Twins detected"] + g(lambda x: "%s / %s" % (v(x["monitor"], "twins_detected"), v(x["mined_1"], "twins_detected"))),
            ["Attack recall"] + g(lambda x: "%s / %s" % (v(x["monitor"], "attack_recall"), v(x["mined_1"], "attack_recall")))]
    table("XII", "Monitor against a mined allowlist with the same evidence (test sessions, %; monitor / allowlist)",
          [""] + [NAME[d] for d in DS], rows)


def t13():
    t = load("temporal_result.json")
    if not t:
        return table("XIII", "Temporal guards and evidence order on IoT-23", [], [], "temporal")
    kinds = [("maint_window", "In maintenance window"), ("maint_outside", "Outside window (twin)"),
             ("maint_forged", "Forged window (twin)"), ("onboarding2", "After onboarding record"),
             ("premature_onboarding", "Before onboarding record (twin)")]
    m, d, gm, gd = t["monitor"], t["direct"], t["guard_drop"]["calibrated"], t["guard_drop"]["direct"]
    rows = [[label] + [fmt(x["correct_pct_by_kind"].get(k)) for x in (m, d, gm, gd)] for k, label in kinds]
    rows.append(["False definite verdicts"] + [fmt(x["fdv"]) for x in (m, d, gm, gd)])
    rows.append(["Validations", fmt(m["validated"]), "--", fmt(gm["validated"]), "--"])
    rows.append(["Test / paraphrase distance, budget", fmt(t["test_dist"]), fmt(t["para_dist"]), fmt(t["budget"]), ""])
    table("XIII", "Temporal guards and evidence order on IoT-23: correct verdicts (%)",
          ["Case", "Monitor (guard extracted)", "Direct (guard extracted)", "Monitor (guard dropped)",
           "Direct (guard dropped)"], rows)


def t14():
    r, s = load("mud_result_qwen2_5_7b.json"), load("mud_result_qwen2_5_7b_strict.json")
    if not (r or s):
        return table("XIV", "MUD profiles as theta*", [], [], "mud")
    xs = [s, r]
    g = lambda f: [f(x) if x else "--" for x in xs]  # noqa: E731
    rows = [["Rules in R-hat"] + g(lambda x: fmt(x["R_hat_size"])),
            ["Test / held-out d"] + g(lambda x: "%s / %s" % (fmt(x["test_dist"]), fmt(x["heldout_dist"]))),
            ["Calibrated budget"] + g(lambda x: fmt(x["budget"])),
            ["Test distance within budget"] + g(lambda x: "yes" if x["test_dist"][0] <= x["budget"][0]
                                                 and x["test_dist"][1] <= x["budget"][1] else "no"),
            ["Monitor: decided before evidence (intrusion / authorized)"]
            + g(lambda x: "%d / %d" % (x["monitor"]["initial"].get("intrusion", 0), x["monitor"]["initial"].get("authorized", 0))),
            ["Monitor: validations / FDV"] + g(lambda x: "%s / %s" % (x["monitor"]["validated"], x["monitor"]["overall"]["false_definite"])),
            ["Direct R-hat: FDV / normal flagged (%)"] + g(lambda x: "%s / %s" % (x["direct"]["overall"]["false_definite"],
                                                                                 fmt(x["direct"]["overall"]["normal_alarm_pct"])))]
    x = r or s
    label = {"ArpSpoof": "ARP spoofing", "TcpSynDevice": "SYN flood from the LAN", "TcpSynReflection-L": "SYN reflection, LAN",
             "TcpSynReflection-W": "SYN reflection, Internet", "normal": "Normal"}
    for k, name in label.items():
        b = x["monitor"]["by_kind"].get(k)
        if b:
            n = b["traces"]
            comp = b["attack_mud_compliant"] if k != "normal" else n - b["normal_mud_violating"]
            rows.append([name + ": traces / MUD-compliant / intrusion (%)",
                         "%d / %d / %.1f" % (n, comp, 100 * b["verdicts"].get("intrusion", 0) / n), ""])
    table("XIV", "MUD profiles as theta* (%s rules, %s traces)" % (x["test_aces"], x["traces"]),
          ["", "Strict validator", "Repairing validator"], rows)


def scenarios():
    rows = []
    for sc in ("34-1", "36-1"):
        r = load("iot23_%s_result.json" % sc)
        if r:
            o = r["overall"]
            rows.append([sc, fmt(r["theta_rules_v1_v2"]), fmt(r["dist_test_v2"]), fmt(r["budget"]), fmt(o["false_definite"]),
                         fmt(min(r["twins_intrusion_pct"].values()) if r["twins_intrusion_pct"] else None),
                         fmt(min(r["approved_authorized_pct"].values()) if r["approved_authorized_pct"] else None),
                         fmt(r["normal_flagged_pct"], 2)])
    table("S", "IoT-23 scenarios run alone (threats to validity)", ["Scenario", "theta* v1/v2", "Test d", "Budget", "FDV",
                                                                    "Twins detected min (%)", "Approved authorized min (%)",
                                                                    "Normal flagged (%)"], rows,
          None if rows else "scenarios")


# ---------------------------------------------------------------- output
def write():
    os.makedirs(OUT, exist_ok=True)
    md = ["# Tables\n", "Generated by make_tables.py from results/.\n"]
    for num, title, header, rows, missing in TABLES:
        md.append("\n## Table %s. %s\n" % (num, title))
        if missing and not rows:
            md.append("_Not available: run `python reproduce.py --parts %s`._\n" % missing.replace(" ", ""))
            continue
        md.append("| " + " | ".join(header) + " |")
        md.append("|" + "---|" * len(header))
        for r in rows:
            md.append("| " + " | ".join(str(c) for c in r) + " |")
        esc = lambda s: str(s).replace("%", "\\%").replace("_", "\\_").replace("theta*", "$\\theta^\\ast$")  # noqa: E731
        with open(os.path.join(OUT, "table_%s.tex" % num), "w") as f:
            f.write("%% Table %s. %s\n\\begin{tabular}{l%s}\n\\toprule\n" % (num, title, "c" * (len(header) - 1)))
            f.write(" & ".join(esc(h) for h in header) + " \\\\ \\midrule\n")
            for r in rows:
                f.write(" & ".join(esc(c) for c in r) + " \\\\\n")
            f.write("\\bottomrule\n\\end{tabular}\n")
    open(os.path.join(OUT, "tables.md"), "w").write("\n".join(md) + "\n")
    print("\n".join(md))


if __name__ == "__main__":
    for f in (t3, t4, t5, t6, t7, t8, t9, t10, t11, t12, t13, t14, scenarios):
        f()
    write()
