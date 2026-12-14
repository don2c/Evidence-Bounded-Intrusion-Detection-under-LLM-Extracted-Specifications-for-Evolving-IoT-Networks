"""Comment 4: an independent theta* from manufacturer-style MUD profiles (UNSW MUDgee, RFC 8520).

theta*      compiled deterministically from the MUD ACEs of the 12 devices seen in the captures.
            The profiles were generated from earlier traces, not from the test captures.
policy doc  one clause per IPv4 ACE (the ACE JSON with its device and ACL); an LLM (Ollama)
            translates each clause into a rule; a validator rejects ungrounded values.
budget k    calibrated on the 15 held-out devices' MUD files (devices not in the captures),
            scaled to the number of test ACEs.
U_t         R-hat plus the grounded readings of each test ACE (device side, address side,
            port side, TCP initiator).
traces      one trace per (device, 60-s window, remote address) from mud_step1 flow files of
            the benign day 2018-05-31 and the attack day 2018-06-01; labels from the UNSW annotations.
compared    the monitor, direct enforcement of R-hat, and MUD enforcement itself (theta*).

Usage (Ollama running; run in the folder with mud_profiles\\, mudflows\\, annotations.zip):
    python mud_run.py                       (qwen2.5:7b)
    python mud_run.py --model llama3.1:8b
Extraction is resumable: re-running skips clauses already answered.
Output folder: mud\\ 
"""
import argparse
import csv
import glob
import gzip
import hashlib
import hmac
import io
import json
import math
import os
import random
import re
import sys
import time
import urllib.request
import zipfile
from collections import Counter, defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import mud_lib as M                                            # noqa: E402
from step6_monitor import Theta, decide, hitting_set           # noqa: E402

OUT = "mud"
KEY = b"unsw-mud-evidence-authority"
# devices seen in the 2018 captures (MACs from List_Of_Devices.txt) -> MUD profile systeminfo
TEST_DEVICES = {"44:65:0d:56:cc:d3": "amazonEcho", "30:8c:fb:2f:e4:b2": "dropcam", "70:5a:0f:e4:9b:c0": "hpprinter",
                "74:c6:3b:29:d7:1d": "ihomepowerplug", "18:b4:30:25:be:e4": "nestsmokesensor",
                "70:ee:50:18:34:43": "NetatmoCamera", "e0:76:d0:33:bb:85": "pixstarphotoframe",
                "00:16:6c:ab:6b:88": "samsungsmartcam", "d0:52:a8:00:67:5e": "SmartThings",
                "50:c7:bf:00:56:39": "tplinkplug", "ec:1a:59:83:28:11": "wemomotion", "ec:1a:59:79:f4:89": "wemoswitch"}
SKIP_HELDOUT = {"chromecastUltra"}          # 197 ACEs; left out to keep extraction time reasonable
ATTACKER_MAC = "2c:27:d7:3b:e1:05"          # local attacker (seen only during attacks)
ATTACKER_IPS = {"192.168.1.205", "149.171.36.232"}   # local attacker, WAN attacker
REFLECT_IPS = {"192.168.1.175"}             # spoofed target of the local reflection attacks
DAYS = ["benign_18-05-31", "attack_18-06-01"]
PROTO = {"tcp": 6, "udp": 17, "icmp": 1}

SYSTEM = """You translate one access-control entry (ACE) of a MUD profile (RFC 8520) into a JSON rule.
Return only a JSON object with these keys:
 "direction": "from-device" if the ACE's ACL is listed under from-device-policy, "to-device" if under to-device-policy.
 "protocol": "tcp", "udp", "icmp" or "igmp".
 "src_dnsname", "dst_dnsname": the DNS name required for the packet source / destination, else null.
 "src_network", "dst_network": the IPv4 network (CIDR) required for the packet source / destination, else null.
 "remote_local": true if the ACE requires the other end to be on the local network, else false.
 "remote_controller": "gateway" or "dns" if the ACE requires the other end to be that controller, else null.
 "src_port", "dst_port": the packet source / destination port number, or [low, high] for a range, else null.
 "initiated_by": "device" if TCP connections must be started by the device, "remote" if by the other end, else null.
Copy names, networks and port numbers exactly from the ACE. Do not add constraints the ACE does not state."""


# ---------------------------------------------------------------- inputs
def profiles():
    out = {}
    for f in sorted(glob.glob(os.path.join("mud_profiles", "*.json"))):
        dev, aces = M.load_profile(f)
        out[dev] = aces
    if not out:
        raise SystemExit("no MUD profiles in mud_profiles\\")
    return out


def clause_text(dev, acl, direction, ace):
    return "Device: %s\nACL: %s (listed under %s-device-policy)\nACE: %s" % (
        dev, acl, direction, json.dumps(ace["matches"], sort_keys=True))


def annotations():
    src = "annotations.zip" if os.path.exists("annotations.zip") else os.path.join("mud_attack", "annotations.zip")
    rows = []
    with zipfile.ZipFile(src) as z:
        for n in z.namelist():
            base = n.replace("\\", "/").split("/")[-1]
            if not re.fullmatch(r"[0-9a-f]{12}\.csv", base):
                continue
            mac = ":".join(base[i:i + 2] for i in range(0, 12, 2))
            for r in csv.reader(io.TextIOWrapper(z.open(n), encoding="utf-8")):
                if len(r) >= 4 and r[0].isdigit():
                    rows.append((mac, int(r[0]), int(r[1]), r[3]))
    return rows


def family(name):
    if name.startswith("ArpSpoof"):
        return "ArpSpoof"
    if name.startswith("TcpSynDevice"):
        return "TcpSynDevice"
    if name.startswith("TcpSynReflection"):
        return "TcpSynReflection-W" if "W2D2W" in name else "TcpSynReflection-L"
    return re.sub(r"\d.*", "", name)


def sign(rec):
    body = json.dumps({k: v for k, v in rec.items() if k not in ("content_hash", "signature")}, sort_keys=True).encode()
    rec["content_hash"] = hashlib.sha256(body).hexdigest()
    rec["signature"] = hmac.new(KEY, body, hashlib.sha256).hexdigest()
    return rec


def verified(recs):
    good = []
    for r in recs:
        body = json.dumps({k: v for k, v in r.items() if k not in ("content_hash", "signature")}, sort_keys=True).encode()
        if hmac.compare_digest(hmac.new(KEY, body, hashlib.sha256).hexdigest(), r.get("signature", "")) \
                and hashlib.sha256(body).hexdigest() == r.get("content_hash"):
            good.append(r)
    return good


# ---------------------------------------------------------------- extraction
def call_ollama(host, model, text, seed, timeout):
    body = {"model": model, "format": "json", "stream": False,
            "messages": [{"role": "system", "content": SYSTEM}, {"role": "user", "content": text}],
            "options": {"temperature": 0.0, "seed": seed, "num_ctx": 4096}}
    req = urllib.request.Request(host.rstrip("/") + "/api/chat", data=json.dumps(body).encode(),
                                 headers={"Content-Type": "application/json"})
    t = time.time()
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode()).get("message", {}).get("content", ""), time.time() - t


def mock_answer(f, cid):
    """Testing only: the exact reading with seeded translation errors."""
    rnd = random.Random(hashlib.sha256(cid.encode()).hexdigest())
    g = dict(f)
    x = rnd.random()
    if x < 0.04 and g["proto"] == 6:
        g["init"] = None
    elif x < 0.07:
        g["sport"], g["dport"] = g["dport"], g["sport"]
    elif x < 0.09:
        g["ddns"], g["sdns"] = g["sdns"], g["ddns"]
    pr = lambda p: None if p is None else (p[0] if p[0] == p[1] else list(p))
    return json.dumps({"direction": g["direction"] + "-device", "protocol": M.PROTO_NAME[g["proto"]],
                       "src_dnsname": g["sdns"], "dst_dnsname": g["ddns"], "src_network": g["snet"],
                       "dst_network": g["dnet"], "remote_local": g["local"], "remote_controller": g["ctrl"],
                       "src_port": pr(g["sport"]), "dst_port": pr(g["dport"]), "initiated_by": g["init"]})


def _cidr(v):
    try:
        import ipaddress
        return str(ipaddress.ip_network(str(v).strip(), strict=False))
    except Exception:
        return None


def validate(raw, text, mode="repair"):
    """LLM JSON -> (fields, reason, repairs). Values must be grounded in the clause text.
    strict: any ungrounded or malformed value rejects the rule.
    repair: direction and protocol must be grounded (else reject); a malformed value is normalised
            ([67] -> 67, 0.0.0.0/0 -> no constraint, a non-address string in a network field -> no
            constraint); an ungrounded optional constraint is dropped and logged."""
    rep = []
    try:
        o = json.loads(raw)
    except Exception:
        return None, "bad_json", rep
    if not isinstance(o, dict):
        return None, "bad_json", rep
    d = {"from-device": "from", "to-device": "to"}.get(str(o.get("direction")).lower())
    if d is None:
        return None, "direction", rep
    p = str(o.get("protocol")).lower()
    if p not in M.PROTO_NUM:
        return None, "protocol", rep
    if '"protocol": %d' % M.PROTO_NUM[p] not in text:
        return None, "protocol_not_in_clause", rep
    f = {"direction": d, "proto": M.PROTO_NUM[p]}

    def drop(field, why):
        if mode == "strict":
            raise ValueError(why)
        rep.append(why)
        return None
    try:
        f["local"] = bool(o.get("remote_local"))
        if f["local"] and "local-networks" not in text:
            f["local"] = bool(drop("local", "local_not_in_clause"))
        for k, key in (("sdns", "src_dnsname"), ("ddns", "dst_dnsname")):
            v = o.get(key)
            if v in (None, "", "null"):
                f[k] = None
            elif isinstance(v, str) and '"%s"' % v in text:
                f[k] = v
            else:
                f[k] = drop(k, key + "_not_in_clause")
        for k, key in (("snet", "src_network"), ("dnet", "dst_network")):
            v = o.get(key)
            c = _cidr(v) if v not in (None, "", "null") else None
            if v in (None, "", "null"):
                f[k] = None
            elif mode == "strict" and '"%s"' % v not in text:
                raise ValueError(key + "_not_in_clause")
            elif c is None or c == "0.0.0.0/0":
                f[k] = None
                rep.append(key + "_normalised")
            elif '"%s"' % c in text:
                f[k] = c
            else:
                f[k] = drop(k, key + "_not_in_clause")
        c = o.get("remote_controller")
        if c in (None, "", "null"):
            f["ctrl"] = None
        elif c in ("gateway", "dns") and "urn:ietf:params:mud:%s" % c in text:
            f["ctrl"] = c
        else:
            f["ctrl"] = drop("ctrl", "controller_not_in_clause")
        for k, key in (("sport", "src_port"), ("dport", "dst_port")):
            v = o.get(key)
            if isinstance(v, list) and len(v) == 1 and mode != "strict":
                v = v[0]
                rep.append(key + "_normalised")
            if v in (None, "", "null"):
                f[k] = None
                continue
            try:
                lo, hi = (int(v[0]), int(v[1])) if isinstance(v, list) else (int(v), int(v))
            except Exception:
                if mode == "strict":
                    raise ValueError(key)
                f[k] = drop(k, key + "_malformed")
                continue
            if all(re.search(r"\b%d\b" % n, text) for n in (lo, hi)):
                f[k] = (lo, hi)
            else:
                f[k] = drop(k, key + "_not_in_clause")
        i = o.get("initiated_by")
        i = i if i in ("device", "remote") else None
        want = {"device": "from-device", "remote": "to-device"}.get(i)
        if i and not (f["proto"] == 6 and '"ietf-mud:direction-initiated": "%s"' % want in text):
            i = drop("init", "init_not_in_clause")
        f["init"] = i
    except ValueError as e:
        return None, str(e), rep
    return f, None, rep


def extract(clauses, path, args):
    done = {}
    if os.path.exists(path):
        for l in open(path, encoding="utf-8"):
            r = json.loads(l)
            done[r["clause_id"]] = r
    todo = [c for c in clauses if c["clause_id"] not in done]
    if todo:
        print("extracting %d clauses with %s -> %s" % (len(todo), "mock" if args.mock_llm else args.model, path), flush=True)
    t0 = time.time()
    with open(path, "a", encoding="utf-8") as fo:
        for i, c in enumerate(todo):
            if args.mock_llm:
                raw, secs = mock_answer(c["fields"], c["clause_id"]), 0.0
            else:
                try:
                    raw, secs = call_ollama(args.host, args.model, c["text"], args.seed, args.timeout)
                except Exception as e:
                    raw, secs = "", 0.0
                    print("  ollama error on %s: %s" % (c["clause_id"], e), flush=True)
            f, why, _ = validate(raw, c["text"], args.validator)
            rec = {"clause_id": c["clause_id"], "device": c["device"], "model": args.model, "seed": args.seed,
                   "input_hash": hashlib.sha256(c["text"].encode()).hexdigest(), "raw": raw, "secs": round(secs, 2),
                   "rule": list(M.to_rule(c["device"], f)) if f else None, "rejected": why}
            fo.write(json.dumps(rec) + "\n")
            fo.flush()
            done[c["clause_id"]] = rec
            if (i + 1) % 25 == 0:
                el = time.time() - t0
                print("  %d/%d  (%.0f s, about %.0f min left)" % (i + 1, len(todo), el, el / (i + 1) * (len(todo) - i - 1) / 60), flush=True)
    out = []
    for c in clauses:
        rec = dict(done[c["clause_id"]])
        f, why, rep = validate(rec["raw"], c["text"], args.validator)
        rec.update(rule=list(M.to_rule(c["device"], f)) if f else None, rejected=why, repairs=rep)
        out.append(rec)
    return out


def distance(theta, rhat):
    return [len(theta - rhat), len(rhat - theta)]


# ---------------------------------------------------------------- traces
def dns_names():
    nm = defaultdict(set)
    for d in DAYS:
        p = os.path.join("mudflows", d + ".dns.json")
        if os.path.exists(p):
            for ip, cl in json.load(open(p)).items():
                for ns in cl.values():
                    nm[ip] |= {n.lower().rstrip(".") for n in ns}
    return nm


class Matcher:
    def __init__(self, universe, theta, devices):
        self.devices = devices
        self.var = {tuple(u[:4]): i + 1 for i, u in enumerate(universe)}
        self.idx = defaultdict(list)                       # (device, direction, proto) -> [(var, parsed)]
        for r, v in self.var.items():
            p = M.parse_rule(r, devices)
            self.idx[(p["device"], p["direction"], p["proto"])].append((v, p))
        self.tstar = [(M.parse_rule(r, devices)) for r in theta]
        self.tidx = defaultdict(list)
        for p in self.tstar:
            self.tidx[(p["device"], p["direction"], p["proto"])].append(p)
        self.names = dns_names()
        self.memo = {}

    def key(self, dev, row):
        k = (dev, row["direction"], row["src_ip"], row["dst_ip"], row["proto"], row["sport"], row["dport"], row["syn"] > 0)
        if k not in self.memo:
            nf = lambda ip: self.names.get(ip, ())
            ix = (dev, row["direction"], row["proto"])
            vs = tuple(sorted(v for v, p in self.idx[ix] if M.matches(p, row, nf)))
            ts = any(M.matches(p, row, nf) for p in self.tidx[ix])
            self.memo[k] = (vs, ts)
        return self.memo[k]


def build_traces(mt, ann, macs):
    win = defaultdict(list)                                # victim mac -> [(start, end, family)]
    for mac, a, b, name in ann:
        win[mac].append((a, b, family(name)))
    traces = {}
    for day in DAYS:
        path = os.path.join("mudflows", day + ".csv.gz")
        if not os.path.exists(path):
            raise SystemExit("missing %s (run mud_step1_flows.py first)" % path)
        for r in csv.DictReader(gzip.open(path, "rt")):
            if r["proto"] not in PROTO:
                continue
            for mac, direction in ((r["src_mac"], "from"), (r["dst_mac"], "to")):
                dev = macs.get(mac)
                if dev is None:
                    continue
                row = {"direction": direction, "src_ip": r["src_ip"], "dst_ip": r["dst_ip"], "proto": PROTO[r["proto"]],
                       "sport": int(r["sport"]), "dport": int(r["dport"]), "syn": int(r["syn"])}
                remote = r["dst_ip"] if direction == "from" else r["src_ip"]
                other_mac = r["dst_mac"] if direction == "from" else r["src_mac"]
                t = int(r["window"])
                tid = (day, dev, t, remote)
                tr = traces.get(tid)
                if tr is None:
                    kind = "normal"
                    for a, b, fam in win.get(mac, ()):
                        if a - 60 < t < b and (fam == "ArpSpoof" or remote in ATTACKER_IPS | REFLECT_IPS):
                            kind = fam
                            break
                    if kind == "normal" and remote in ATTACKER_IPS:
                        kind = "attacker_other"
                    tr = traces[tid] = {"day": day, "dev": dev, "t": t, "remote": remote, "kind": kind,
                                        "keys": set(), "tstar": True, "attacker_mac": False}
                vs, ts = mt.key(dev, row)
                tr["keys"].add(vs)
                tr["tstar"] &= ts
                tr["attacker_mac"] |= other_mac == ATTACKER_MAC
    out = []
    for tid, tr in traces.items():
        if tr["kind"] == "normal" and tr["attacker_mac"]:
            tr["kind"] = "attacker_other"
        tr["attack"] = tr["kind"] != "normal"
        tr["ks"] = tuple(sorted(tr.pop("keys")))
        out.append(tr)
    out.sort(key=lambda x: (x["day"], x["t"], x["dev"], x["remote"]))
    return out


# ---------------------------------------------------------------- monitor
class MudTheta(Theta):
    def lits_for(self, key, version):
        return list(key)


def run_monitor(traces, universe, theta_set, k, budget, latency):
    th = MudTheta([{"src_role": u[0], "dst": u[1], "proto": u[2], "service": u[3], "version": "v1", "in_R_hat": u[4]}
                   for u in universe], k[0], k[1], None)
    tvars = {i + 1 for i, u in enumerate(universe) if tuple(u[:4]) in theta_set}
    cache, times = {}, []

    def run_all(sub):
        for tr in sub:
            if tr["ks"] not in cache:
                cache[tr["ks"]] = decide(th, tr["ks"], "v1", "dpll", latency)
                times.append(cache[tr["ks"]][1].get("secs", 0.0))
            tr["verdict"], tr["info"] = cache[tr["ks"]]
    t0 = time.time()
    run_all(traces)
    initial = Counter(tr["verdict"] for tr in traces)
    asked, rounds = set(), []
    while budget - len(asked) > 0:
        pairs = [p for p in {tuple(tr["info"].get("sep", ())) for tr in traces if tr["verdict"] == "unidentifiable"} if p]
        if not pairs:
            break
        Q = sorted({q for p in pairs for q in p})
        chosen = hitting_set(pairs, Q)[: budget - len(asked)]
        for q in chosen:
            th.fix(q, q in tvars)                           # administrator answer: is the rule in the MUD profile?
            asked.add(q)
        cache.clear()
        run_all(traces)
        rounds.append({"queries": len(chosen), "pairs": len(pairs),
                       "still_unidentifiable": sum(tr["verdict"] == "unidentifiable" for tr in traces)})
    times.sort()
    return {"k": k, "initial": dict(initial), "validated": len(asked), "rounds": len(rounds),
            "secs": round(time.time() - t0, 1), "distinct_queries": len(times),
            "query_ms_p95": round(1000 * times[int(0.95 * (len(times) - 1))], 2) if times else 0}


def metrics(trs, field="verdict"):
    c = Counter(tr[field] for tr in trs)
    definite = [tr for tr in trs if tr[field] in ("authorized", "intrusion")]
    fdv = sum((tr[field] == "authorized") != tr["tstar"] for tr in definite)
    att = [tr for tr in trs if tr["attack"]]
    nor = [tr for tr in trs if not tr["attack"]]
    return {"traces": len(trs), "verdicts": dict(c), "false_definite": fdv,
            "coverage_pct": round(100 * len(definite) / max(len(trs), 1), 2),
            "attack_traces": len(att), "attack_recall_pct": round(100 * sum(t[field] == "intrusion" for t in att) / max(len(att), 1), 1),
            "attack_mud_compliant": sum(t["tstar"] for t in att),
            "normal_traces": len(nor), "normal_alarm_pct": round(100 * sum(t[field] == "intrusion" for t in nor) / max(len(nor), 1), 2),
            "normal_mud_violating": sum(not t["tstar"] for t in nor)}


def report(traces, field):
    by_kind = defaultdict(list)
    for tr in traces:
        by_kind[tr["kind"]].append(tr)
    return {"overall": metrics(traces, field),
            "by_day": {d[:6]: metrics([t for t in traces if t["day"] == d], field) for d in DAYS},
            "by_kind": {kd: metrics(v, field) for kd, v in sorted(by_kind.items())},
            "normal_by_device": {d: metrics([t for t in traces if t["dev"] == d and not t["attack"]], field)
                                 for d in sorted({t["dev"] for t in traces})}}


# ---------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", default="qwen2.5:7b")
    ap.add_argument("--host", default="http://localhost:11434")
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--timeout", type=float, default=300)
    ap.add_argument("--validation-budget", type=int, default=400)
    ap.add_argument("--latency-budget", type=float, default=5.0)
    ap.add_argument("--mock-llm", action="store_true", help="testing only: seeded errors, no Ollama")
    ap.add_argument("--validator", choices=["repair", "strict"], default="repair")
    args = ap.parse_args()
    os.makedirs(OUT, exist_ok=True)
    tag = "mock" if args.mock_llm else re.sub(r"[^A-Za-z0-9]+", "_", args.model).strip("_")
    rtag = tag + ("" if args.validator == "repair" else "_strict")

    prof = profiles()
    test_devs = set(TEST_DEVICES.values())
    missing = test_devs - set(prof)
    if missing:
        raise SystemExit("profiles missing: %s" % sorted(missing))
    clauses = {"test": [], "heldout": []}
    for dev, aces in sorted(prof.items()):
        part = "test" if dev in test_devs else ("heldout" if dev not in SKIP_HELDOUT else None)
        if part is None:
            continue
        for cid, d, acl, direction, ace, f in aces:
            clauses[part].append({"clause_id": cid, "device": d, "text": clause_text(d, acl, direction, ace), "fields": f})
    theta = {p: {M.to_rule(c["device"], c["fields"]) for c in clauses[p]} for p in clauses}
    with open(os.path.join(OUT, "theta_mud_test.csv"), "w", newline="") as fo:
        w = csv.writer(fo)
        w.writerow(["src_role", "dst", "proto", "service", "version", "clause_id"])
        for c in clauses["test"]:
            w.writerow(list(M.to_rule(c["device"], c["fields"])) + ["v1", c["clause_id"]])
    json.dump([{k: c[k] for k in ("clause_id", "device", "text")} for c in clauses["test"] + clauses["heldout"]],
              open(os.path.join(OUT, "mud_clauses.json"), "w"), indent=1)

    # evidence: signed MAC -> MUD profile bindings (the MUD URL a device emits), checked before use
    ev = [sign({"type": "mud_binding", "mac": m, "device": d, "issuer": "mud-controller"}) for m, d in TEST_DEVICES.items()]
    json.dump({"records": ev}, open(os.path.join(OUT, "evidence_mud.json"), "w"), indent=1)
    macs = {r["mac"]: r["device"] for r in verified(json.load(open(os.path.join(OUT, "evidence_mud.json")))["records"])}

    ext = {p: extract(clauses[p], os.path.join(OUT, "extraction_%s_%s.jsonl" % (p, tag)), args) for p in ("heldout", "test")}
    rhat = {p: {tuple(r["rule"]) for r in ext[p] if r["rule"]} for p in ext}
    rej = {p: dict(Counter(r["rejected"] for r in ext[p] if r["rejected"])) for p in ext}
    reps = {p: dict(Counter(x for r in ext[p] if r["rule"] for x in r["repairs"])) for p in ext}
    d_test, d_held = distance(theta["test"], rhat["test"]), distance(theta["heldout"], rhat["heldout"])
    n_t, n_h = len(clauses["test"]), len(clauses["heldout"])
    k = [math.ceil(d_held[0] * n_t / n_h), math.ceil(d_held[1] * n_t / n_h)]

    variants = set()
    for c in clauses["test"]:
        variants |= M.variants(c["device"], c["fields"])
    U = sorted(variants | rhat["test"])
    universe = [list(u) + [u in rhat["test"]] for u in U]
    json.dump(universe, open(os.path.join(OUT, "U_mud_%s.json" % rtag), "w"))
    cover = len(theta["test"] & set(U))

    print("building traces ...", flush=True)
    t0 = time.time()
    mt = Matcher(U, theta["test"], test_devs)
    traces = build_traces(mt, annotations(), macs)
    print("traces: %d (%.0f s), kinds %s" % (len(traces), time.time() - t0, dict(Counter(t["kind"] for t in traces))), flush=True)

    res = {"model": args.model, "test_aces": n_t, "heldout_aces": n_h, "heldout_devices": len({c["device"] for c in clauses["heldout"]}),
           "validator": args.validator, "rejected": rej, "repairs": reps, "test_dist": d_test, "heldout_dist": d_held, "budget": k,
           "U_size": len(U), "theta_in_U": "%d/%d" % (cover, len(theta["test"])), "R_hat_size": len(rhat["test"]),
           "evidence_ok": len(macs), "traces": len(traces)}
    configs = [("monitor", k)]
    if k[0] < d_test[0] or k[1] < d_test[1]:
        configs.append(("monitor_covering", [max(k[0], d_test[0]), max(k[1], d_test[1])]))
    for name, kk in configs:
        print("monitor", name, kk, flush=True)
        run = run_monitor(traces, universe, theta["test"], kk, args.validation_budget, args.latency_budget)
        res[name] = dict(run, **report(traces, "verdict"))
    rset = {i + 1 for i, u in enumerate(universe) if u[4]}
    for tr in traces:
        tr["direct"] = "authorized" if all(any(v in rset for v in ks) for ks in tr["ks"]) else "intrusion"
        tr["mud"] = "authorized" if tr["tstar"] else "intrusion"
    res["direct"] = report(traces, "direct")
    res["mud_enforcement"] = report(traces, "mud")
    json.dump(res, open(os.path.join(OUT, "mud_result_%s.json" % rtag), "w"), indent=1)
    with open(os.path.join(OUT, "mud_verdicts_%s.csv" % rtag), "w", newline="") as fo:
        w = csv.writer(fo)
        w.writerow(["day", "device", "window", "remote", "kind", "attack", "mud_compliant", "monitor", "direct"])
        for tr in traces:
            w.writerow([tr["day"], tr["dev"], tr["t"], tr["remote"], tr["kind"], int(tr["attack"]), int(tr["tstar"]),
                        tr["verdict"], tr["direct"]])
    short = {k2: v for k2, v in res.items() if k2 not in ("monitor", "monitor_covering", "direct", "mud_enforcement")}
    for name in [c[0] for c in configs] + ["direct", "mud_enforcement"]:
        r = res[name]
        short[name] = {kk: r[kk] for kk in ("k", "initial", "validated", "rounds", "secs") if kk in r}
        short[name]["overall"] = r["overall"]
        short[name]["by_kind"] = {kd: {x: v[x] for x in ("traces", "false_definite", "verdicts", "attack_mud_compliant",
                                                         "normal_mud_violating")} for kd, v in r["by_kind"].items()}
    print("\n===== RESULT =====")
    print(json.dumps(short))


if __name__ == "__main__":
    main()
