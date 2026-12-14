"""Step 6: evidence-bounded intrusion monitor (Section III) on UNSW-NB15 traces.

For each trace the monitor resolves hosts to roles with the signed evidence E_t, builds the
rule keys of the trace, and decides two SAT queries over the admissible set Theta_k:
    F1 = Phi_Theta AND auth(x)        F0 = Phi_Theta AND NOT auth(x)
UNSAT answers carry DRAT proofs; SAT answers carry models. Both are checked by an independent
checker in this file before a verdict is released. A failed check gives abstention.

Error budget (per type): at most k_ins rules of U_t outside R-hat may be added, at most k_del
rules of R-hat may be removed. --k-scalar uses one budget over both (ablation).

Unidentifiable traces go to evidence acquisition: a minimum-cost hitting set of rule
validations (Eq. evidence_selection), answered by an administrator oracle that knows theta*.

Usage:
    python step6_monitor.py --traces traces_unsw.csv --evidence evidence_unsw.json \
        --universe U_unsw.json --theta theta_rule_clause_unsw.csv [--k-ins 94 --k-del 0]
"""
import argparse
import csv
import hashlib
import hmac
import json
import time
from collections import Counter, defaultdict

TRUSTED_AUTHORITY_KEYS = [b"unsw-semi-synthetic-evidence-authority",
                          b"botiot-semi-synthetic-evidence-authority",
                          b"cicids-semi-synthetic-evidence-authority",
                          b"iot23-semi-synthetic-evidence-authority"]
INTERNAL = {("client", "server"), ("server", "client"), ("server", "server"),
            ("infra", "infra"), ("infra", "multicast")}
VERSIONS = ["v1", "v2"]

# ---------------------------------------------------------------- SAT back ends
try:
    from pysat.solvers import Solver as _PySatSolver
    HAVE_PYSAT = True
except Exception:
    HAVE_PYSAT = False


SOLVER_USED = Counter()
_PYSAT_BROKEN = False


def solve(clauses, nvars, backend):
    """Return ('SAT', model) or ('UNSAT', proof_lines). proof_lines are DRAT lines.
    If pysat cannot write a proof (e.g. temporary proof files on Windows), the built-in
    proof-producing DPLL solver is used instead."""
    global _PYSAT_BROKEN
    if backend == "pysat" and not _PYSAT_BROKEN:
        for name in ("cadical195", "glucose4"):
            try:
                with _PySatSolver(name=name, bootstrap_with=clauses, with_proof=True) as s:
                    if s.solve():
                        SOLVER_USED[name] += 1
                        return "SAT", s.get_model() or []
                    SOLVER_USED[name] += 1
                    return "UNSAT", s.get_proof() or []
            except Exception:
                continue
        _PYSAT_BROKEN = True
        print("note: pysat cannot produce proofs on this system; using the built-in DPLL solver", flush=True)
    SOLVER_USED["dpll"] += 1
    return _dpll(clauses, nvars)


def _dpll(clauses, nvars):
    """Small DPLL with RUP proof output (fallback when pysat is missing)."""
    proof = []

    def up(assign, cls):
        changed = True
        while changed:
            changed = False
            for c in cls:
                unassigned, sat = [], False
                for l in c:
                    v = assign.get(abs(l))
                    if v is None:
                        unassigned.append(l)
                    elif (l > 0) == v:
                        sat = True
                        break
                if sat:
                    continue
                if not unassigned:
                    return False
                if len(unassigned) == 1:
                    l = unassigned[0]
                    assign[abs(l)] = l > 0
                    changed = True
        return True

    def rec(assign, path):
        a = dict(assign)
        if not up(a, clauses):
            proof.append(" ".join(str(-l) for l in path) + (" 0" if path else "0"))
            return None
        v = None
        for c in clauses:
            if any(a.get(abs(l)) == (l > 0) for l in c):
                continue                                  # clause already satisfied
            v = next((abs(l) for l in c if abs(l) not in a), None)
            if v is not None:
                break
        if v is None:
            return a
        for lit in (v, -v):
            a2 = dict(a)
            a2[v] = lit > 0
            res = rec(a2, path + [lit])
            if res is not None:
                return res
        proof.append(" ".join(str(-l) for l in path) + (" 0" if path else "0"))
        return None

    import sys
    sys.setrecursionlimit(max(sys.getrecursionlimit(), 20000))
    res = rec({}, [])
    if res is None:
        return "UNSAT", proof
    return "SAT", [v if res.get(v, False) else -v for v in range(1, nvars + 1)]


# ---------------------------------------------------------- independent checker
def check_model(clauses, model):
    val = {abs(l): l > 0 for l in model}
    return all(any(val.get(abs(l), False) == (l > 0) for l in c) for c in clauses)


def _propagate_conflict(db, assign):
    """Unit propagation over db under assign (dict var->bool). True if a conflict arises."""
    changed = True
    while changed:
        changed = False
        for c in db:
            unassigned, sat = None, False
            n_un = 0
            for l in c:
                v = assign.get(abs(l))
                if v is None:
                    n_un += 1
                    unassigned = l
                elif (l > 0) == v:
                    sat = True
                    break
            if sat:
                continue
            if n_un == 0:
                return True
            if n_un == 1:
                assign[abs(unassigned)] = unassigned > 0
                changed = True
    return False


def check_drat(clauses, proof_lines):
    """Forward DRAT check (RUP, then RAT on the first literal). True if the empty clause is derived."""
    db = [list(c) for c in clauses]
    if any(len(c) == 0 for c in db):
        return True
    for line in proof_lines:
        toks = line.split() if isinstance(line, str) else [str(x) for x in line]
        if not toks:
            continue
        delete = toks[0] == "d"
        lits = [int(x) for x in (toks[1:] if delete else toks)]
        if lits and lits[-1] == 0:
            lits = lits[:-1]
        if delete:
            try:
                db.remove(lits)
            except ValueError:
                pass
            continue
        assign = {abs(l): l < 0 for l in lits}
        ok = _propagate_conflict(db, assign)
        if not ok and lits:                      # RAT on pivot lits[0]
            p = lits[0]
            ok = True
            for d in db:
                if -p in d:
                    res = set(lits) | {l for l in d if l != -p}
                    if any(-l in res for l in res):
                        continue
                    a2 = {abs(l): l < 0 for l in res}
                    if not _propagate_conflict(db, a2):
                        ok = False
                        break
        if not ok:
            return False
        db.append(lits)
        if not lits:
            return True
    return False


# ------------------------------------------------------------------ encodings
def atmost(lits, bound, top):
    """Sinz sequential counter: sum(lits) <= bound. Returns (clauses, new_top)."""
    n = len(lits)
    if bound >= n:
        return [], top
    if bound == 0:
        return [[-l] for l in lits], top
    s = [[0] * (bound + 1) for _ in range(n)]
    for i in range(n):
        for j in range(1, bound + 1):
            top += 1
            s[i][j] = top
    cl = [[-lits[0], s[0][1]]]
    cl += [[-s[0][j]] for j in range(2, bound + 1)]
    for i in range(1, n):
        cl.append([-lits[i], s[i][1]])
        cl.append([-s[i - 1][1], s[i][1]])
        for j in range(2, bound + 1):
            cl.append([-lits[i], -s[i - 1][j - 1], s[i][j]])
            cl.append([-s[i - 1][j], s[i][j]])
        cl.append([-lits[i], -s[i - 1][bound]])
    return cl, top


class Theta:
    """Encodes Phi_Theta over the rule universe U_t."""

    def __init__(self, universe, k_ins, k_del, k_scalar):
        self.entries = [(u["src_role"], u["dst"], u["proto"], u["service"], u["version"], u["in_R_hat"])
                        for u in universe]
        self.var = {e[:5]: i + 1 for i, e in enumerate(self.entries)}
        self.n = len(self.entries)
        self.k_ins, self.k_del, self.k_scalar = k_ins, k_del, k_scalar
        self.is_rhat = {i + 1: e[5] for i, e in enumerate(self.entries)}
        self.fixed = {}  # var -> bool from validated evidence answers

    def fix(self, var, present):
        self.fixed[var] = present

    def reduced_base(self, relevant):
        """Phi_Theta restricted to the relevant variables. Rules outside `relevant` keep their
        R-hat default unless evidence fixes them; the cost of fixed ones is charged to the budget.
        Equisatisfiable with the full Phi_Theta for queries that only mention `relevant`."""
        c_del = sum(1 for v, b in self.fixed.items() if v not in relevant and self.is_rhat[v] and not b)
        c_ins = sum(1 for v, b in self.fixed.items() if v not in relevant and not self.is_rhat[v] and b)
        rel = sorted(relevant)
        rh = [v for v in rel if self.is_rhat[v]]
        ot = [v for v in rel if not self.is_rhat[v]]
        top, cls = self.n, []
        budgets = ([(self.k_scalar - c_del - c_ins, [-v for v in rh] + ot)] if self.k_scalar is not None
                   else [(self.k_del - c_del, [-v for v in rh]), (self.k_ins - c_ins, ot)])
        for bound, lits in budgets:
            if bound < 0:
                return [[]], top            # evidence already exceeds the error budget
            c, top = atmost(lits, bound, top)
            cls += c
        cls += [[v] if b else [-v] for v, b in self.fixed.items() if v in relevant]
        return cls, top

    def lits_for(self, key, version):
        """Rules that can permit `key`. A 5-tuple key carries the temporal context 'maint' (the source
        is inside an authenticated maintenance window); then guarded rules '<service>@maint' match too."""
        vi = VERSIONS.index(version)
        bases = [key[:4]] + ([key[:3] + (key[3] + "@" + key[4],)] if len(key) == 5 else [])
        return [self.var[b + (v,)] for b in bases for v in VERSIONS[:vi + 1] if b + (v,) in self.var]


# ------------------------------------------------------------------- evidence
def load_evidence(path):
    recs = json.load(open(path))["records"]
    good, bad = [], 0
    for r in recs:
        body = json.dumps({k: v for k, v in r.items() if k not in ("content_hash", "signature")},
                          sort_keys=True).encode()
        ok_sig = any(hmac.compare_digest(hmac.new(key, body, hashlib.sha256).hexdigest(), r.get("signature", ""))
                     for key in TRUSTED_AUTHORITY_KEYS)
        if ok_sig and hashlib.sha256(body).hexdigest() == r.get("content_hash"):
            good.append(r)
        else:
            bad += 1
    return good, bad


class World:
    def __init__(self, ev):
        self.inv = defaultdict(list)
        self.revoked = {}
        self.failover = []
        self.versions = []
        self.maint = defaultdict(list)                  # host -> authenticated maintenance windows
        self.plan = None
        self.host_roles = {"server"}
        for r in ev:
            if r["type"] == "address_plan":
                self.plan = r
                self.host_roles = set(r.get("host_roles", ["server"]))
            if r["type"] == "inventory":
                self.inv[r["host"]].append((r["role"], r["valid_from"], r["valid_to"]))
            elif r["type"] == "rotation":
                self.inv[r["new"]].append((r["role"], r["valid_from"], r["valid_to"]))
                self.revoked[r["old"]] = r["valid_from"]
            elif r["type"] == "failover":
                self.failover.append((r["standby"], r["primary"], r["valid_from"], r["valid_to"]))
            elif r["type"] == "maintenance":
                self.maint[r["host"]].append((r["valid_from"], r["valid_to"]))
            elif r["type"] == "policy_version":
                self.versions.append((r["version"], r["valid_from"], r["valid_to"]))

    def role(self, ip, t):
        if ip in self.revoked and t >= self.revoked[ip]:
            return None
        for role, a, b in self.inv.get(ip, []):
            if t >= a and (b is None or t < b):
                return role
        if self.plan:                                   # non-inventory addresses: signed address plan
            for prefix, r in self.plan["rules"]:
                if ip == prefix or (prefix.endswith((".", ":")) or len(prefix) <= 4) and ip.lower().startswith(prefix):
                    return r
            if ip.startswith(self.plan["lan_prefix"]):
                return None                             # unknown LAN host
            return self.plan.get("default_ipv6", "ipv6") if ":" in ip else self.plan.get("default_external", "internet")
        return None

    def dst(self, ip, t):
        for sb, pr, a, b in self.failover:
            if ip == sb and a <= t < b:
                return (self.role(pr, t) or "server"), pr     # standby serves under the primary's identity
        r = self.role(ip, t)
        if r in self.host_roles:
            return r, ip
        return r, r

    def in_maint(self, ip, t):
        return any(a <= t < b for a, b in self.maint.get(ip, ()))

    def version(self, t):
        for v, a, b in self.versions:
            if t >= a and (b is None or t < b):
                return v
        return None


def rsvc(src_role, dst_role, svc, plan=None):
    if svc == "port:ephemeral":
        return "range:49152-65535"
    if plan is not None and svc == "port:?":
        return "noport"
    internal = ((src_role in plan["internal_src"] and dst_role in plan["internal_dst"]) if plan is not None
                else (src_role, dst_role) in INTERNAL)
    if internal and svc.startswith("port:"):
        try:
            n = int(svc.split(":")[1])
        except ValueError:
            return svc
        if n > 1023 and (plan is None or n not in plan.get("keep_ports", ())):
            return "range:1024-49151"
    return svc


# ------------------------------------------------------------------- verdicts
def decide(theta, keyset, version, backend, budget_s):
    """Return (verdict, info). keyset: tuple of rule keys (None = unresolvable key)."""
    t0 = time.perf_counter()
    if version is None:
        return "abstain", {"reason": "no_policy_version", "secs": 0.0}
    groups = [theta.lits_for(k, version) if k is not None else [] for k in keyset]
    base, nv = theta.reduced_base({l for g in groups for l in g})
    # consistency of Phi_Theta
    st, out = solve(base, nv, backend)
    if st == "UNSAT":
        ok = check_drat(base, out)
        return ("inconsistent" if ok else "abstain"), {"secs": time.perf_counter() - t0, "checked": ok}
    f1 = base + [g for g in groups]                     # every key needs an active permit rule
    s1, o1 = solve(f1, nv, backend)
    aux, f0 = nv, list(base)
    if any(len(g) == 0 for g in groups):
        # Some key has no admissible permit rule at all, so every model of Phi_Theta rejects the
        # trace: F0 is equivalent to Phi_Theta itself.
        pass
    else:
        disj = []
        for g in {tuple(g) for g in groups}:              # some key has no active permit rule
            aux += 1
            disj.append(aux)
            f0 += [[-aux, -l] for l in g]
        f0.append(disj)
    s0, o0 = solve(f0, aux, backend)
    ok1 = check_model(f1, o1) if s1 == "SAT" else check_drat(f1, o1)
    ok0 = check_model(f0, o0) if s0 == "SAT" else check_drat(f0, o0)
    secs = time.perf_counter() - t0
    info = {"secs": secs, "checked": ok1 and ok0}
    if not (ok1 and ok0) or secs > budget_s:
        return "abstain", info
    if s1 == "SAT" and s0 == "UNSAT":
        return "authorized", info
    if s1 == "UNSAT" and s0 == "SAT":
        return "intrusion", info
    if s1 == "SAT" and s0 == "SAT":
        m1 = {abs(l): l > 0 for l in o1}
        m0 = {abs(l): l > 0 for l in o0}
        sep = sorted({l for g in groups for l in g if m1.get(l) != m0.get(l) and l not in theta.fixed})
        info["sep"] = sep
        return "unidentifiable", info
    return "abstain", info


def load_tstar(path):
    tstar = defaultdict(set)
    with open(path) as f:
        for r in csv.DictReader(f):
            tstar[(r["src_role"], r["dst"], r["proto"], r["service"])].add(r["version"])
    return tstar


def tstar_auth(tstar, keyset, version):
    vi = VERSIONS.index(version) if version else -1

    def ok(k):
        if k is None:
            return False
        vs = set(tstar.get(k[:4], ()))
        if len(k) == 5:
            vs |= set(tstar.get(k[:3] + (k[3] + "@" + k[4],), ()))
        return any(VERSIONS.index(v) <= vi for v in vs)
    return all(ok(k) for k in keyset)


def load_traces(path, world, limit=0, sample_normal=1.0):
    """sample_normal < 1 keeps every attack and injected trace and a fixed, seeded fraction of
    normal traces (CRC32 of the trace id), so rates on normal traffic stay unbiased."""
    import gzip
    import zlib
    cut = int(round(sample_normal * 10000))
    intern = {}
    csv.field_size_limit(2 ** 31 - 1)   # flood traces can list thousands of distinct ports
    traces = []
    with (gzip.open(path, "rt") if path.endswith(".gz") else open(path)) as f:
        for i, r in enumerate(csv.DictReader(f)):
            if limit and i >= limit:
                break
            if cut < 10000 and r["injected"] == "" and r["n_attack_flows"] == "0" \
                    and zlib.crc32(r["trace_id"].encode()) % 10000 >= cut:
                continue
            t = int(r["window_start"])
            sr = world.role(r["src_ip"], t)
            dr, dk = world.dst(r["dst_ip"], t)
            keys = []
            for kv in r["keys"].split(";"):
                proto, svc = kv.split("|", 1)
                k = None if (sr is None or dr is None) else (sr, dk, proto, rsvc(sr, dr, svc, world.plan))
                if k is not None and world.maint and world.in_maint(r["src_ip"], t):
                    k = k + ("maint",)
                keys.append(k)
            ks = tuple(sorted(set(keys), key=lambda x: (x is None, x)))
            ks = intern.setdefault(ks, ks)          # share identical key sets across traces
            fam = r["injected"]
            is_attack = int(r["n_attack_flows"]) > 0 or fam in ("rogue_onboarding", "unapproved_failover", "identity_replay",
                                                                "maint_outside", "maint_forged", "premature_onboarding")
            kind = fam or ("attack" if int(r["n_attack_flows"]) > 0 else "normal")
            cats = r["attack_cats"]
            traces.append({"id": r["trace_id"], "session": int(r["session"]), "t": t, "ks": ks,
                           "ver": world.version(t), "attack": is_attack, "kind": kind,
                           "cat": cats.split("=")[0] if cats else ""})
    return traces


def metrics(trs, tstar):
    c = Counter(tr["verdict"] for tr in trs)
    definite = [tr for tr in trs if tr["verdict"] in ("authorized", "intrusion")]
    fdv = sum((tr["verdict"] == "authorized") != tstar_auth(tstar, tr["ks"], tr["ver"]) for tr in definite)
    att = [tr for tr in trs if tr["attack"]]
    return {"traces": len(trs), "verdicts": dict(c),
            "coverage_pct": round(100 * len(definite) / max(len(trs), 1), 2),
            "false_definite": fdv, "fdv_pct": round(100 * fdv / max(len(definite), 1), 3),
            "attack_traces": len(att),
            "attack_recall_pct": round(100 * sum(tr["verdict"] == "intrusion" for tr in att) / max(len(att), 1), 2),
            "attack_authorized_by_theta_star": sum(tstar_auth(tstar, tr["ks"], tr["ver"]) for tr in att)}


def run_config(traces, universe, tstar, k_ins=94, k_del=0, k_scalar=None, backend="dpll",
               latency_budget=5.0, validation_budget=200, direct=False, verbose=True, detail=True,
               test_from_session=1):
    """Run one monitor configuration over all traces. direct=True enforces R-hat as written (baseline B3)."""
    theta = Theta(universe, k_ins, k_del, k_scalar)
    cache, times = {}, []
    if direct:
        rhat = defaultdict(set)
        for e in theta.entries:
            if e[5]:
                rhat[e[:4]].add(e[4])
        for tr in traces:
            tr["verdict"] = "authorized" if tstar_auth(rhat, tr["ks"], tr["ver"]) else "intrusion"
            tr["info"] = {}
        initial, rounds, asked = Counter(tr["verdict"] for tr in traces), [], set()
    else:
        def run_all(subset):
            for tr in subset:
                key = (tr["ks"], tr["ver"])
                if key not in cache:
                    cache[key] = decide(theta, tr["ks"], tr["ver"], backend, latency_budget)
                    times.append(cache[key][1].get("secs", 0.0))
                tr["verdict"], tr["info"] = cache[key]
        run_all(traces)
        initial = Counter(tr["verdict"] for tr in traces)
        if verbose:
            print("initial verdicts:", dict(initial), "| distinct queries:", len(cache), flush=True)
        inv_var = {v: k for k, v in theta.var.items()}
        rounds, asked = [], set()
        while validation_budget - len(asked) > 0:
            pending = [tr for tr in traces if tr["verdict"] == "unidentifiable"]
            pairs = [p for p in {tuple(tr["info"]["sep"]) for tr in pending if tr["info"].get("sep")} if p]
            if not pairs:
                break
            Q = sorted({q for p in pairs for q in p})
            chosen = hitting_set(pairs, Q)[: validation_budget - len(asked)]
            for q in chosen:
                key = inv_var[q]
                theta.fix(q, key[4] in tstar.get(key[:4], set()))   # administrator answer from theta*
                asked.add(q)
            cache.clear()
            run_all([tr for tr in traces if tr["verdict"] in ("unidentifiable", "inconsistent", "authorized", "intrusion")])
            rounds.append({"queries": len(chosen), "pairs": len(pairs),
                           "still_unidentifiable": sum(tr["verdict"] == "unidentifiable" for tr in traces),
                           "inconsistent": sum(tr["verdict"] == "inconsistent" for tr in traces)})
            if verbose:
                print("evidence round", len(rounds), rounds[-1], flush=True)
    times.sort()
    out = {"config": {"k_ins": k_ins, "k_del": k_del, "k_scalar": k_scalar, "direct": direct,
                      "backend": backend, "solver_calls": dict(SOLVER_USED), "U_size": theta.n},
           "initial_verdicts": dict(initial),
           "initial_coverage_pct": round(100 * (initial.get("authorized", 0) + initial.get("intrusion", 0)) / max(len(traces), 1), 2),
           "evidence_rounds": rounds, "validated_rules": len(asked),
           "overall": metrics(traces, tstar),
           "query_seconds": {"n": len(times), "median": times[len(times) // 2] if times else 0,
                             "p95": times[int(0.95 * (len(times) - 1))] if times else 0,
                             "max": times[-1] if times else 0}}
    if detail:
        by_kind, by_cat = defaultdict(list), defaultdict(list)
        for tr in traces:
            by_kind[tr["kind"]].append(tr)
            if tr["cat"]:
                by_cat[tr["cat"]].append(tr)
        out["session1"] = metrics([t for t in traces if t["session"] == 1], tstar)
        out["test_sessions"] = metrics([t for t in traces if t["session"] >= test_from_session], tstar)
        out["by_kind"] = {k: metrics(v, tstar) for k, v in sorted(by_kind.items())}
        out["by_attack_category"] = {k: metrics(v, tstar) for k, v in sorted(by_cat.items())}
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--traces", default="traces_unsw.csv")
    ap.add_argument("--evidence", default="evidence_unsw.json")
    ap.add_argument("--universe", default="U_unsw.json")
    ap.add_argument("--theta", default="theta_rule_clause_unsw.csv")
    ap.add_argument("--k-ins", type=int, default=94)
    ap.add_argument("--k-del", type=int, default=0)
    ap.add_argument("--k-scalar", type=int, default=None)
    ap.add_argument("--latency-budget", type=float, default=5.0, help="seconds per distinct query")
    ap.add_argument("--validation-budget", type=int, default=200, help="max rule validations")
    ap.add_argument("--backend", choices=["auto", "pysat", "dpll"], default="dpll")
    ap.add_argument("--direct", action="store_true", help="baseline B3: enforce R-hat as written")
    ap.add_argument("--test-from-session", type=int, default=1, help="sessions >= this are the test period")
    ap.add_argument("--tag", default="main")
    ap.add_argument("--limit", type=int, default=0, help="only read the first N traces (testing)")
    ap.add_argument("--sample-normal", type=float, default=1.0,
                    help="fraction of normal traces kept (all attack and injected traces are kept)")
    args = ap.parse_args()
    backend = ("pysat" if HAVE_PYSAT else "dpll") if args.backend == "auto" else args.backend
    universe = json.load(open(args.universe))
    ev, bad = load_evidence(args.evidence)
    world = World(ev)
    tstar = load_tstar(args.theta)
    traces = load_traces(args.traces, world, args.limit, args.sample_normal)
    print("traces loaded:", len(traces), "| evidence ok:", len(ev), "rejected:", bad, "| backend:", backend, flush=True)
    summary = run_config(traces, universe, tstar, args.k_ins, args.k_del, args.k_scalar, backend,
                         args.latency_budget, args.validation_budget, args.direct,
                         test_from_session=args.test_from_session)
    summary["config"].update({"evidence_ok": len(ev), "evidence_rejected": bad, "sample_normal": args.sample_normal})
    json.dump(summary, open("step6_summary_%s.json" % args.tag, "w"), indent=1)
    with open("verdicts_%s.csv" % args.tag, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["trace_id", "session", "kind", "attack", "verdict", "theta_star_auth"])
        for tr in traces:
            w.writerow([tr["id"], tr["session"], tr["kind"], int(tr["attack"]), tr["verdict"],
                        int(tstar_auth(tstar, tr["ks"], tr["ver"]))])
    print("\n===== RESULT =====")
    print(json.dumps(summary))


def hitting_set(pairs, Q):
    """Minimum-cost hitting set (unit costs). Exact ILP with SciPy if available, else greedy."""
    try:
        import numpy as np
        from scipy.optimize import milp, LinearConstraint, Bounds
        idx = {q: i for i, q in enumerate(Q)}
        A = np.zeros((len(pairs), len(Q)))
        for r, p in enumerate(pairs):
            for q in p:
                A[r, idx[q]] = 1
        res = milp(c=np.ones(len(Q)), constraints=LinearConstraint(A, lb=1, ub=np.inf),
                   integrality=np.ones(len(Q)), bounds=Bounds(0, 1), options={"time_limit": 30})
        if res.x is not None:
            return [Q[i] for i in range(len(Q)) if res.x[i] > 0.5]
    except Exception:
        pass
    chosen, left = [], [set(p) for p in pairs]
    while left:
        q = Counter(x for p in left for x in p).most_common(1)[0][0]
        chosen.append(q)
        left = [p for p in left if q not in p]
    return chosen


if __name__ == "__main__":
    main()
