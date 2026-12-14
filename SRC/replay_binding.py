"""Replay raw LLM outputs with deterministic host binding:
a role destination 'server' in a clause that names hosts is bound to exactly the hosts named
in that clause (never to all servers). Then apply the strict validator."""
import json, sys, importlib.util
spec = importlib.util.spec_from_file_location("s4", __import__("os").path.join(__import__("os").path.dirname(__import__("os").path.abspath(__file__)), "step4_extract_ollama.py")); s4 = importlib.util.module_from_spec(spec); spec.loader.exec_module(s4)
PROFILE = sys.argv[4] if len(sys.argv) > 4 else "unsw"
s4.use_profile(PROFILE)
cl = {c["clause_id"]: c for c in json.load(open(sys.argv[3] if len(sys.argv) > 3 else "data/policy_clauses_unsw.json"))}
acc, rej = [], {}
for l in open(sys.argv[1]):
    e = json.loads(l); c = cl[e["clause_id"]]
    try: rules = json.loads(e["raw_output"]).get("rules", [])
    except Exception: rules = []
    hosts = sorted(set(s4.IP_RE.findall(c["text"])))
    for r in rules:
        cands = [r]
        if isinstance(r, dict) and str(r.get("dst","")).lower() in s4.HOST_ROLES and hosts:
            cands = [dict(r, dst=h) for h in hosts]
        for x in cands:
            ok, why, n = s4.validate(x, c, True)
            if ok: acc.append(n)
            else: rej[why] = rej.get(why, 0) + 1
with open(sys.argv[2], "w") as f:
    for r in acc: f.write(json.dumps(r) + "\n")
print("accepted", len(acc), "rejected", rej)
