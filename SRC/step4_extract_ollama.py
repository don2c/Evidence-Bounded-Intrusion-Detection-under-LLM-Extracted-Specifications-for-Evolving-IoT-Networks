"""Step 4: LLM candidate-rule extraction with a local Ollama model, plus the
deterministic validator of Section III (LLM Candidate-Rule Extraction).

Needs only the Python standard library and a running Ollama server.

Usage:
    ollama pull qwen2.5:7b
    python step4_extract_ollama.py --clauses policy_clauses_unsw.json --model qwen2.5:7b

Outputs:
    candidate_rules_unsw.jsonl   validated candidate rules (R-hat)
    rejected_rules_unsw.jsonl    rules rejected by the validator, with reasons
    extraction_log_unsw.jsonl    model, prompt hash, decoding settings, raw output per clause
    extraction_summary_unsw.json summary counts
"""
import argparse
import hashlib
import ipaddress
import json
import re
import time
import urllib.request

PROFILES = {
    "unsw": {"roles": {"client", "server", "external", "infra", "multicast"},
             "protos": {"tcp", "udp", "icmp", "arp", "ospf", "sctp", "igmp"},
             "named": {"dns", "ftp", "ftp-data", "http", "smtp", "ssh", "pop3", "irc", "snmp", "ssl", "dhcp", "radius"},
             "host_net": "149.171.126.0/24", "host_roles": {"server"}},
    "botiot": {"roles": {"device", "peer", "gateway", "internet", "multicast", "broadcast", "linklocal"},
               "protos": {"tcp", "udp", "icmp", "arp", "rarp", "ipv6-icmp", "igmp"},
               "named": set(),
               "host_net": "192.168.100.0/24", "host_roles": {"device", "peer", "gateway"}},
    "iot23": {"roles": {"device", "gateway", "external"},
              "protos": {"tcp", "udp", "icmp"},
              "named": set(),
              "host_net": "192.168.1.0/24",
              "host_roles": {"device", "gateway"}},
    "iot23t": {"roles": {"device", "gateway", "external"},
               "protos": {"tcp", "udp", "icmp"},
               "named": set(),
               "host_net": "192.168.1.0/24",
               "host_roles": {"device", "gateway"}},
    "cicids": {"roles": {"lan64", "lan65", "lan66", "lan67", "lan68", "lan69", "external", "multicast",
                         "dns", "metadata", "proxy", "webserver"},
               "protos": {"tcp", "udp", "ip0"},
               "named": set(),
               "host_net": ["172.31.0.0/16", "169.254.169.254/32"],
               "host_roles": {"dns", "metadata", "proxy", "webserver"}},
}
ROLES = PROFILES["unsw"]["roles"]
PROTOS = PROFILES["unsw"]["protos"]
NAMED = PROFILES["unsw"]["named"]
SERVER_NET = [ipaddress.ip_network(PROFILES["unsw"]["host_net"])]
HOST_ROLES = PROFILES["unsw"]["host_roles"]


def use_profile(name):
    global ROLES, PROTOS, NAMED, SERVER_NET, HOST_ROLES
    p = PROFILES[name]
    ROLES, PROTOS, NAMED = p["roles"], p["protos"], p["named"]
    nets = p["host_net"] if isinstance(p["host_net"], list) else [p["host_net"]]
    SERVER_NET, HOST_ROLES = [ipaddress.ip_network(n) for n in nets], p["host_roles"]

SYSTEM_V1 = """You convert one clause of a network access policy into typed authorization rules.
Return JSON only: {"rules": [ ... ]}. Return {"rules": []} if the clause states no permission or prohibition.

Each rule has exactly these fields:
- "effect": "permit" or "deny"
- "src_role": one of client, server, external, infra, multicast
    (Client network = client, Server network = server, External Peer network = external,
     Infrastructure segment = infra, Multicast group range = multicast)
- "dst": a single IPv4 host address written in the clause, or a role name from the list above
- "proto": transport protocol in lower case, for example "tcp" or "udp"
- "service": a single token:
    * "port:N" when the clause gives a port number N (for example "BGP (port 179)" -> "port:179")
    * "range:1024-49151" for any registered port, "range:49152-65535" for any dynamic port
    * otherwise the lower-case service name: dns, ftp (FTP control), ftp-data (FTP data), http,
      smtp, ssh, pop3, irc, snmp, ssl, dhcp, radius
- "policy_version": "v2" if the clause is an approved change effective from policy version 2, else "v1"
- "source_span": the exact substring of the clause that supports this rule

Write one rule per destination host and per service. Do not add rules the clause does not state."""

SYSTEM_V2 = """You convert one clause of a network access policy into typed authorization rules.
Return JSON only: {"rules": [ ... ]}. Return {"rules": []} only if the clause grants or forbids nothing.

Each rule has exactly these fields:
- "effect": "permit" or "deny"
- "src_role": client, server, external, infra or multicast
    (Client network = client, Server network = server, External Peer network = external,
     Infrastructure segment = infra, Multicast group range = multicast)
- "dst": ONE destination.
    * If the clause names host addresses, copy one address exactly, for example "149.171.126.12".
      Never write "server" when host addresses are listed.
    * Otherwise use the role name of the destination network, for example "client" or "multicast".
- "proto": the protocol named in the clause, in lower case: tcp, udp, icmp, arp, ospf or igmp
- "service": ONE token, chosen by these rules:
    * a port number in brackets gives "port:N", for example "IMAP (port 143)" -> "port:143",
      "FTP (port 21)" -> "port:21", "HTTP (port 80)" -> "port:80", "port 0" -> "port:0"
    * "any registered port (1024 to 49151)" -> "range:1024-49151"
    * "any dynamic port (49152 to 65535)" -> "range:49152-65535"
    * a service named without a port number: FTP control -> "ftp", FTP data -> "ftp-data",
      HTTP -> "http", SMTP -> "smtp", SSH -> "ssh", DNS -> "dns", POP3 -> "pop3",
      IRC -> "irc", SNMP -> "snmp", TLS -> "ssl", DHCP -> "dhcp", RADIUS -> "radius"
    * never write any other token
- "policy_version": "v2" if the clause says it is effective from policy version 2, else "v1"
- "source_span": an exact substring of the clause that supports this rule

Write one rule for EVERY combination of listed destination host and listed service.
A clause with 3 hosts and 4 services gives 12 rules. Do not add rules the clause does not state."""

SYSTEM_V2_BOTIOT = """You convert one clause of a network access policy into typed authorization rules.
Return JSON only: {"rules": [ ... ]}. Return {"rules": []} only if the clause grants or forbids nothing.

Each rule has exactly these fields:
- "effect": "permit" or "deny"
- "src_role": device, peer, gateway, internet, multicast, broadcast or linklocal
    (Device network = device, Peer hosts = peer, Gateway = gateway, Internet = internet,
     Multicast group range = multicast, Broadcast address = broadcast, IPv6 link-local hosts = linklocal)
- "dst": ONE destination.
    * If the clause names host addresses, copy one address exactly, for example "192.168.100.3".
      Never write a role name when host addresses are listed.
    * Otherwise use the role name of the destination, for example "internet" or "multicast".
- "proto": the protocol named in the clause, in lower case: tcp, udp, icmp, arp, rarp, ipv6-icmp or igmp
- "service": ONE token, chosen by these rules:
    * a port number gives "port:N", for example "DNS (port 53)" -> "port:53", "port 0" -> "port:0"
    * "without a port number" -> "noport"
    * "any registered port (1024 to 49151)" -> "range:1024-49151"
    * "any dynamic port (49152 to 65535)" -> "range:49152-65535"
    * never write any other token
- "policy_version": "v2" if the clause says it is effective from policy version 2, else "v1"
- "source_span": an exact substring of the clause that supports this rule

Write one rule for EVERY combination of listed destination host and listed service.
A clause with 3 hosts and 4 services gives 12 rules. Do not add rules the clause does not state."""

SYSTEM_V2_CICIDS = """You convert one clause of a network access policy into typed authorization rules.
Return JSON only: {"rules": [ ... ]}. Return {"rules": []} only if the clause grants or forbids nothing.

Each rule has exactly these fields:
- "effect": "permit" or "deny"
- "src_role": one of lan64, lan65, lan66, lan67, lan68, lan69, external, multicast, dns, metadata, proxy, webserver
    (Subnet 64 = lan64, Subnet 65 = lan65, ..., Subnet 69 = lan69, Internet = external,
     Multicast group range = multicast, VPC DNS resolver = dns, instance metadata service = metadata,
     Web proxy = proxy, Web server = webserver)
- "dst": ONE destination.
    * If the clause names a host address (for example "host 172.31.0.2"), copy one address exactly.
      Never write a role name when host addresses are listed.
    * Otherwise use the role name of the destination, for example "lan65", "external" or "multicast".
      A subnet written as "Subnet 66 (172.31.66.0/24)" is the role lan66, not an address.
- "proto": tcp, udp, or ip0 for "IP protocol 0"
- "service": ONE token, chosen by these rules:
    * a port number gives "port:N", for example "DNS (port 53)" -> "port:53", "RDP (port 3389)" -> "port:3389"
    * "without a port number" -> "noport"
    * "any registered port (1024 to 49151)" -> "range:1024-49151"
    * "any dynamic port (49152 to 65535)" -> "range:49152-65535"
    * never write any other token
- "policy_version": "v2" if the clause says it is effective from policy version 2, else "v1"
- "source_span": an exact substring of the clause that supports this rule

Write one rule for EVERY combination of listed destination and listed service.
A clause with 3 destinations and 4 services gives 12 rules. Do not add rules the clause does not state."""

SYSTEM_V2_IOT23 = """You convert one clause of a network access policy into typed authorization rules.
Return JSON only: {"rules": [ ... ]}. Return {"rules": []} only if the clause grants or forbids nothing.

Each rule has exactly these fields:
- "effect": "permit" or "deny"
- "src_role": one of device, gateway, external
    (IoT devices = device, the gateway = gateway, the Internet or hosts on the Internet = external)
- "dst": ONE destination.
    * If the clause names a host address (for example "host 192.168.1.1"), copy one address exactly.
      Never write a role name when host addresses are listed.
    * Otherwise use the role name of the destination: "external" for the Internet.
- "proto": tcp, udp or icmp
- "service": ONE token, chosen by these rules:
    * a port number gives "port:N", for example "DNS (port 53)" -> "port:53", "port 1" -> "port:1"
    * "without a port number" -> "noport"
    * never write any other token
- "policy_version": "v2" if the clause says it is effective from policy version 2, else "v1"
- "source_span": an exact substring of the clause that supports this rule

Write one rule for EVERY combination of listed destination and listed service.
Do not add rules the clause does not state."""

SYSTEM_V2_IOT23T = SYSTEM_V2_IOT23.replace(
    '- "source_span"',
    '- "guard": "maintenance" if the clause limits the permission to approved maintenance windows, else "none"\n'
    '- "source_span"')

PROMPTS = {"v2_iot23t": SYSTEM_V2_IOT23T, "v1": SYSTEM_V1, "v2": SYSTEM_V2, "v2_botiot": SYSTEM_V2_BOTIOT, "v2_cicids": SYSTEM_V2_CICIDS, "v2_iot23": SYSTEM_V2_IOT23}
SYSTEM = SYSTEM_V2


def call_ollama(host, model, clause_text, context, seed, temperature, timeout, system):
    prompt = "Definitions:\n%s\n\nClause:\n%s" % (context, clause_text)
    body = {
        "model": model,
        "messages": [{"role": "system", "content": system},
                     {"role": "user", "content": prompt}],
        "format": "json",
        "stream": False,
        "options": {"temperature": temperature, "seed": seed, "num_ctx": 8192},
    }
    req = urllib.request.Request(host.rstrip("/") + "/api/chat",
                                 data=json.dumps(body).encode(),
                                 headers={"Content-Type": "application/json"})
    t = time.time()
    with urllib.request.urlopen(req, timeout=timeout) as r:
        resp = json.loads(r.read().decode())
    return prompt, resp.get("message", {}).get("content", ""), time.time() - t


IP_RE = re.compile(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b(?!/)")   # host addresses, not CIDR prefixes


def validate(rule, clause, strict=True):
    """Return (ok, reason, normalised_rule).

    strict=True adds source-grounding checks (prompt v2 pipeline): a role destination is
    rejected when the clause names host addresses, a host must appear in the clause, and a
    port number must appear in the clause."""
    need = ["effect", "src_role", "dst", "proto", "service", "policy_version", "source_span"]
    if not isinstance(rule, dict) or any(k not in rule for k in need):
        return False, "malformed", None
    r = {k: str(rule[k]).strip() for k in need}
    r["effect"] = r["effect"].lower()
    r["src_role"] = r["src_role"].lower()
    r["proto"] = r["proto"].lower()
    r["service"] = r["service"].lower()
    if r["effect"] not in ("permit", "deny"):
        return False, "bad_effect", None
    if r["src_role"] not in ROLES:
        return False, "unknown_src_role", None
    named_hosts = set(IP_RE.findall(clause["text"]))
    if r["dst"].lower() in ROLES:
        r["dst"] = r["dst"].lower()
        if strict and named_hosts:
            return False, "role_dst_with_named_hosts", None
    else:
        try:
            ip = ipaddress.ip_address(r["dst"])
        except ValueError:
            return False, "unknown_dst", None
        if not any(ip in n for n in SERVER_NET):
            return False, "dst_outside_inventory", None
        if strict and r["dst"] not in named_hosts:
            return False, "dst_not_in_clause", None
    if r["proto"] not in PROTOS:
        return False, "unsupported_proto", None
    s = r["service"]
    if s in ("range:1024-49151", "range:49152-65535", "noport") or s in NAMED:
        pass
    elif re.fullmatch(r"port:\d{1,5}", s) and 0 <= int(s[5:]) <= 65535:
        if strict and not re.search(r"\bport %s\b" % s[5:], clause["text"]):
            return False, "port_not_in_clause", None
    else:
        return False, "unsupported_service", None
    if r["policy_version"] not in ("v1", "v2"):
        return False, "bad_version", None
    guard = str(rule.get("guard", "none")).strip().lower()      # temporal guard (missing = none)
    if guard in ("", "none", "null"):
        guard = "none"
    elif guard in ("maintenance", "maintenance window", "maintenance_window"):
        if strict and not re.search(r"maintenance window", clause["text"], re.I):
            return False, "guard_not_in_clause", None
        r["service"] = r["service"] + "@maint"
        guard = "maintenance"
    else:
        return False, "unsupported_guard", None
    r["guard"] = guard
    off = clause["text"].find(r["source_span"])
    if not r["source_span"] or off < 0:
        return False, "bad_source_span", None
    r["span_offsets"] = [off, off + len(r["source_span"])]
    r["clause_id"] = clause["clause_id"]
    r["source_hash"] = clause["sha256"]
    return True, "ok", r


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--clauses", default="policy_clauses_unsw.json")
    ap.add_argument("--model", default="qwen2.5:7b")
    ap.add_argument("--host", default="http://localhost:11434")
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--temperature", type=float, default=0.0)
    ap.add_argument("--timeout", type=int, default=600)
    ap.add_argument("--tag", default="unsw")
    ap.add_argument("--prompt", choices=["v1", "v2"], default="v2",
                    help="v1 = naive prompt and basic validator; v2 = stricter prompt and grounding checks")
    ap.add_argument("--profile", choices=sorted(PROFILES), default="unsw")
    ap.add_argument("--no-bind-hosts", dest="bind_hosts", action="store_false",
                    help="disable deterministic host binding (ablation)")
    args = ap.parse_args()
    use_profile(args.profile)
    system = PROMPTS.get(args.prompt + "_" + args.profile, PROMPTS[args.prompt])
    strict = args.prompt == "v2"
    args.tag = "%s_prompt%s%s" % (args.tag, args.prompt, "" if args.bind_hosts else "_nobind")

    clauses = json.load(open(args.clauses, encoding="utf-8"))
    context = "\n".join(c["text"] for c in clauses if not c["normative"])
    accepted, rejected, log = [], [], []
    unresolved = []
    for c in clauses:
        if not c["normative"]:
            continue
        try:
            prompt, raw, secs = call_ollama(args.host, args.model, c["text"], context,
                                            args.seed, args.temperature, args.timeout, system)
            err = None
        except Exception as e:  # network or model failure: clause stays unresolved
            prompt, raw, secs, err = "", "", 0.0, repr(e)
        entry = {"clause_id": c["clause_id"], "model": args.model, "seed": args.seed,
                 "temperature": args.temperature, "input_hash": c["sha256"],
                 "prompt_version": args.prompt,
                 "prompt_sha256": hashlib.sha256((system + prompt).encode()).hexdigest(),
                 "seconds": round(secs, 2), "error": err, "raw_output": raw}
        log.append(entry)
        n_ok = 0
        try:
            rules = json.loads(raw).get("rules", []) if raw else []
            if not isinstance(rules, list):
                rules = []
        except (json.JSONDecodeError, AttributeError):
            rules = []
            entry["parse_error"] = True
        named = sorted(set(IP_RE.findall(c["text"])))
        for rule in rules:
          # Deterministic host binding: a role destination 'server' in a clause that names
          # host addresses is bound to exactly those hosts (never widened to all servers).
          bound = (args.bind_hosts and isinstance(rule, dict) and named
                   and str(rule.get("dst", "")).strip().lower() in HOST_ROLES)
          for rule in ([dict(rule, dst=h) for h in named] if bound else [rule]):
            ok, why, r = validate(rule, c, strict)
            if ok and bound:
                r["host_bound"] = True
            if ok:
                accepted.append(r)
                n_ok += 1
            else:
                rejected.append({"clause_id": c["clause_id"], "reason": why, "rule": rule})
        if n_ok == 0 and not c.get("default_deny") and c["clause_id"] not in ("G-1", "A-2"):  # default-deny clauses
            unresolved.append(c["clause_id"])
        print("%-18s rules=%-3d valid=%-3d %.1fs%s" % (c["clause_id"], len(rules), n_ok, secs,
              "  ERROR " + err if err else ""), flush=True)

    with open("candidate_rules_%s.jsonl" % args.tag, "w", encoding="utf-8") as f:
        for r in accepted:
            f.write(json.dumps(r) + "\n")
    with open("rejected_rules_%s.jsonl" % args.tag, "w", encoding="utf-8") as f:
        for r in rejected:
            f.write(json.dumps(r) + "\n")
    with open("extraction_log_%s.jsonl" % args.tag, "w", encoding="utf-8") as f:
        for e in log:
            f.write(json.dumps(e) + "\n")
    reasons = {}
    for r in rejected:
        reasons[r["reason"]] = reasons.get(r["reason"], 0) + 1
    summary = {"model": args.model, "profile": args.profile, "prompt": args.prompt, "host_binding": args.bind_hosts, "seed": args.seed, "temperature": args.temperature,
               "normative_clauses": sum(c["normative"] for c in clauses),
               "accepted_rules": len(accepted), "rejected_rules": len(rejected),
               "rejection_reasons": reasons, "unresolved_clauses": unresolved,
               "total_seconds": round(sum(e["seconds"] for e in log), 1)}
    json.dump(summary, open("extraction_summary_%s.json" % args.tag, "w"), indent=1)
    print("\n===== RESULT =====")
    print(json.dumps(summary))
    print("Wrote candidate_rules_%s.jsonl and extraction_log_%s.jsonl" % (args.tag, args.tag))


if __name__ == "__main__":
    main()
