"""MUD (RFC 8520) rules in the 4-tuple rule language of the monitor, and a row matcher.

A rule is (src_role, dst, proto, service):
  from-device ACE:  (<device>, <remote>, proto, <service>)
  to-device ACE:    (<remote>, <device>, proto, <service>)
<remote> joins remote constraints in packet coordinates with '&' (or 'any'):
  ddns:<name> / sdns:<name>   destination / source address bound to a DNS name
  dnet:<cidr> / snet:<cidr>   destination / source address inside a network
  local                       the remote end is on the local network
  ctrl:gateway / ctrl:dns     the remote end is the gateway / the DNS controller
<service> joins port and direction constraints with ';' (or 'any'):
  sport=<p>|<lo>-<hi>, dport=..., init=device|remote (TCP direction-initiated)
"""
import ipaddress
import json

LAN = ipaddress.ip_network("192.168.1.0/24")
LOCAL_EXTRA = [ipaddress.ip_network("224.0.0.0/4"), ipaddress.ip_network("255.255.255.255/32")]
CONTROLLERS = {"gateway": {"192.168.1.1"}, "dns": {"192.168.1.1"}}
PROTO_NAME = {6: "tcp", 17: "udp", 1: "icmp", 2: "igmp"}
PROTO_NUM = {v: k for k, v in PROTO_NAME.items()}
CTRL_URN = {"urn:ietf:params:mud:gateway": "gateway", "urn:ietf:params:mud:dns": "dns"}


# ------------------------------------------------------------------ parsing MUD
def _port(spec):
    if not spec:
        return None
    if "port" in spec:
        return (int(spec["port"]), int(spec["port"]))
    return (int(spec["lower-port"]), int(spec["upper-port"]))


def ace_fields(direction, ace):
    """Structured fields of one IPv4 ACE (packet coordinates)."""
    m = ace["matches"]
    ip, mud = m.get("ipv4", {}), m.get("ietf-mud:mud", {})
    proto = int(ip["protocol"])
    l4 = m.get(PROTO_NAME.get(proto, ""), {}) if proto in (6, 17) else {}
    init = l4.get("ietf-mud:direction-initiated")
    return {"direction": direction, "proto": proto,
            "ddns": ip.get("ietf-acldns:dst-dnsname"), "sdns": ip.get("ietf-acldns:src-dnsname"),
            "dnet": ip.get("destination-ipv4-network"), "snet": ip.get("source-ipv4-network"),
            "local": "local-networks" in mud, "ctrl": CTRL_URN.get(mud.get("controller")),
            "sport": _port(l4.get("source-port")), "dport": _port(l4.get("destination-port")),
            "init": {"from-device": "device", "to-device": "remote"}.get(init)}


def load_profile(path):
    """[(clause_id, device, acl_name, direction, ace_json, fields)] for every IPv4 ACE."""
    d = json.load(open(path, encoding="utf-8"))
    m = d["ietf-mud:mud"]
    dev = m.get("systeminfo") or path
    side = {}
    for pol, direction in (("from-device-policy", "from"), ("to-device-policy", "to")):
        for a in m.get(pol, {}).get("access-lists", {}).get("access-list", []):
            side[a["name"]] = direction
    out = []
    for acl in d["ietf-access-control-list:access-lists"]["acl"]:
        if acl["type"] != "ipv4-acl-type" or acl["name"] not in side:
            continue
        for ace in acl["aces"]["ace"]:
            if ace.get("actions", {}).get("forwarding") != "accept":
                continue
            cid = "%s/%s/%s" % (dev, acl["name"], ace.get("name", len(out)))
            out.append((cid, dev, acl["name"], side[acl["name"]], ace, ace_fields(side[acl["name"]], ace)))
    return dev, out


# --------------------------------------------------------- fields <-> 4-tuple
def _pstr(p):
    return str(p[0]) if p[0] == p[1] else "%d-%d" % p


def to_rule(device, f):
    tags = []
    for k in ("ddns", "sdns", "dnet", "snet"):
        if f.get(k):
            tags.append("%s:%s" % (k, str(f[k]).lower().rstrip(".")))
    if f.get("local"):
        tags.append("local")
    if f.get("ctrl"):
        tags.append("ctrl:" + f["ctrl"])
    remote = "&".join(sorted(tags)) or "any"
    svc = []
    if f.get("sport"):
        svc.append("sport=" + _pstr(f["sport"]))
    if f.get("dport"):
        svc.append("dport=" + _pstr(f["dport"]))
    if f.get("init") and f["proto"] == 6:
        svc.append("init=" + f["init"])
    service = ";".join(svc) or "any"
    proto = PROTO_NAME.get(f["proto"], str(f["proto"]))
    return (device, remote, proto, service) if f["direction"] == "from" else (remote, device, proto, service)


def parse_rule(rule, devices):
    """4-tuple -> matcher dict. The device is the side that is a known device name."""
    a, b, proto, service = rule
    if a in devices:
        dev, direction, remote = a, "from", b
    else:
        dev, direction, remote = b, "to", a
    r = {"device": dev, "direction": direction, "proto": PROTO_NUM.get(proto, int(proto) if proto.isdigit() else -1),
         "ddns": None, "sdns": None, "dnet": None, "snet": None, "local": False, "ctrl": None,
         "sport": None, "dport": None, "init": None}
    if remote != "any":
        for t in remote.split("&"):
            if t == "local":
                r["local"] = True
            else:
                k, v = t.split(":", 1)
                if k == "ctrl":
                    r["ctrl"] = v
                elif k in ("dnet", "snet"):
                    r[k] = ipaddress.ip_network(v, strict=False)
                else:
                    r[k] = v
    if service != "any":
        for t in service.split(";"):
            k, v = t.split("=", 1)
            if k == "init":
                r["init"] = v
            else:
                lo, _, hi = v.partition("-")
                r[k] = (int(lo), int(hi or lo))
    return r


# ------------------------------------------------------------------- matching
def is_local(ip):
    a = ipaddress.ip_address(ip)
    return a in LAN or any(a in n for n in LOCAL_EXTRA)


def matches(r, row, names):
    """row: dict(direction, src_ip, dst_ip, proto, sport, dport, syn). names(ip) -> set of DNS names."""
    if r["direction"] != row["direction"] or r["proto"] != row["proto"]:
        return False
    remote = row["dst_ip"] if row["direction"] == "from" else row["src_ip"]
    if r["sport"] and not (r["sport"][0] <= row["sport"] <= r["sport"][1]):
        return False
    if r["dport"] and not (r["dport"][0] <= row["dport"] <= r["dport"][1]):
        return False
    if r["init"] and row["syn"]:
        # a pure SYN from the device starts a device-initiated connection, and vice versa
        starter = "device" if row["direction"] == "from" else "remote"
        if starter != r["init"]:
            return False
    if r["local"] and not is_local(remote):
        return False
    if r["ctrl"] and remote not in CONTROLLERS[r["ctrl"]]:
        return False
    if r["dnet"] and ipaddress.ip_address(row["dst_ip"]) not in r["dnet"]:
        return False
    if r["snet"] and ipaddress.ip_address(row["src_ip"]) not in r["snet"]:
        return False
    if r["ddns"] and r["ddns"] not in names(row["dst_ip"]):
        return False
    if r["sdns"] and r["sdns"] not in names(row["src_ip"]):
        return False
    return True


def variants(device, f):
    """Grounded readings of one ACE: device side, side of the address constraints,
    side of the port constraints, and the TCP initiator. The correct reading is one of them."""
    out = set()
    swap_addr = {"ddns": "sdns", "sdns": "ddns", "dnet": "snet", "snet": "dnet"}
    inits = [None, "device", "remote"] if f["proto"] == 6 else [None]
    for direction in ("from", "to"):
        for flip_addr in (False, True):
            for flip_port in (False, True):
                for init in inits:
                    g = dict(f, direction=direction, init=init)
                    if flip_addr:
                        for k, v in swap_addr.items():
                            g[v] = f[k]
                    if flip_port:
                        g["sport"], g["dport"] = f["dport"], f["sport"]
                    out.add(to_rule(device, g))
    return out
