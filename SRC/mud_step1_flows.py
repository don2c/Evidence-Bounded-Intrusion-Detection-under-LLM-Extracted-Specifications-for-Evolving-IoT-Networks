"""MUD experiment, step 1: packet traces -> 60 s flow windows + DNS bindings (no extra packages).

Reads classic PCAP files (optionally .gz) from the UNSW IoT testbed, keeps IPv4 TCP/UDP/ICMP,
and writes per input file:
  mudflows/<name>.csv.gz   one row per (60 s window, src/dst MAC, src/dst IP, proto, sport, dport):
                           packets, bytes, syn (TCP SYN without ACK, i.e. connection openers)
  mudflows/<name>.dns.json DNS A-record bindings seen in the trace: answer IP -> names, with the
                           client that asked (MUD rules name cloud servers by DNS name)
and prints a short summary (time range, packets, busiest MAC addresses).

Usage:
    python mud_step1_flows.py <pcap or folder> [more ...]
    python mud_step1_flows.py D:\\unsw_attack\\pcaps         (every .pcap / .pcap.gz in the folder)
Files already converted are skipped, so the command can be rerun after an interruption.
"""
import csv
import gzip
import json
import os
import socket
import struct
import sys
import time
from collections import Counter, defaultdict

WIN = 60


def mac(b):
    return ":".join("%02x" % x for x in b)


def ip4(b):
    return socket.inet_ntoa(b)


def dns_name(buf, off, depth=0):
    labels = []
    while off < len(buf):
        n = buf[off]
        if n == 0:
            return ".".join(labels), off + 1
        if n & 0xC0 == 0xC0:
            if off + 1 >= len(buf) or depth > 10:
                break
            ptr = ((n & 0x3F) << 8) | buf[off + 1]
            name, _ = dns_name(buf, ptr, depth + 1)
            labels.append(name)
            return ".".join(labels), off + 2
        labels.append(buf[off + 1: off + 1 + n].decode("ascii", "replace"))
        off += 1 + n
    raise ValueError("bad name")


def dns_answers(p):
    """Return (query names, [(answer ip, owner name)]) of a DNS response, or None."""
    if len(p) < 12 or not (p[2] & 0x80):
        return None
    qd, an = struct.unpack("!HH", p[4:8])
    off, qnames = 12, []
    for _ in range(qd):
        name, off = dns_name(p, off)
        qnames.append(name.lower())
        off += 4
    out = []
    for _ in range(an):
        name, off = dns_name(p, off)
        rtype, _, _, rdlen = struct.unpack("!HHIH", p[off:off + 10])
        off += 10
        if rtype == 1 and rdlen == 4:
            out.append((ip4(p[off:off + 4]), name.lower()))
        off += rdlen
    return qnames, out


def _pcapng(f):
    """Enhanced packet blocks of a pcapng file (Ethernet interfaces)."""
    res, e = [], "<"
    while True:
        h = f.read(8)
        if len(h) < 8:
            return
        bt = struct.unpack(e + "I", h[:4])[0]
        if bt == 0x0A0D0D0A:                                  # section header: byte order, new interfaces
            e = "<" if f.read(4) == b"\x4d\x3c\x2b\x1a" else ">"
            ln = struct.unpack(e + "I", h[4:8])[0]
            f.read(ln - 12)
            res = []
            continue
        ln = struct.unpack(e + "I", h[4:8])[0]
        body = f.read(ln - 8)
        if len(body) < ln - 8:
            return
        if bt == 1:                                           # interface description: timestamp resolution
            r, o = 1e6, 8
            while o + 4 <= len(body) - 4:
                c, l = struct.unpack(e + "HH", body[o:o + 4])
                if c == 0:
                    break
                if c == 9:
                    v = body[o + 4]
                    r = 2 ** (v & 0x7F) if v & 0x80 else 10 ** v
                o += 4 + (l + 3) // 4 * 4
            res.append(r)
        elif bt == 6:                                         # enhanced packet block
            i, hi, lo, cap, orig = struct.unpack(e + "IIIII", body[:20])
            yield ((hi << 32) | lo) / res[i], body[20:20 + cap], orig


def packets(path):
    """(timestamp, frame, original length) for every frame of a classic pcap or pcapng file."""
    f = gzip.open(path, "rb") if path.endswith(".gz") else open(path, "rb")
    with f:
        gh = f.read(24)
        if len(gh) < 24:
            return
        magic = gh[:4]
        if magic == b"\x0a\x0d\x0d\x0a":
            f.seek(0)
            yield from _pcapng(f)
            return
        if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
            end = "<"
        elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
            end = ">"
        else:
            raise SystemExit("%s: not a pcap or pcapng file" % path)
        nano = magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
        linktype = struct.unpack(end + "I", gh[20:24])[0]
        if linktype != 1:
            raise SystemExit("%s: link type %d, expected Ethernet (1)" % (path, linktype))
        hdr = struct.Struct(end + "IIII")
        while True:
            h = f.read(16)
            if len(h) < 16:
                return
            sec, frac, incl, orig = hdr.unpack(h)
            data = f.read(incl)
            if len(data) < incl:
                return
            yield sec + frac / (1e9 if nano else 1e6), data, orig


def convert(path, outdir):
    name = os.path.basename(path)
    for ext in (".gz", ".pcap"):
        if name.endswith(ext):
            name = name[: -len(ext)]
    out_csv = os.path.join(outdir, name + ".csv.gz")
    out_dns = os.path.join(outdir, name + ".dns.json")
    if os.path.exists(out_csv) and os.path.exists(out_dns):
        print("skip (done):", path)
        return
    t0 = time.time()
    flows = defaultdict(lambda: [0, 0, 0])
    dns = defaultdict(lambda: defaultdict(set))           # answer ip -> client ip -> names
    macs = Counter()
    n = tmin = tmax = 0
    for ts, d, orig in packets(path):
        n += 1
        tmin = ts if not tmin else min(tmin, ts)
        tmax = max(tmax, ts)
        if len(d) < 14:
            continue
        et = struct.unpack("!H", d[12:14])[0]
        off = 14
        if et == 0x8100 and len(d) >= 18:                  # one VLAN tag
            et = struct.unpack("!H", d[16:18])[0]
            off = 18
        smac, dmac = mac(d[6:12]), mac(d[0:6])
        macs[smac] += 1
        if et != 0x0800 or len(d) < off + 20:
            continue
        ihl = (d[off] & 0x0F) * 4
        proto = d[off + 9]
        src, dst = ip4(d[off + 12:off + 16]), ip4(d[off + 16:off + 20])
        l4 = off + ihl
        sport = dport = 0
        syn = 0
        if proto in (6, 17) and len(d) >= l4 + 4:
            sport, dport = struct.unpack("!HH", d[l4:l4 + 4])
            if proto == 6 and len(d) >= l4 + 14:
                flags = d[l4 + 13]
                syn = int(flags & 0x02 and not flags & 0x10)
            if proto == 17 and sport == 53:
                try:
                    r = dns_answers(d[l4 + 8:])
                    if r:
                        for aip, owner in r[1]:
                            for q in r[0] + [owner]:
                                dns[aip][dst].add(q)
                except (ValueError, struct.error, IndexError):
                    pass
        elif proto != 1:
            continue
        pname = {6: "tcp", 17: "udp", 1: "icmp"}[proto]
        k = (int(ts // WIN * WIN), smac, dmac, src, dst, pname, sport, dport)
        v = flows[k]
        v[0] += 1
        v[1] += orig
        v[2] += syn
    os.makedirs(outdir, exist_ok=True)
    tmp = out_csv + ".part"
    with gzip.open(tmp, "wt", newline="") as f:
        w = csv.writer(f)
        w.writerow(["window", "src_mac", "dst_mac", "src_ip", "dst_ip", "proto", "sport", "dport",
                    "pkts", "bytes", "syn"])
        for k in sorted(flows):
            w.writerow(list(k) + flows[k])
    os.replace(tmp, out_csv)
    json.dump({a: {c: sorted(ns) for c, ns in cl.items()} for a, cl in dns.items()}, open(out_dns, "w"))
    print("%s: %d packets, %s -> %s, %d flow rows, %d DNS-bound IPs, %.0fs" % (
        os.path.basename(path), n, time.strftime("%Y-%m-%d %H:%M", time.gmtime(tmin)),
        time.strftime("%Y-%m-%d %H:%M", time.gmtime(tmax)), len(flows), len(dns), time.time() - t0), flush=True)
    print("   busiest MACs:", ", ".join("%s=%d" % kv for kv in macs.most_common(8)), flush=True)


def main():
    if len(sys.argv) < 2:
        raise SystemExit(__doc__)
    files = []
    for a in sys.argv[1:]:
        if os.path.isdir(a):
            files += sorted(os.path.join(a, x) for x in os.listdir(a) if x.endswith((".pcap", ".pcapng", ".pcap.gz")))
        else:
            files.append(a)
    for p in files:
        convert(p, "mudflows")


if __name__ == "__main__":
    main()
