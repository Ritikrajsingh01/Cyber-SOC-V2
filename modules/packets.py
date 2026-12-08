"""Real packet analysis.

* Reads classic .pcap files with a built-in parser (no scapy needed); .pcapng and live capture use scapy.
* Detections are per-source behaviour (many distinct ports/hosts), so a normal single SYN is NOT a scan."""
import re
import socket
import struct
from collections import defaultdict, Counter
from datetime import datetime

FIN, SYN, RST, PSH, ACK, URG = 1, 2, 4, 8, 16, 32
MAX_PACKETS = 300000


def flag_str(f):
    return "".join(c for c, b in (("F", FIN), ("S", SYN), ("R", RST), ("P", PSH), ("A", ACK), ("U", URG)) if f & b) or "NULL"


# ---------------------------------------------------------------- reading
def _parse_ip(b, ts):
    if len(b) < 20 or b[0] >> 4 != 4:
        return None
    ihl = (b[0] & 0x0F) * 4
    total = struct.unpack("!H", b[2:4])[0]
    proto = b[9]
    pkt = {"ts": ts, "src": socket.inet_ntoa(b[12:16]), "dst": socket.inet_ntoa(b[16:20]),
           "proto": {6: "TCP", 17: "UDP", 1: "ICMP"}.get(proto, str(proto)), "size": total or len(b),
           "sport": None, "dport": None, "flags": None, "icmp_type": None, "payload": b""}
    if struct.unpack("!H", b[6:8])[0] & 0x1FFF:      # non-first fragment
        return pkt
    l4 = b[ihl:total or len(b)]
    if proto == 6 and len(l4) >= 20:
        pkt["sport"], pkt["dport"] = struct.unpack("!HH", l4[:4])
        pkt["flags"] = l4[13] & 0x3F
        pkt["payload"] = l4[(l4[12] >> 4) * 4:]
    elif proto == 17 and len(l4) >= 8:
        pkt["sport"], pkt["dport"] = struct.unpack("!HH", l4[:4])
        pkt["payload"] = l4[8:]
    elif proto == 1 and len(l4) >= 2:
        pkt["icmp_type"] = l4[0]
    return pkt


def _read_scapy(path):
    from scapy.all import rdpcap, IP, TCP, UDP, ICMP, Raw          # optional dependency
    out = []
    for p in rdpcap(path):
        if IP not in p:
            continue
        ip = p[IP]
        d = {"ts": float(p.time), "src": ip.src, "dst": ip.dst, "size": ip.len, "proto": str(ip.proto),
             "sport": None, "dport": None, "flags": None, "icmp_type": None,
             "payload": bytes(p[Raw].load) if Raw in p else b""}
        if TCP in p:
            d.update(proto="TCP", sport=p[TCP].sport, dport=p[TCP].dport, flags=int(p[TCP].flags) & 0x3F)
        elif UDP in p:
            d.update(proto="UDP", sport=p[UDP].sport, dport=p[UDP].dport)
        elif ICMP in p:
            d.update(proto="ICMP", icmp_type=p[ICMP].type)
        out.append(d)
        if len(out) >= MAX_PACKETS:
            break
    return out


def read_pcap(path):
    with open(path, "rb") as f:
        data = f.read()
    if len(data) < 24:
        raise ValueError("File is too small to be a pcap capture.")
    magic = data[:4]
    if magic == b"\n\r\r\n":
        try:
            return _read_scapy(path)
        except ImportError:
            raise ValueError("This is a .pcapng file. Install scapy (pip install scapy) or save it as classic .pcap in Wireshark.")
    if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        e, nano = "<", magic == b"\x4d\x3c\xb2\xa1"
    elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        e, nano = ">", magic == b"\xa1\xb2\x3c\x4d"
    else:
        raise ValueError("Not a valid pcap file.")
    link = struct.unpack(e + "I", data[20:24])[0]
    off, pkts = 24, []
    while off + 16 <= len(data) and len(pkts) < MAX_PACKETS:
        sec, frac, incl, _ = struct.unpack(e + "IIII", data[off:off + 16])
        off += 16
        frame = data[off:off + incl]
        off += incl
        ts = sec + frac / (1e9 if nano else 1e6)
        if link == 1 and len(frame) >= 14:                     # Ethernet
            et, start = struct.unpack("!H", frame[12:14])[0], 14
            if et == 0x8100 and len(frame) >= 18:
                et, start = struct.unpack("!H", frame[16:18])[0], 18
            if et != 0x0800:
                continue
        elif link == 113 and len(frame) >= 16:                 # Linux cooked
            if struct.unpack("!H", frame[14:16])[0] != 0x0800:
                continue
            start = 16
        elif link in (101, 12):                                # raw IP
            start = 0
        else:
            continue
        p = _parse_ip(frame[start:], ts)
        if p:
            pkts.append(p)
    return pkts


def sniff_live(target=None, count=200, timeout=30):
    """Live capture (needs scapy + Npcap/libpcap + admin/root)."""
    try:
        from scapy.all import sniff, IP, TCP, UDP, ICMP, Raw
    except ImportError:
        raise RuntimeError("Live capture needs scapy: pip install scapy (and Npcap on Windows).")
    flt = f"host {target}" if target else None
    try:
        cap = sniff(count=count, timeout=timeout, filter=flt)
    except PermissionError:
        raise RuntimeError("Live capture needs Administrator/root permission.")
    except Exception as ex:
        raise RuntimeError(f"Live capture failed: {ex}")
    out = []
    for p in cap:
        if IP not in p:
            continue
        ip = p[IP]
        d = {"ts": float(p.time), "src": ip.src, "dst": ip.dst, "size": ip.len, "proto": str(ip.proto),
             "sport": None, "dport": None, "flags": None, "icmp_type": None,
             "payload": bytes(p[Raw].load) if Raw in p else b""}
        if TCP in p:
            d.update(proto="TCP", sport=p[TCP].sport, dport=p[TCP].dport, flags=int(p[TCP].flags) & 0x3F)
        elif UDP in p:
            d.update(proto="UDP", sport=p[UDP].sport, dport=p[UDP].dport)
        elif ICMP in p:
            d.update(proto="ICMP", icmp_type=p[ICMP].type)
        out.append(d)
    return out


# ---------------------------------------------------------------- analysis
CRED_PATTERNS = [
    (re.compile(rb"^USER\s+\S+", re.I), "FTP USER command (cleartext login)"),
    (re.compile(rb"^PASS\s+\S+", re.I), "FTP PASS command (cleartext password)"),
    (re.compile(rb"Authorization:\s*Basic\s+\S+", re.I), "HTTP Basic authentication over cleartext"),
    (re.compile(rb"(?:password|passwd|pwd)=[^&\s]+", re.I), "Password sent in a cleartext HTTP form"),
]


def _mask(payload):
    s = payload[:60].decode("latin-1")
    s = re.sub(r"(?i)(PASS\s+)\S+", r"\1***", s)
    s = re.sub(r"(?i)((?:password|passwd|pwd)=)[^&\s]+", r"\1***", s)
    s = re.sub(r"(?i)(Basic\s+)\S+", r"\1***", s)
    return "".join(ch if 32 <= ord(ch) < 127 else "." for ch in s)


def analyze(pkts):
    alerts, rows = [], []
    if not pkts:
        return {"alerts": [], "rows": [], "stats": {"packets": 0}}
    syn_targets = defaultdict(set)       # src -> {(dst, dport)}
    syn_by_src_dst = defaultdict(lambda: defaultdict(set))
    stealth = defaultdict(Counter)       # src -> {XMAS/NULL/FIN: n}
    echo = defaultdict(set)              # src -> {dst}
    echo_count = Counter()
    syn_to_dst = Counter()
    cleartext = {}
    for p in pkts:
        f = p["flags"]
        if p["proto"] == "TCP" and f is not None:
            if f == SYN:
                syn_targets[p["src"]].add((p["dst"], p["dport"]))
                syn_by_src_dst[p["src"]][p["dst"]].add(p["dport"])
                syn_to_dst[p["dst"]] += 1
            elif f == 0:
                stealth[p["src"]]["NULL"] += 1
            elif f == FIN:
                stealth[p["src"]]["FIN"] += 1
            elif f == (FIN | PSH | URG):
                stealth[p["src"]]["XMAS"] += 1
        if p["proto"] == "ICMP" and p["icmp_type"] == 8:
            echo[p["src"]].add(p["dst"])
            echo_count[p["src"]] += 1
        if p["payload"] and p["proto"] == "TCP":
            for rx, what in CRED_PATTERNS:
                if rx.search(p["payload"]):
                    cleartext.setdefault((p["src"], p["dst"], p["dport"], what), 0)
                    cleartext[(p["src"], p["dst"], p["dport"], what)] += 1
            if p["dport"] == 23 or p["sport"] == 23:
                cleartext.setdefault((p["src"], p["dst"], 23, "Telnet session (everything is cleartext)"), 0)
                cleartext[(p["src"], p["dst"], 23, "Telnet session (everything is cleartext)")] += 1

    scanners, sweepers = set(), set()
    for src, tg in syn_targets.items():
        ports = {pt for _, pt in tg}
        hosts = {d for d, _ in tg}
        if len(tg) >= 10:
            scanners.add(src)
            kind = "vertical (many ports on one host)" if len(hosts) == 1 else \
                   "horizontal (one port across many hosts)" if len(ports) <= 2 else "mixed"
            alerts.append(dict(ip=src, title="Port scan (SYN)", severity="High" if len(tg) >= 100 else "Medium",
                               technique="port_scan", bucket="",
                               detail=f"{len(tg)} distinct host:port targets probed with SYN-only packets – "
                                      f"{kind}. Ports include: {', '.join(map(str, sorted(ports)[:12]))}."))
    for src, c in stealth.items():
        n = sum(c.values())
        if n >= 3:
            scanners.add(src)
            alerts.append(dict(ip=src, title="Stealth scan (" + "/".join(sorted(c)) + ")", severity="High",
                               technique="port_scan", bucket="",
                               detail=f"{n} packets with abnormal TCP flag combinations ({dict(c)}) – used to evade simple firewalls."))
    for src, dsts in echo.items():
        if len(dsts) >= 3:
            sweepers.add(src)
            alerts.append(dict(ip=src, title="Ping sweep", severity="Medium", technique="ping_sweep", bucket="",
                               detail=f"ICMP echo requests sent to {len(dsts)} different hosts."))
        if echo_count[src] >= 100:
            alerts.append(dict(ip=src, title="ICMP flood", severity="Medium", technique="dos", bucket="",
                               detail=f"{echo_count[src]} ICMP echo requests."))
    for dst, n in syn_to_dst.items():
        if n >= 200:
            alerts.append(dict(ip=dst, title="Possible SYN flood against this host", severity="High",
                               technique="dos", bucket="", kind="exposure",
                               detail=f"{n} SYN-only packets were received by {dst}."))
    for (src, dst, port, what), n in cleartext.items():
        alerts.append(dict(ip=src, title="Cleartext credentials on the wire", severity="Medium",
                           technique="cleartext", bucket=f"{dst}:{port}", kind="exposure",
                           detail=f"{what}: {n} packet(s) from {src} to {dst}:{port}. Secrets are not stored by this tool."))

    t0 = pkts[0]["ts"]
    for p in pkts[:400]:
        f, label = p["flags"], "Normal"
        if p["src"] in scanners and f in (SYN, 0, FIN, FIN | PSH | URG):
            label = {SYN: "SCAN: SYN probe", 0: "SCAN: NULL", FIN: "SCAN: FIN", FIN | PSH | URG: "SCAN: XMAS"}[f]
        elif p["src"] in sweepers and p["icmp_type"] == 8:
            label = "SWEEP: ICMP echo"
        rows.append({"t": round(p["ts"] - t0, 3), "src": f'{p["src"]}:{p["sport"]}' if p["sport"] else p["src"],
                     "dst": f'{p["dst"]}:{p["dport"]}' if p["dport"] else p["dst"], "proto": p["proto"],
                     "flags": flag_str(f) if f is not None else "", "size": p["size"], "label": label,
                     "payload": _mask(p["payload"]) if p["payload"] else ""})
    talk = Counter()
    nbytes = Counter()
    for p in pkts:
        talk[p["src"]] += 1
        nbytes[p["src"]] += p["size"]
    stats = {"packets": len(pkts), "duration": round(pkts[-1]["ts"] - t0, 2),
             "protocols": dict(Counter(p["proto"] for p in pkts)),
             "unique_ips": len({p["src"] for p in pkts} | {p["dst"] for p in pkts}),
             "top_talkers": [(ip, n, nbytes[ip]) for ip, n in talk.most_common(5)],
             "shown": len(rows),
             "start": datetime.fromtimestamp(t0).isoformat(timespec="seconds")}
    return {"alerts": alerts, "rows": rows, "stats": stats}
