"""Real port scanner. Uses nmap when installed (python-nmap), otherwise a built-in
threaded TCP connect scanner with banner grabbing. Only single hosts are accepted."""
import ipaddress
import re
import socket
from concurrent.futures import ThreadPoolExecutor

COMMON_PORTS = [20, 21, 22, 23, 25, 53, 80, 81, 110, 111, 119, 135, 137, 139, 143, 161, 389, 443, 445, 465, 514, 515,
                587, 631, 636, 873, 993, 995, 1080, 1433, 1521, 1723, 2049, 2181, 2375, 3000, 3306, 3389, 4444, 5000,
                5060, 5432, 5601, 5900, 5985, 6379, 7001, 8000, 8008, 8080, 8081, 8443, 8888, 9000, 9090, 9200, 9300,
                11211, 27017, 50000]

# port: (service, severity, why it matters)
RISKY = {
    21: ("FTP", "Medium", "Cleartext file transfer; credentials can be sniffed."),
    23: ("Telnet", "High", "Cleartext remote shell; replace with SSH."),
    135: ("MS-RPC", "Medium", "Windows RPC should not be reachable from untrusted networks."),
    139: ("NetBIOS", "Medium", "Legacy Windows file sharing."),
    445: ("SMB", "High", "SMB exposure is a common ransomware/worm entry point."),
    1433: ("MSSQL", "Medium", "Database exposed to the network."),
    2375: ("Docker API", "Critical", "Unauthenticated Docker API gives full host control."),
    3306: ("MySQL", "Medium", "Database exposed to the network."),
    3389: ("RDP", "High", "Remote Desktop is heavily brute-forced; restrict by VPN/IP."),
    5432: ("PostgreSQL", "Medium", "Database exposed to the network."),
    5900: ("VNC", "High", "Remote desktop often weakly protected."),
    5985: ("WinRM", "Medium", "Remote administration interface."),
    6379: ("Redis", "High", "Redis is frequently exposed without authentication."),
    9200: ("Elasticsearch", "High", "Often exposed without authentication."),
    11211: ("Memcached", "High", "Exposed memcached is abused for DDoS and data leaks."),
    27017: ("MongoDB", "High", "Often exposed without authentication."),
}
HOST_RE = re.compile(r"^(?=.{1,253}$)([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$")


def resolve_target(t):
    t = (t or "").strip()
    if not t or "/" in t or " " in t or "," in t:
        raise ValueError("Enter a single IP address or hostname (ranges are not allowed).")
    try:
        return str(ipaddress.ip_address(t))
    except ValueError:
        pass
    if not HOST_RE.match(t):
        raise ValueError("Invalid hostname.")
    try:
        return socket.gethostbyname(t)
    except OSError:
        raise ValueError("Hostname could not be resolved.")


def parse_ports(spec, limit=2048):
    spec = (spec or "common").strip().lower()
    if spec == "common":
        return COMMON_PORTS
    if spec == "top1024":
        return list(range(1, 1025))
    ports = set()
    for part in spec.split(","):
        part = part.strip()
        if re.fullmatch(r"\d+", part):
            ports.add(int(part))
        elif re.fullmatch(r"\d+-\d+", part):
            a, b = map(int, part.split("-"))
            if a > b:
                a, b = b, a
            ports.update(range(a, b + 1))
        else:
            raise ValueError(f"Bad port spec '{part}'. Use e.g. 22,80,443 or 1-1024.")
    ports = sorted(p for p in ports if 1 <= p <= 65535)
    if not ports:
        raise ValueError("No valid ports.")
    if len(ports) > limit:
        raise ValueError(f"Too many ports (max {limit}).")
    return ports


def _banner(ip, port, timeout):
    try:
        s = socket.create_connection((ip, port), timeout=timeout)
    except OSError:
        return None, ""
    banner = ""
    try:
        s.settimeout(0.8)
        if port in (80, 81, 8000, 8008, 8080, 8081, 8888, 9000, 9090, 5000, 3000):
            s.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
        data = s.recv(300).decode("latin-1", "replace")
        m = re.search(r"(?im)^server:\s*(.+)$", data)
        banner = (m.group(1) if m else data.splitlines()[0] if data.strip() else "").strip()
        banner = "".join(c if 32 <= ord(c) < 127 else "." for c in banner)[:90]
    except OSError:
        pass
    finally:
        s.close()
    return True, banner


def _service(port):
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return RISKY.get(port, ("unknown",))[0].lower()


def _scan_builtin(ip, ports, timeout):
    with ThreadPoolExecutor(max_workers=200) as ex:
        res = list(ex.map(lambda p: (p, *_banner(ip, p, timeout)), ports))
    return [{"port": p, "state": "open", "service": _service(p), "version": b} for p, ok, b in res if ok]


def _scan_nmap(ip, ports, versions):
    import nmap
    nm = nmap.PortScanner()
    spec = ",".join(map(str, ports))
    nm.scan(hosts=ip, ports=spec, arguments="-sT -T4 -Pn" + (" -sV" if versions else ""))
    out = []
    if ip in nm.all_hosts():
        for p in sorted(nm[ip].get("tcp", {})):
            d = nm[ip]["tcp"][p]
            if d["state"] == "open":
                out.append({"port": p, "state": "open", "service": d.get("name") or _service(p),
                            "version": " ".join(x for x in (d.get("product"), d.get("version")) if x)})
    return out


def scan(target, port_spec="common", versions=False, timeout=0.6, engine="auto"):
    ip = resolve_target(target)
    ports = parse_ports(port_spec)
    used, rows = "built-in TCP connect scanner", None
    if engine in ("auto", "nmap"):
        try:
            rows = _scan_nmap(ip, ports, versions)
            used = "nmap"
        except Exception:
            if engine == "nmap":
                raise ValueError("nmap is not installed or failed; install nmap + python-nmap or use the built-in engine.")
    if rows is None:
        rows = _scan_builtin(ip, ports, timeout)
    findings = []
    for r in rows:
        risk = RISKY.get(r["port"])
        r["risk"] = risk[1] if risk else ""
        r["note"] = risk[2] if risk else ""
        if risk:
            findings.append(dict(ip=ip, title=f"Exposed {risk[0]} ({r['port']}/tcp)", severity=risk[1],
                                 technique="exposed_service", kind="exposure", bucket="",
                                 detail=f"{risk[2]} Banner: {r['version'] or 'n/a'}."))
    return {"ip": ip, "engine": used, "scanned": len(ports), "open": rows, "alerts": findings}
