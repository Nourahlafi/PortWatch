"""
PortWatch - Educational port scanner (Day 3)
WARNING: Use only on devices and networks you own or have permission to scan.
"""
import argparse
import html
import ipaddress
import json
import re
import socket
import sys
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

# The only external host allowed (Nmap's official test server)
ALLOWED_HOSTS = {"scanme.nmap.org"}

PORTS_DB_FILE = Path(__file__).parent / "ports.json"
HISTORY_DIR = Path(__file__).parent / "scans"
RISK_ORDER = {"high": 0, "medium": 1, "low": 2, "unknown": 3}


def load_ports_db() -> dict:
    """Load the port knowledge base. The scanner still works without it."""
    try:
        return json.loads(PORTS_DB_FILE.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        print("[!] ports.json not found or invalid. Running without risk info.")
        return {}


def resolve_target(target: str) -> str:
    """Resolve hostname to IP and reject any target that is not allowed."""
    try:
        ip = socket.gethostbyname(target)
    except socket.gaierror:
        sys.exit(f"[!] Could not resolve target: {target}")

    addr = ipaddress.ip_address(ip)
    if target in ALLOWED_HOSTS or addr.is_loopback or addr.is_private:
        return ip
    sys.exit("[!] Refused: target is not your own machine or private network. "
             "Scan only systems you own.")


def parse_ports(spec: str) -> list[int]:
    """Accepts '22,80,443' or '1-1024'."""
    ports = set()
    try:
        for part in spec.split(","):
            if "-" in part:
                a, b = part.split("-")
                ports.update(range(int(a), int(b) + 1))
            else:
                ports.add(int(part))
    except ValueError:
        sys.exit("[!] Invalid port format. Example: 1-1024 or 22,80,443")
    if not ports or min(ports) < 1 or max(ports) > 65535:
        sys.exit("[!] Ports must be between 1 and 65535")
    return sorted(ports)


def scan_port(ip: str, port: int, timeout: float):
    """Return (port, family, address) if the port is open, otherwise None."""
    # For localhost, also check IPv6 (::1) because some servers listen only there
    targets = [(socket.AF_INET, ip)]
    if ip == "127.0.0.1":
        targets.append((socket.AF_INET6, "::1"))

    for family, address in targets:
        try:
            with socket.socket(family, socket.SOCK_STREAM) as s:
                s.settimeout(timeout)
                if s.connect_ex((address, port)) == 0:
                    return port, family, address
        except OSError:
            continue
    return None


def grab_banner(family, address: str, port: int, timeout: float) -> str:
    """Try to read a short text banner from the service (light, read-only)."""
    try:
        with socket.socket(family, socket.SOCK_STREAM) as s:
            s.settimeout(max(timeout, 1.0))
            s.connect((address, port))
            if port in (80, 8000, 8080):
                # HTTP servers wait for a request, so send a simple HEAD
                s.sendall(b"HEAD / HTTP/1.0\r\nHost: localhost\r\n\r\n")
            data = s.recv(256).decode("utf-8", errors="ignore")
    except OSError:
        return ""
    lines = [l.strip() for l in data.splitlines() if l.strip()]
    if port in (80, 8000, 8080):
        # Keep only the useful header lines
        lines = [l for l in lines if l.lower().startswith(("http/", "server:"))]
    return " | ".join(lines)[:80]


def scan(ip: str, ports: list[int], timeout: float, workers: int) -> list[tuple]:
    with ThreadPoolExecutor(max_workers=workers) as pool:
        results = pool.map(lambda p: scan_port(ip, p, timeout), ports)
    return [r for r in results if r]


def build_report(open_ports: list[tuple], db: dict, timeout: float) -> list[dict]:
    """Combine open ports with banners, risk level and advice."""
    report = []
    for port, family, address in open_ports:
        info = db.get(str(port), {})
        report.append({
            "port": port,
            "service": info.get("service", "unknown"),
            "risk": info.get("risk", "unknown"),
            "why": info.get("why", "Not in the database. Find out which program opened it."),
            "fix": info.get("fix", "Run: netstat -ano | findstr :%d  to find the program." % port),
            "banner": grab_banner(family, address, port, timeout),
        })
    return sorted(report, key=lambda r: (RISK_ORDER[r["risk"]], r["port"]))


def print_report(report: list[dict]):
    counts = {}
    for r in report:
        counts[r["risk"]] = counts.get(r["risk"], 0) + 1

    print(f"\nFound {len(report)} open port(s): "
          + ", ".join(f"{n} {k}" for k, n in counts.items()) + "\n")
    for r in report:
        print(f"[{r['risk'].upper():<7}] {r['port']:<6} {r['service']}")
        print(f"    Why : {r['why']}")
        print(f"    Fix : {r['fix']}")
        if r["banner"]:
            print(f"    Banner: {r['banner']}")
        print()


def _safe_name(target: str) -> str:
    return re.sub(r"[^A-Za-z0-9.-]", "_", target)


def load_last_scan(target: str):
    """Return the most recent saved scan for this target, or None."""
    files = sorted(HISTORY_DIR.glob(f"{_safe_name(target)}_*.json"))
    if not files:
        return None
    try:
        return json.loads(files[-1].read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def save_scan(scan_data: dict) -> Path:
    """Save the scan to scans/<target>_<timestamp>.json."""
    HISTORY_DIR.mkdir(exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    path = HISTORY_DIR / f"{_safe_name(scan_data['target'])}_{stamp}.json"
    path.write_text(json.dumps(scan_data, indent=2), encoding="utf-8")
    return path


def compare_scans(old: dict, new: dict) -> tuple[list[int], list[int]]:
    """Return (newly opened ports, newly closed ports)."""
    old_ports = {r["port"] for r in old["results"]}
    new_ports = {r["port"] for r in new["results"]}
    return sorted(new_ports - old_ports), sorted(old_ports - new_ports)


def print_comparison(old: dict, opened: list[int], closed: list[int]):
    print(f"Compared with previous scan ({old['time']}):")
    if not opened and not closed:
        print("  No changes.\n")
        return
    for p in opened:
        print(f"  [NEW]    Port {p} is now OPEN (was closed). Check if you opened it.")
    for p in closed:
        print(f"  [CLOSED] Port {p} is now closed.")
    print()


def export_json(scan_data: dict, path: str):
    Path(path).write_text(json.dumps(scan_data, indent=2), encoding="utf-8")
    print(f"[+] JSON report saved: {path}")


def build_html(scan_data: dict) -> str:
    colors = {"high": "#c0392b", "medium": "#e67e22", "low": "#27ae60", "unknown": "#7f8c8d"}
    rows = ""
    for r in scan_data["results"]:
        rows += (
            f"<tr><td>{r['port']}</td><td>{html.escape(r['service'])}</td>"
            f"<td style='color:#fff;background:{colors[r['risk']]};text-align:center'>"
            f"{r['risk'].upper()}</td><td>{html.escape(r['why'])}</td>"
            f"<td>{html.escape(r['fix'])}</td><td>{html.escape(r['banner'])}</td></tr>\n"
        )
    page = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<title>PortWatch Report</title>
<style>
body{{font-family:Arial,sans-serif;margin:30px;color:#222}}
table{{border-collapse:collapse;width:100%}}
th,td{{border:1px solid #ccc;padding:8px;text-align:left;vertical-align:top}}
th{{background:#f2f2f2}}
</style></head><body>
<h1>PortWatch Report</h1>
<p><b>Target:</b> {html.escape(scan_data['target'])} ({html.escape(scan_data['ip'])})<br>
<b>Time:</b> {scan_data['time']}<br>
<b>Ports scanned:</b> {scan_data['ports_scanned']} &nbsp; <b>Open:</b> {len(scan_data['results'])}</p>
<table>
<tr><th>Port</th><th>Service</th><th>Risk</th><th>Why</th><th>Fix</th><th>Banner</th></tr>
{rows}</table>
<p><small>Generated by PortWatch. For educational use on systems you own.</small></p>
</body></html>"""
    return page


def export_html(scan_data: dict, path: str):
    Path(path).write_text(build_html(scan_data), encoding="utf-8")
    print(f"[+] HTML report saved: {path}")


def main():
    parser = argparse.ArgumentParser(description="PortWatch - Educational port scanner")
    parser.add_argument("target", help="127.0.0.1, a private IP, or scanme.nmap.org")
    parser.add_argument("-p", "--ports", default="1-1024", help="e.g. 1-1024 or 22,80")
    parser.add_argument("-t", "--timeout", type=float, default=0.5)
    parser.add_argument("-w", "--workers", type=int, default=100)
    parser.add_argument("--json", metavar="FILE", help="export report as JSON")
    parser.add_argument("--html", metavar="FILE", help="export report as HTML")
    parser.add_argument("--no-history", action="store_true", help="do not save/compare scans")
    args = parser.parse_args()

    print("WARNING: Scan only devices you own or have permission to scan.\n")
    ip = resolve_target(args.target)
    ports = parse_ports(args.ports)
    args.workers = min(args.workers, 200)  # cap threads to avoid flooding the network
    db = load_ports_db()

    print(f"[*] Scanning {args.target} ({ip}) - {len(ports)} ports ...")
    open_ports = scan(ip, ports, args.timeout, args.workers)

    report = build_report(open_ports, db, args.timeout) if open_ports else []
    scan_data = {
        "target": args.target,
        "ip": ip,
        "time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "ports_scanned": len(ports),
        "results": report,
    }

    if report:
        print_report(report)
    else:
        print("\n[+] No open ports found.\n")

    if not args.no_history:
        previous = load_last_scan(args.target)
        if previous:
            opened, closed = compare_scans(previous, scan_data)
            print_comparison(previous, opened, closed)
        else:
            print("First scan of this target saved. Run again later to see changes.\n")
        save_scan(scan_data)

    if args.json:
        export_json(scan_data, args.json)
    if args.html:
        export_html(scan_data, args.html)

if __name__ == "__main__":
    main()
