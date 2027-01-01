#!/usr/bin/env python3
"""LAN device discovery, ARP/neighbor enrichment, and TCP port scanner (stdlib only)."""

from __future__ import annotations

import argparse
import concurrent.futures
import ipaddress
import json
import re
import socket
import subprocess
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone


DEFAULT_PORTS = [21, 22, 23, 53, 80, 139, 443, 445, 3389, 8000, 8080, 8443]


@dataclass
class HostRecord:
    ip: str
    mac: str | None = None
    hostname: str | None = None
    source: list[str] = field(default_factory=list)
    open_ports: list[int] = field(default_factory=list)
    min_rtt_ms: float | None = None


def detect_local_ipv4_and_cidr() -> tuple[str, str]:
    """Find primary outbound IPv4 and guess a /24 CIDR (or Linux netmask via ip route)."""
    local_ip = "127.0.0.1"
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("1.1.1.1", 53))
            local_ip = s.getsockname()[0]
    except OSError:
        pass

    # Try Linux `ip -o -f inet addr show` for exact prefix length
    try:
        out = subprocess.check_output(["ip", "-o", "-f", "inet", "addr", "show"], text=True, stderr=subprocess.DEVNULL)
        for line in out.splitlines():
            if f" {local_ip}/" in line:
                m = re.search(r"(\d+\.\d+\.\d+\.\d+/\d+)", line)
                if m:
                    net = ipaddress.ip_network(m.group(1), strict=False)
                    return local_ip, str(net)
    except (OSError, subprocess.SubprocessError):
        pass

    parts = local_ip.rsplit(".", 1)
    if len(parts) == 2:
        return local_ip, f"{parts[0]}.0/24"
    return local_ip, "192.168.1.0/24"


def read_neighbor_table() -> dict[str, str]:
    """Read IP -> MAC mappings from /proc/net/arp or `ip neigh`."""
    neighbors: dict[str, str] = {}

    try:
        with open("/proc/net/arp", encoding="utf-8") as fh:
            for line in fh.readlines()[1:]:
                cols = line.split()
                if len(cols) >= 4:
                    ip, mac = cols[0], cols[3].lower()
                    if mac != "00:00:00:00:00:00":
                        neighbors[ip] = mac
        if neighbors:
            return neighbors
    except OSError:
        pass

    try:
        out = subprocess.check_output(["ip", "neigh", "show"], text=True, stderr=subprocess.DEVNULL)
        for line in out.splitlines():
            # Example: 192.168.1.1 dev eth0 lladdr aa:bb:cc:dd:ee:ff REACHABLE
            m = re.match(r"^(\d+\.\d+\.\d+\.\d+)\s+.*\blladdr\s+([0-9a-fA-F:]{17})\b", line)
            if m:
                neighbors[m.group(1)] = m.group(2).lower()
    except (OSError, subprocess.SubprocessError):
        pass

    return neighbors


def probe_port(ip: str, port: int, timeout: float) -> tuple[int, float | None]:
    start = time.perf_counter()
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            rtt = (time.perf_counter() - start) * 1000.0
            return port, rtt
    except OSError:
        return port, None


def reverse_dns(ip: str) -> str | None:
    try:
        host, _, _ = socket.gethostbyaddr(ip)
        return host
    except OSError:
        return None


def parse_ports(raw: str) -> list[int]:
    ports: set[int] = set()
    for part in raw.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            start_s, end_s = part.split("-", 1)
            start, end = int(start_s), int(end_s)
            for p in range(max(1, start), min(65535, end) + 1):
                ports.add(p)
        else:
            p = int(part)
            if 1 <= p <= 65535:
                ports.add(p)
    return sorted(ports)


def scan_host(ip: str, ports: list[int], timeout: float, mac: str | None, resolve: bool) -> HostRecord | None:
    open_ports: list[int] = []
    rtts: list[float] = []

    for port in ports:
        p, rtt = probe_port(ip, port, timeout)
        if rtt is not None:
            open_ports.append(p)
            rtts.append(rtt)

    sources: list[str] = []
    if mac:
        sources.append("arp")
    if open_ports:
        sources.append("tcp")

    if not sources:
        return None

    hostname = reverse_dns(ip) if resolve else None
    return HostRecord(
        ip=ip,
        mac=mac,
        hostname=hostname,
        source=sources,
        open_ports=open_ports,
        min_rtt_ms=round(min(rtts), 2) if rtts else None,
    )


def main() -> int:
    local_ip, default_cidr = detect_local_ipv4_and_cidr()

    parser = argparse.ArgumentParser(description="Discover LAN hosts and scan open TCP ports.")
    parser.add_argument("--subnet", default=default_cidr, help=f"Target CIDR (default: {default_cidr})")
    parser.add_argument(
        "--ports",
        default=",".join(str(p) for p in DEFAULT_PORTS),
        help="Comma-separated ports or ranges, e.g. 22,80,443,8000-8080",
    )
    parser.add_argument("--timeout", type=float, default=0.35, help="Per-port connect timeout in seconds")
    parser.add_argument("--workers", type=int, default=64, help="Max concurrent host scans")
    parser.add_argument("--no-dns", action="store_true", help="Skip reverse DNS lookups")
    parser.add_argument("--json-out", default="", help="Optional JSON output file")
    args = parser.parse_args()

    network = ipaddress.ip_network(args.subnet, strict=False)
    ports = parse_ports(args.ports)
    neighbors = read_neighbor_table()

    hosts = [str(ip) for ip in network.hosts()]
    print(f"Local IP: {local_ip} | Subnet: {network} ({len(hosts)} hosts) | Ports: {len(ports)}")

    records: list[HostRecord] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as pool:
        futures = {
            pool.submit(scan_host, ip, ports, args.timeout, neighbors.get(ip), not args.no_dns): ip
            for ip in hosts
        }
        for fut in concurrent.futures.as_completed(futures):
            rec = fut.result()
            if rec is not None:
                records.append(rec)

    records.sort(key=lambda r: tuple(int(x) for x in r.ip.split(".")))

    print(f"\n{'IP':<16} {'MAC':<18} {'RTT(ms)':<9} {'OPEN PORTS':<26} HOSTNAME")
    print("-" * 96)
    for r in records:
        mac_s = r.mac or "-"
        rtt_s = "-" if r.min_rtt_ms is None else f"{r.min_rtt_ms:.1f}"
        ports_s = ",".join(str(p) for p in r.open_ports) if r.open_ports else "(none/arp-only)"
        host_s = r.hostname or "-"
        print(f"{r.ip:<16} {mac_s:<18} {rtt_s:<9} {ports_s:<26} {host_s}")

    print(f"\nDiscovered {len(records)} active/cached hosts.")

    if args.json_out:
        payload = {
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            "local_ip": local_ip,
            "subnet": str(network),
            "ports_scanned": ports,
            "hosts": [asdict(r) for r in records],
        }
        with open(args.json_out, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2)
        print(f"Saved JSON report to {args.json_out}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
