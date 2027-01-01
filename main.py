#!/usr/bin/env python3
"""Concurrent TCP/TLS monitor with interval loop, cert expiry checks, and webhook alerts."""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import signal
import socket
import ssl
import threading
import time
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Iterable


@dataclass
class TargetSpec:
    name: str
    host: str
    port: int
    check_tls: bool = False


@dataclass
class ProbeResult:
    name: str
    host: str
    port: int
    tls_enabled: bool
    status: str  # "UP", "CLOSED", "TIMEOUT", "DNS_ERROR", "TLS_ERROR", "ERROR"
    latency_ms: float | None
    tls_status: str  # "OK", "EXPIRING", "EXPIRED", "INVALID", "N/A"
    tls_days_remaining: int | None
    detail: str

    @property
    def alert_key(self) -> tuple[str, str]:
        return (self.status, self.tls_status)


def inspect_tls_cert(host: str, port: int, timeout: float, warn_days: int) -> tuple[str, int | None, str]:
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw_sock:
            with ctx.wrap_socket(raw_sock, server_hostname=host) as tls_sock:
                cert = tls_sock.getpeercert()
    except ssl.SSLCertVerificationError as exc:
        return "INVALID", None, f"TLS verify failed: {exc.reason}"
    except ssl.SSLError as exc:
        return "INVALID", None, f"TLS error: {exc}"
    except OSError as exc:
        return "INVALID", None, f"TLS socket error: {exc}"

    not_after = cert.get("notAfter") if cert else None
    if not not_after:
        return "INVALID", None, "Missing certificate notAfter field"

    expiry = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
    now = datetime.now(timezone.utc)
    days_left = int((expiry - now).total_seconds() // 86400)

    if days_left < 0:
        return "EXPIRED", days_left, f"Cert expired {abs(days_left)}d ago"
    if days_left <= warn_days:
        return "EXPIRING", days_left, f"Cert expires in {days_left}d"
    return "OK", days_left, f"Cert valid ({days_left}d left)"


def probe_target(spec: TargetSpec, timeout: float, tls_warn_days: int) -> ProbeResult:
    start = time.perf_counter()
    try:
        with socket.create_connection((spec.host, spec.port), timeout=timeout):
            elapsed_ms = round((time.perf_counter() - start) * 1000, 2)
    except socket.timeout:
        return ProbeResult(
            spec.name, spec.host, spec.port, spec.check_tls,
            "TIMEOUT", None, "N/A", None, f"Timed out after {timeout}s",
        )
    except socket.gaierror as exc:
        return ProbeResult(
            spec.name, spec.host, spec.port, spec.check_tls,
            "DNS_ERROR", None, "N/A", None, str(exc),
        )
    except ConnectionRefusedError:
        elapsed_ms = round((time.perf_counter() - start) * 1000, 2)
        return ProbeResult(
            spec.name, spec.host, spec.port, spec.check_tls,
            "CLOSED", elapsed_ms, "N/A", None, "Connection refused",
        )
    except OSError as exc:
        return ProbeResult(
            spec.name, spec.host, spec.port, spec.check_tls,
            "ERROR", None, "N/A", None, str(exc),
        )

    if not spec.check_tls:
        return ProbeResult(
            spec.name, spec.host, spec.port, False,
            "UP", elapsed_ms, "N/A", None, "TCP handshake ok",
        )

    tls_status, days_left, tls_detail = inspect_tls_cert(spec.host, spec.port, timeout, tls_warn_days)
    status = "TLS_ERROR" if tls_status in {"EXPIRED", "INVALID"} else "UP"
    return ProbeResult(
        spec.name, spec.host, spec.port, True,
        status, elapsed_ms, tls_status, days_left, tls_detail,
    )


def parse_targets(raw_targets: Iterable[str], auto_tls_443: bool) -> list[TargetSpec]:
    specs: list[TargetSpec] = []
    for item in raw_targets:
        if "=" in item:
            label, addr = item.split("=", 1)
        else:
            label, addr = item, item

        force_tls = False
        if addr.startswith("tls://"):
            force_tls = True
            addr = addr[6:]

        if addr.startswith("["):
            host, rest = addr[1:].split("]:", 1)
            port = int(rest)
        else:
            host, port_str = addr.rsplit(":", 1)
            port = int(port_str)

        check_tls = force_tls or (auto_tls_443 and port == 443)
        specs.append(TargetSpec(name=label, host=host, port=port, check_tls=check_tls))
    return specs


def print_report(results: list[ProbeResult], warn_ms: float, cycle: int) -> None:
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    print(f"\n[{ts}] Cycle #{cycle}")
    print(f"{'TARGET':<20} {'ENDPOINT':<22} {'STATUS':<10} {'RTT':<9} {'TLS':<10} DETAIL")
    print("-" * 96)
    for r in results:
        endpoint = f"{r.host}:{r.port}"
        rtt = "-" if r.latency_ms is None else f"{r.latency_ms:.1f}ms"
        tls_col = "-" if not r.tls_enabled else (
            f"{r.tls_status}({r.tls_days_remaining}d)" if r.tls_days_remaining is not None else r.tls_status
        )
        slow = " [SLOW]" if r.status == "UP" and r.latency_ms is not None and r.latency_ms > warn_ms else ""
        print(f"{r.name:<20} {endpoint:<22} {r.status:<10} {rtt:<9} {tls_col:<10} {r.detail}{slow}")


def send_webhook(url: str, payload: dict, timeout: float = 5.0) -> None:
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout):
            pass
    except (urllib.error.URLError, TimeoutError) as exc:
        print(f"Webhook delivery failed: {exc}")


def write_json(path: str, cycle: int, warn_ms: float, results: list[ProbeResult]) -> None:
    payload = {
        "cycle": cycle,
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "warn_threshold_ms": warn_ms,
        "results": [asdict(r) for r in results],
    }
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2)


def run_cycle(
    specs: list[TargetSpec],
    timeout: float,
    workers: int,
    tls_warn_days: int,
) -> list[ProbeResult]:
    results: list[ProbeResult] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [pool.submit(probe_target, spec, timeout, tls_warn_days) for spec in specs]
        for fut in concurrent.futures.as_completed(futures):
            results.append(fut.result())
    results.sort(key=lambda r: (r.name, r.host, r.port))
    return results


def main() -> int:
    parser = argparse.ArgumentParser(description="Continuous TCP & TLS certificate monitor.")
    parser.add_argument(
        "targets",
        nargs="*",
        default=[
            "cloudflare=1.1.1.1:443",
            "google=8.8.8.8:443",
            "tls-example=tls://expired.badssl.com:443",
        ],
        help="Targets as [label=][tls://]host:port",
    )
    parser.add_argument("--interval", type=float, default=0.0, help="Seconds between cycles (0 = run once)")
    parser.add_argument("--timeout", type=float, default=3.0, help="Socket/TLS timeout in seconds")
    parser.add_argument("--workers", type=int, default=16, help="Max concurrent probes")
    parser.add_argument("--warn-ms", type=float, default=250.0, help="Latency warning threshold")
    parser.add_argument("--tls-warn-days", type=int, default=30, help="Days before expiry to flag EXPIRING")
    parser.add_argument("--no-auto-tls-443", action="store_true", help="Disable automatic TLS checks on port 443")
    parser.add_argument("--json-out", type=str, default="", help="Write latest cycle snapshot to JSON")
    parser.add_argument("--webhook-url", type=str, default="", help="POST JSON on status/TLS state changes")
    args = parser.parse_args()

    stop_event = threading.Event()

    def handle_signal(_signum: int, _frame: object) -> None:
        stop_event.set()

    signal.signal(signal.SIGINT, handle_signal)
    signal.signal(signal.SIGTERM, handle_signal)

    specs = parse_targets(args.targets, auto_tls_443=not args.no_auto_tls_443)
    prev_state: dict[str, tuple[str, str]] = {}
    cycle = 0

    while not stop_event.is_set():
        cycle += 1
        cycle_start = time.monotonic()
        results = run_cycle(specs, args.timeout, args.workers, args.tls_warn_days)
        print_report(results, args.warn_ms, cycle)

        if args.json_out:
            write_json(args.json_out, cycle, args.warn_ms, results)

        changes = []
        for r in results:
            key = r.alert_key
            if r.name in prev_state and prev_state[r.name] != key:
                changes.append({"previous": prev_state[r.name], "current": asdict(r)})
            elif r.name not in prev_state and (r.status != "UP" or r.tls_status in {"EXPIRING", "EXPIRED", "INVALID"}):
                changes.append({"previous": None, "current": asdict(r)})
            prev_state[r.name] = key

        if args.webhook_url and changes:
            send_webhook(
                args.webhook_url,
                {
                    "event": "state_change",
                    "cycle": cycle,
                    "timestamp_utc": datetime.now(timezone.utc).isoformat(),
                    "changes": changes,
                },
            )

        if args.interval <= 0:
            return 0 if all(r.status == "UP" and r.tls_status != "EXPIRING" for r in results) else 1

        elapsed = time.monotonic() - cycle_start
        sleep_for = max(0.0, args.interval - elapsed)
        if stop_event.wait(sleep_for):
            break

    print("\nMonitor stopped cleanly.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
