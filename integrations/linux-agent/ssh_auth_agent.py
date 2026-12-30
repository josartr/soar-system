#!/usr/bin/env python3
"""
Real-Time Linux SSH Authentication Log Agent for Mini-SOAR Platform.
Monitors /var/log/auth.log (Debian/Ubuntu) or /var/log/secure (RHEL/Rocky) in real time,
detects SSH brute-force bursts using a sliding time window, and dispatches alerts to Mini-SOAR.
"""

import argparse
import collections
import json
import os
import re
import socket
import time
import urllib.request

SSH_FAIL_RE = re.compile(
    r"sshd\[\d+\]: (?:Failed password|Invalid user).*? from ([0-9a-fA-F:.]+)"
)


def ship_alert(api_url: str, token: str, src_ip: str, count: int, window: int, sample_line: str) -> None:
    severity = "CRITICAL" if count >= 20 else ("HIGH" if count >= 8 else "MEDIUM")
    payload = {
        "sourceSystem": "LINUX_AUTH",
        "eventType": "SSH_BRUTE_FORCE",
        "sourceIp": src_ip,
        "targetHost": socket.gethostname(),
        "severity": severity,
        "rawLog": f"{sample_line.strip()} ({count} failed attempts in {window}s)",
    }
    headers = {"Content-Type": "application/json"}
    if token:
        headers["X-Ingest-Token"] = token

    req = urllib.request.Request(
        f"{api_url.rstrip('/')}/api/v1/alerts",
        data=json.dumps(payload).encode("utf-8"),
        headers=headers,
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=6) as resp:
        body = json.loads(resp.read().decode("utf-8"))
        print(f"[SOAR-AGENT] Dispatched SSH burst from {src_ip} ({count}x) -> Incident {body.get('id')}")


def tail_file(path: str, api_url: str, token: str, threshold: int, window_sec: int) -> None:
    attempts: dict[str, collections.deque[float]] = collections.defaultdict(collections.deque)
    cooldown_until: dict[str, float] = {}

    print(f"[SOAR-AGENT] Monitoring {path} (threshold={threshold} fails/{window_sec}s) -> {api_url}")
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        fh.seek(0, os.SEEK_END)
        while True:
            line = fh.readline()
            if not line:
                time.sleep(0.3)
                continue

            match = SSH_FAIL_RE.search(line)
            if not match:
                continue

            src_ip = match.group(1)
            now = time.monotonic()
            q = attempts[src_ip]
            q.append(now)
            while q and (now - q[0]) > window_sec:
                q.popleft()

            if len(q) >= threshold and now >= cooldown_until.get(src_ip, 0.0):
                try:
                    ship_alert(api_url, token, src_ip, len(q), window_sec, line)
                    cooldown_until[src_ip] = now + window_sec
                except Exception as exc:
                    print(f"[SOAR-AGENT] Warning: could not reach SOAR API: {exc}")


def main() -> None:
    default_log = "/var/log/auth.log" if os.path.exists("/var/log/auth.log") else "/var/log/secure"
    parser = argparse.ArgumentParser(description="Mini-SOAR Real-Time Linux SSH Auth Log Shipper")
    parser.add_argument("--log-file", default=default_log, help="Path to auth.log or secure")
    parser.add_argument("--api-url", default=os.getenv("INGEST_API_URL", "http://localhost:8080"))
    parser.add_argument("--token", default=os.getenv("SOAR_INGEST_TOKEN", ""))
    parser.add_argument("--threshold", type=int, default=5, help="Failed attempts within window to trigger alert")
    parser.add_argument("--window", type=int, default=60, help="Sliding window in seconds")
    args = parser.parse_args()
    tail_file(args.log_file, args.api_url, args.token, args.threshold, args.window)


if __name__ == "__main__":
    main()
