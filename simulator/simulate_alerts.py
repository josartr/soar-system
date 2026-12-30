#!/usr/bin/env python3
"""
Mini-SOAR Security Alert Simulator
Sends realistic Wazuh, FortiGate, Suricata, and EDR alerts to the Spring Boot Ingest API
and polls the resulting automated SOAR response.
"""

import argparse
import os
import sys
import time

import httpx

DEFAULT_API_URL = os.getenv("INGEST_API_URL", "http://localhost:8080")

SCENARIOS = {
    "ssh_critical": {
        "label": "SSH Brute Force (Known Tor Exit Node -> Expected: CONTAINED)",
        "payload": {
            "sourceSystem": "WAZUH",
            "eventType": "SSH_BRUTE_FORCE",
            "sourceIp": "185.220.101.45",
            "targetHost": "rhel9-bastion-01",
            "severity": "HIGH",
            "rawLog": "sshd[9821]: Failed password for invalid user root from 185.220.101.45 port 52190 ssh2 (34 attempts in 60s)",
        },
    },
    "fortigate_scan": {
        "label": "FortiGate IPS Port Scan (Medium-Risk VPS -> Expected: TRIAGED)",
        "payload": {
            "sourceSystem": "FORTIGATE",
            "eventType": "PORT_SCAN",
            "sourceIp": "91.240.118.172",
            "targetHost": "fg-edge-fw-01",
            "severity": "MEDIUM",
            "rawLog": "date=2026-12-25 type=utm subtype=ips action=detected srcip=91.240.118.172 dstport=443 attack='TCP.SYN.Flood.PortScan'",
        },
    },
    "suricata_sqli": {
        "label": "Suricata WAF SQLi Attempt (Bulletproof Host -> Expected: CONTAINED)",
        "payload": {
            "sourceSystem": "SURICATA",
            "eventType": "WAF_SQLI_ATTEMPT",
            "sourceIp": "45.155.205.233",
            "targetHost": "api-gateway-dmz",
            "severity": "CRITICAL",
            "rawLog": "ET WEB_SERVER Possible SQL Injection Attempt UNION SELECT from 45.155.205.233 -> /api/login",
        },
    },
    "malware_edr": {
        "label": "EDR Malware Hash Detected (WannaCry Hash + C2 IP -> Expected: CONTAINED)",
        "payload": {
            "sourceSystem": "EDR",
            "eventType": "MALWARE_DETECTED",
            "sourceIp": "194.26.135.10",
            "targetHost": "wkst-finance-04",
            "fileHash": "ed01ebfbc9eb5bbea545af4d01bf5f1071661840480439c6e5babe8e080e41aa",
            "severity": "CRITICAL",
            "rawLog": "EDR Alert: Suspicious binary dropper.exe matched WannaCry SHA-256 communicating with C2 194.26.135.10",
        },
    },
    "benign_internal": {
        "label": "Internal Admin SSH Mistype (RFC1918 IP -> Expected: FALSE_POSITIVE)",
        "payload": {
            "sourceSystem": "LINUX_AUTH",
            "eventType": "SSH_BRUTE_FORCE",
            "sourceIp": "10.0.12.40",
            "targetHost": "rhel9-app-02",
            "severity": "LOW",
            "rawLog": "sshd[4102]: Failed password for devops from 10.0.12.40 port 49112 ssh2 (3 attempts)",
        },
    },
    "anti_self_dos": {
        "label": "Spoofed Critical DNS IP 8.8.8.8 + EICAR Hash (Expected: CONTAINED + block_ip SKIPPED_PROTECTED)",
        "payload": {
            "sourceSystem": "EDR",
            "eventType": "MALWARE_DETECTED",
            "sourceIp": "8.8.8.8",
            "targetHost": "dns-relay-01",
            "fileHash": "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",
            "severity": "CRITICAL",
            "rawLog": "Spoofed source IP 8.8.8.8 with EICAR SHA-256 attempting DNS self-blackhole",
        },
    },
}


def send_and_observe(client: httpx.Client, api_url: str, name: str, item: dict) -> None:
    print(f"\n[+] Sending scenario '{name}': {item['label']}")
    resp = client.post(f"{api_url}/api/v1/alerts", json=item["payload"], timeout=10.0)
    resp.raise_for_status()
    incident = resp.json()
    inc_id = incident["id"]
    print(f"    -> Ingested Incident ID: {inc_id} (initial status: {incident['status']})")

    # Wait briefly for async SOAR orchestration to complete
    for _ in range(10):
        time.sleep(0.4)
        detail_resp = client.get(f"{api_url}/api/v1/incidents/{inc_id}", timeout=10.0)
        if detail_resp.status_code == 200:
            detail = detail_resp.json()
            if detail["status"] != "OPEN":
                print(
                    f"    -> SOAR Result: status={detail['status']} | "
                    f"risk_score={detail['riskScore']}/100 | "
                    f"playbook='{detail['playbookName']}' | "
                    f"time={detail['processingTimeMs']}ms"
                )
                return

    print("    -> Still OPEN (ensure soar-engine is running)")


def main() -> int:
    parser = argparse.ArgumentParser(description="Mini-SOAR Security Alert Simulator")
    parser.add_argument("--api-url", default=DEFAULT_API_URL, help="Ingest API base URL")
    parser.add_argument(
        "--scenario",
        choices=["all", *SCENARIOS.keys()],
        default="all",
        help="Scenario to simulate",
    )
    parser.add_argument("--interval", type=float, default=1.0, help="Seconds between alerts")
    args = parser.parse_args()

    selected = list(SCENARIOS.items()) if args.scenario == "all" else [(args.scenario, SCENARIOS[args.scenario])]

    print(f"=== Mini-SOAR Alert Simulator -> {args.api_url} ===")
    try:
        with httpx.Client() as client:
            for idx, (name, item) in enumerate(selected):
                send_and_observe(client, args.api_url, name, item)
                if idx < len(selected) - 1:
                    time.sleep(args.interval)
    except httpx.HTTPError as exc:
        print(f"[!] HTTP error communicating with Ingest API: {exc}", file=sys.stderr)
        return 1

    print("\n=== Simulation complete. Inspect results in Dashboard or Swagger UI ===")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
