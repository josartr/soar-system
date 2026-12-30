#!/usr/bin/env python3
"""
Official Wazuh Manager Custom Integration Script for Mini-SOAR Platform.
Deploy to: /var/ossec/integrations/custom-soar
Permissions: chown root:wazuh /var/ossec/integrations/custom-soar && chmod 750 /var/ossec/integrations/custom-soar

Uses only Python standard library so it runs inside Wazuh's embedded Python runtime without pip packages.
"""

import json
import sys
import urllib.error
import urllib.request


def main() -> int:
    if len(sys.argv) < 4:
        sys.stderr.write("Usage: custom-soar <alert_file> <api_key> <hook_url>\n")
        return 1

    alert_file = sys.argv[1]
    ingest_token = sys.argv[2]
    hook_url = sys.argv[3]

    with open(alert_file, "r", encoding="utf-8") as fh:
        alert_json = json.load(fh)

    # Skip alerts that do not carry an external or internal source IP or syscheck hash
    data_srcip = alert_json.get("data", {}).get("srcip") or alert_json.get("srcip")
    syscheck_hash = alert_json.get("syscheck", {}).get("sha256_after")
    if not data_srcip and not syscheck_hash:
        return 0

    if not data_srcip and syscheck_hash:
        alert_json.setdefault("data", {})["srcip"] = alert_json.get("agent", {}).get("ip", "127.0.0.1")

    headers = {"Content-Type": "application/json"}
    if ingest_token and ingest_token != "none":
        headers["X-Ingest-Token"] = ingest_token

    req = urllib.request.Request(
        hook_url,
        data=json.dumps(alert_json).encode("utf-8"),
        headers=headers,
        method="POST",
    )

    try:
        with urllib.request.urlopen(req, timeout=6) as resp:
            if resp.status >= 300:
                sys.stderr.write(f"Mini-SOAR webhook returned HTTP {resp.status}\n")
                return 1
    except urllib.error.URLError as exc:
        sys.stderr.write(f"Failed to send Wazuh alert to Mini-SOAR: {exc}\n")
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
