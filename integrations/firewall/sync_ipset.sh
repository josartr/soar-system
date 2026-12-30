#!/usr/bin/env bash
# ==============================================================================
# Mini-SOAR Platform — Sincronizador Atómico de Firewall Linux (ipset + iptables)
# Consume el External Dynamic List (EDL) en vivo: /api/v1/blacklist/feed.txt
# Uso recomendado (cron / systemd timer cada 1 minuto como root en gateway Linux):
#   SOAR_FEED_URL="http://127.0.0.1:8080/api/v1/blacklist/feed.txt" ./sync_ipset.sh
# ==============================================================================
set -euo pipefail

FEED_URL="${SOAR_FEED_URL:-http://127.0.0.1:8080/api/v1/blacklist/feed.txt}"
SET_NAME="soar_blocklist"
TMP_SET="${SET_NAME}_tmp"
IPV4_REGEX='^((25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\.){3}(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])$'

ipset create "${SET_NAME}" hash:ip family inet -exist
ipset create "${TMP_SET}" hash:ip family inet -exist
ipset flush "${TMP_SET}"

count=0
while IFS= read -r ip || [[ -n "${ip}" ]]; do
  ip_trimmed="$(echo "${ip}" | tr -d '[:space:]')"
  [[ -z "${ip_trimmed}" ]] && continue
  # Validación estricta IPv4 antes de invocar ipset (defensa contra inyección)
  if [[ "${ip_trimmed}" =~ ${IPV4_REGEX} ]]; then
    ipset add "${TMP_SET}" "${ip_trimmed}" -exist
    count=$((count + 1))
  fi
done < <(curl -fsSL --max-time 5 "${FEED_URL}")

# Intercambio atómico en kernel sin ventana de desprotección
ipset swap "${TMP_SET}" "${SET_NAME}"
ipset destroy "${TMP_SET}"

if ! iptables -C INPUT -m set --match-set "${SET_NAME}" src -j DROP 2>/dev/null; then
  iptables -I INPUT 1 -m set --match-set "${SET_NAME}" src -j DROP
fi

echo "[SOAR-FIREWALL] Sincronizadas ${count} IPs activas en ipset '${SET_NAME}' desde ${FEED_URL}"
