#!/usr/bin/env bash
# ==============================================================================
# Mini-SOAR Platform — Script de Demostración Práctica (SOC Live Demo)
# Ejecuta escenarios reales de ataque y guardrails de seguridad contra la API
# ==============================================================================
set -euo pipefail

API_URL="${INGEST_API_URL:-http://localhost:8080}"
ENGINE_URL="${SOAR_ENGINE_URL:-http://localhost:8000}"

BOLD="\033[1m"
GREEN="\033[0;32m"
YELLOW="\033[1;33m"
RED="\033[0;31m"
CYAN="\033[0;36m"
RESET="\033[0m"

echo -e "${BOLD}${CYAN}======================================================================${RESET}"
echo -e "${BOLD}${CYAN}   Mini-SOAR Platform — Demostración Práctica de Automatización SOC   ${RESET}"
echo -e "${BOLD}${CYAN}======================================================================${RESET}"

echo -e "\n${BOLD}[1/4] Verificando estado de salud de los microservicios...${RESET}"
curl -fsS "${API_URL}/actuator/health" | jq .
curl -fsS "${ENGINE_URL}/health" | jq .

send_alert() {
  local title="$1"
  local payload="$2"

  echo -e "\n${BOLD}${YELLOW}▶ Escenario: ${title}${RESET}"
  local resp
  resp=$(curl -fsS -X POST "${API_URL}/api/v1/alerts" \
    -H "Content-Type: application/json" \
    -d "${payload}")

  local inc_id
  inc_id=$(echo "${resp}" | jq -r '.id')
  echo -e "  Incidente ingerido: ${CYAN}${inc_id}${RESET} (estado inicial: OPEN)"

  for _ in {1..12}; do
    sleep 0.4
    local detail
    detail=$(curl -fsS "${API_URL}/api/v1/incidents/${inc_id}")
    local status
    status=$(echo "${detail}" | jq -r '.status')
    if [[ "${status}" != "OPEN" ]]; then
      local score playbook mitre elapsed
      score=$(echo "${detail}" | jq -r '.riskScore')
      playbook=$(echo "${detail}" | jq -r '.playbookName')
      mitre=$(echo "${detail}" | jq -r '.mitreTechnique')
      elapsed=$(echo "${detail}" | jq -r '.processingTimeMs')
      echo -e "  ${GREEN}✔ Orquestación completada en ${elapsed} ms${RESET}"
      echo -e "    Estado Final : ${BOLD}${status}${RESET} | Risk Score: ${BOLD}${score}/100${RESET}"
      echo -e "    Playbook     : ${playbook} (${mitre})"
      echo -e "    Acciones     : $(echo "${detail}" | jq -c '.actionsTakenJson | fromjson | map({type: .action_type, status: .status})')"
      return 0
    fi
  done
  echo -e "  ${RED}✖ Tiempo de espera agotado esperando al motor SOAR${RESET}"
}

echo -e "\n${BOLD}[2/4] Disparando oleada de incidentes multi-fuente (SIEM / IPS / EDR)...${RESET}"

send_alert "1. Fuerza Bruta SSH desde Nodo de Salida Tor (Esperado: CONTAINED + Regla FortiGate)" '{
  "sourceSystem": "WAZUH",
  "eventType": "SSH_BRUTE_FORCE",
  "sourceIp": "185.220.101.45",
  "targetHost": "rhel9-bastion-01",
  "severity": "HIGH",
  "rawLog": "sshd[9821]: Failed password for invalid user root from 185.220.101.45 port 52190 ssh2 (34 attempts)"
}'

send_alert "2. Escaneo de Puertos SYN en Firewall Perimetral (Esperado: TRIAGED + Ticket SOC-Tier1)" '{
  "sourceSystem": "FORTIGATE",
  "eventType": "PORT_SCAN",
  "sourceIp": "91.240.118.172",
  "targetHost": "fg-edge-fw-01",
  "severity": "MEDIUM",
  "rawLog": "type=utm subtype=ips action=detected srcip=91.240.118.172 dstport=443 attack=TCP.SYN.PortScan"
}'

send_alert "3. Detección EDR de Hash SHA-256 WannaCry + Servidor C2 (Esperado: CONTAINED)" '{
  "sourceSystem": "EDR",
  "eventType": "MALWARE_DETECTED",
  "sourceIp": "194.26.135.10",
  "targetHost": "wkst-finance-04",
  "fileHash": "ed01ebfbc9eb5bbea545af4d01bf5f1071661840480439c6e5babe8e080e41aa",
  "severity": "CRITICAL",
  "rawLog": "EDR Alert: dropper.exe matched WannaCry SHA-256 communicating with C2 194.26.135.10"
}'

send_alert "4. Error de Contraseña SSH en Red Interna RFC1918 (Esperado: FALSE_POSITIVE)" '{
  "sourceSystem": "LINUX_AUTH",
  "eventType": "SSH_BRUTE_FORCE",
  "sourceIp": "10.0.12.40",
  "targetHost": "rhel9-app-02",
  "severity": "LOW",
  "rawLog": "sshd[4102]: Failed password for devops from 10.0.12.40 (2 attempts)"
}'

send_alert "5. Guardián Anti-Self-DoS: IP Spoofing contra DNS Crítico 8.8.8.8 (Esperado: CONTAINED pero block_ip=skipped_protected)" '{
  "sourceSystem": "EDR",
  "eventType": "MALWARE_DETECTED",
  "sourceIp": "8.8.8.8",
  "targetHost": "dns-relay-01",
  "fileHash": "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",
  "severity": "CRITICAL",
  "rawLog": "Spoofed source IP 8.8.8.8 with EICAR SHA-256 attempting DNS self-blackhole"
}'

echo -e "\n${BOLD}[3/4] Consultando Lista Negra de Contención Perimetral (/api/v1/blacklist)...${RESET}"
curl -fsS "${API_URL}/api/v1/blacklist?activeOnly=true" | jq 'map({ipAddress, firewallProfile, firewallCommand, expiresAt})'

echo -e "\n${BOLD}[4/4] Consultando KPIs consolidados del SOC (/api/v1/metrics)...${RESET}"
curl -fsS "${API_URL}/api/v1/metrics" | jq .

echo -e "\n${GREEN}${BOLD}✔ Demostración finalizada con éxito.${RESET} Abre el SOC Dashboard en: ${CYAN}http://localhost:5173${RESET}"
