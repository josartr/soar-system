# Guía de Despliegue e Integración en Entorno Real (`integrations/`)

Mini-SOAR Platform está diseñado para conectarse sin modificar código con infraestructura de seguridad real mediante **Webhooks Nativos SIEM/IDS**, **Threat Intelligence Híbrido** y **Listas Dinámicas Externas (EDL)** para firewalls perimetrales.

---

## 1. Integración Real con Wazuh SIEM (`integrations/wazuh/`)

1. Copia [`custom-soar.py`](wazuh/custom-soar.py) en tu servidor **Wazuh Manager**:
   ```bash
   sudo cp integrations/wazuh/custom-soar.py /var/ossec/integrations/custom-soar
   sudo chown root:wazuh /var/ossec/integrations/custom-soar
   sudo chmod 750 /var/ossec/integrations/custom-soar
   ```
2. Añade el bloque XML de [`ossec-integration.xml`](wazuh/ossec-integration.xml) en `/var/ossec/etc/ossec.conf` apuntando a `http://<IP_SOAR>:8080/api/v1/webhooks/wazuh` y reinicia `wazuh-manager`.

---

## 2. Integración Real con Suricata IDS/IPS

Configura un *shipper* ligero (Vector, Filebeat o Fluent Bit) leyendo `/var/log/suricata/eve.json` (filtrado por `event_type == "alert"`) hacia:
- **Endpoint:** `POST http://<IP_SOAR>:8080/api/v1/webhooks/suricata`
- **Cabecera opcional:** `X-Ingest-Token: <SOAR_INGEST_TOKEN>`

---

## 3. Agente Ligero Linux SSH en Tiempo Real (`integrations/linux-agent/`)

Si deseas proteger un servidor Linux real (Ubuntu, Debian, RHEL, Rocky) sin desplegar un SIEM completo:
```bash
sudo python3 integrations/linux-agent/ssh_auth_agent.py \
  --api-url http://<IP_SOAR>:8080 \
  --threshold 5 --window 60
```

---

## 4. Contención Real en Firewalls Perimetrales (`EDL Threat Feed`)

El endpoint `GET http://<IP_SOAR>:8080/api/v1/blacklist/feed.txt` publica en tiempo real la lista plana (`text/plain`) de IPs contenidas activas (excluyendo automáticamente las IPs expiradas por TTL o protegidas por el guardián Anti-Self-DoS):

- **FortiGate (FortiOS):** *Security Fabric → External Connectors → Create New → IP Address Threat Feed* → URL: `http://<IP_SOAR>:8080/api/v1/blacklist/feed.txt` (Refresh: `1 min`). Úsalo como origen `deny` en tu política WAN.
- **Palo Alto (PAN-OS) / pfSense (`pfBlockerNG`):** Registra la misma URL como *External Dynamic List (IP)* / *IPv4 Custom List*.
- **Gateway Linux (`ipset` + `iptables`):** Ejecuta cada minuto vía `systemd.timer` o `cron` el script [`firewall/sync_ipset.sh`](firewall/sync_ipset.sh), que valida cada IPv4 y hace un `ipset swap` atómico en el kernel.

---

## 5. Activación de Threat Intelligence en Tiempo Real (AbuseIPDB + VirusTotal)

Por defecto `THREAT_INTEL_MODE=hybrid`. Basta con añadir tus claves gratuitas en `.env`:
```dotenv
THREAT_INTEL_MODE=hybrid
ABUSEIPDB_API_KEY=tu_api_key_abuseipdb
VIRUSTOTAL_API_KEY=tu_api_key_virustotal
DISCORD_WEBHOOK_URL=https://discord.com/api/webhooks/...
```
El motor consultará en vivo AbuseIPDB v2 y VirusTotal v3, guardará los resultados en su **caché TTL en memoria (`300s`)** para no agotar tu cuota ante ráfagas desde una misma IP, protegerá por **OPSEC** las IPs privadas RFC1918 sin enviarlas a internet, y hará *fallback* automático si se alcanza el límite de la API.
