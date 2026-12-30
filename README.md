# Mini-SOAR Platform — Security Orchestration, Automation & Response

[![Mini-SOAR CI](https://github.com/josartr/soar-system/actions/workflows/ci.yml/badge.svg)](https://github.com/josartr/soar-system/actions/workflows/ci.yml)
![Java 21](https://img.shields.io/badge/Java-21-orange?logo=openjdk)
![Spring Boot 3.4](https://img.shields.io/badge/Spring%20Boot-3.4-6DB33F?logo=springboot)
![Python 3.12](https://img.shields.io/badge/Python-3.12-3776AB?logo=python)
![FastAPI](https://img.shields.io/badge/FastAPI-0.115-009688?logo=fastapi)
![PostgreSQL 16](https://img.shields.io/badge/PostgreSQL-16-4169E1?logo=postgresql)
![React + TypeScript](https://img.shields.io/badge/React-18%20%2B%20TS-61DAFB?logo=react)
![Docker Compose](https://img.shields.io/badge/Docker-Hardened-2496ED?logo=docker)

Plataforma **Mini-SOAR distribuida** desarrollada como proyecto de ingeniería de software y ciberseguridad (nivel 3.er año de Ingeniería en Informática). Automatiza el ciclo completo de respuesta ante incidentes en un **SOC (Security Operations Center)**:

> **Ingesta Transaccional → Enriquecimiento (Threat Intelligence) → Evaluación de Playbooks YAML (MITRE ATT&CK) → Contención Proporcional con Guardrails Anti-Self-DoS → Auditoría Forense y Dashboard en Tiempo Real.**

Documentación técnica complementaria:
- [**Guía de Despliegue e Integración en Entorno Real (`integrations/README.md`)**](integrations/README.md) *(Wazuh Manager, Suricata EVE, Agente Linux SSH y Firewalls FortiGate / `ipset` vía EDL)*
- [**Arquitectura Detallada, Diagramas C4/Secuencia/ER y ADRs (`docs/ARCHITECTURE.md`)**](docs/ARCHITECTURE.md)
- [**Modelo de Amenazas STRIDE y Esquema de Seguridad (`SECURITY.md`)**](SECURITY.md)

---

## Motivación y Problema de Ingeniería

En un centro de operaciones de seguridad (SOC), miles de alertas diarias provenientes de SIEMs, IPS/Firewalls y EDRs (**Wazuh, FortiGate, Suricata**) generan *alert fatigue* (fatiga de alertas) y elevan el **MTTR** (*Mean Time to Respond*). Al mismo tiempo, automatizar bloqueos a ciegas introduce riesgos críticos como el **Self-DoS por IP Spoofing** (bloquear por error un servidor DNS o gateway propio).

**Mini-SOAR Platform** resuelve este problema combinando:
1. **Persistencia transaccional ACID e historial de auditoría inmutable** en Java 21 / Spring Boot 3 + PostgreSQL 16 (migrado con Flyway).
2. **Motor asíncrono de inteligencia de amenazas y playbooks declarativos YAML** en Python 3.12 / FastAPI, mapeados a tácticas y técnicas de **MITRE ATT&CK**.
3. **Defensa en profundidad en el propio SOAR**: validación estricta offline IPv4/IPv6 y hashes hexadecimales (anti-SSRF), autenticación servicio-a-servicio en tiempo constante, guardián **Anti-Self-DoS** para IPs protegidas, expiración automática (TTL) de reglas de firewall y redes Docker segmentadas.

---

## Arquitectura del Sistema

```mermaid
flowchart LR
    SIM["SIEM / Simulador<br/>(Wazuh, FortiGate, Suricata, EDR)"] -->|POST /api/v1/alerts| API["ingest-api<br/>(Spring Boot 3 / Java 21)"]
    UI["SOC Command Center<br/>(React + Nginx Unprivileged)"] -->|Reverse Proxy /api/*| API
    UI -->|Proxy /api/v1/playbooks| ENG["soar-engine<br/>(Python 3.12 / FastAPI)"]

    subgraph DataNet["Red Aislada: soar-data-net"]
        DB[("PostgreSQL 16<br/>Flyway V1 Schema")]
    end

    API -->|JPA / ACID| DB
    API -->|Bounded Async + X-API-Key| ENG
    ENG -->|IP & Hash Lookup| TI["Threat Intelligence<br/>(Mock Determinista / AbuseIPDB / VirusTotal)"]
    ENG -->|Scoring 0-100| PB["Playbooks YAML<br/>(MITRE T1110, T1595, T1204)"]
    PB -->|Score > 70 + Anti-Self-DoS Guard| BLK["Contención Perimetral con TTL<br/>(Blacklist + FortiGate / iptables)"]
    PB -->|Score 30-70| NOTIF["Triage & Notificación<br/>(Ticket SOC-Tier1 + Webhook)"]
    PB -->|Score < 30| FP["Descarte Falso Positivo<br/>(Reduce Alert Fatigue)"]
    ENG -->|PATCH Enrichment + X-API-Key| API
```

---

## Competencias de Ingeniería Aplicadas

| Área | Implementación Concreta en el Proyecto |
| :--- | :--- |
| **Arquitectura & Sistemas Distribuidos** | Microservicios políglotas desacoplados (`ingest-api` + `soar-engine`), `ThreadPoolTaskExecutor` acotado, timeouts de red, scheduler `@Scheduled` de reintentos ante fallos transitorios y pasarela Nginx sin privilegios. |
| **Ciberseguridad (AppSec & Blue Team)** | Playbooks mapeados a **MITRE ATT&CK**, **Guardián Anti-Self-DoS** ante IP spoofing, prevención de **SSRF / Path Traversal** y **CRLF Log Forging**, comparación criptográfica en tiempo constante (`MessageDigest.isEqual` / `hmac.compare_digest`). |
| **Bases de Datos & Persistencia** | Modelo relacional normalizado en **PostgreSQL 16** (`incidents`, `blocked_ips`, `audit_logs`), índices de consulta SOC, migraciones versionadas con **Flyway** y expiración automática de bloqueos por TTL. |
| **Calidad de Software, DevSecOps & CI** | Contenedores multi-stage **100% non-root** con `no-new-privileges:true`, redes Docker segmentadas (`soar-edge-net` / `soar-data-net`), pipeline GitHub Actions con tests de integración JUnit 5 (MockMvc + H2), Pytest y build tipado en TypeScript. |

---

## Inicio Rápido en 2 Minutos (Zero-Config)

El sistema incluye `THREAT_INTEL_MODE=mock` por defecto (con un dataset determinista de nodos Tor, botnets, C2, hashes WannaCry/EICAR e IPs internas RFC1918), por lo que **funciona al 100% sin necesidad de claves de API externas**.

### 1. Configurar entorno y levantar contenedores
```bash
git clone https://github.com/josartr/soar-system.git
cd soar-system
cp .env.example .env
docker compose up --build -d
```

### 2. Ejecutar la demostración práctica automatizada
Puedes disparar los 5 escenarios desde la interfaz web con el botón **"Run Full SOC Demo Wave"** o mediante el script interactivo de terminal:
```bash
./scripts/demo.sh
```
*(También disponible como contenedor efímero: `docker compose --profile simulator up --build simulator`)*

### 3. Accesos a la plataforma
| Servicio | URL Local | Rol en la Demostración |
| :--- | :--- | :--- |
| **SOC Command Center (React + Nginx)** | `http://localhost:5173` | Dashboard interactivo con simulador 1-clic, constructor de alertas custom, KPIs, blacklist y línea de tiempo forense |
| **Ingest API — OpenAPI / Swagger UI** | `http://localhost:8080/swagger-ui.html` | Documentación interactiva de endpoints REST transaccionales |
| **SOAR Engine — FastAPI Docs** | `http://localhost:8000/docs` | Inspección del motor de orquestación y playbooks YAML cargados |

---

## Guion de Demostración Práctica (Defensa / Entrevista Técnica — 5 Minutos)

1. **Reducción de Ruido (*Alert Fatigue*):** En el Dashboard (`http://localhost:5173`), pulsa **`+ Internal SSH Mistype`**. Observa cómo una IP interna `10.0.12.40` recibe un Risk Score `< 30` y pasa automáticamente a `FALSE_POSITIVE` en milisegundos sin saturar a los analistas.
2. **Triage Automatizado de Riesgo Medio:** Pulsa **`+ FortiGate Port Scan`** (`91.240.118.172`). El playbook **MITRE T1595** calcula un score intermedio (`30–70`), clasifica el incidente como `TRIAGED`, emite notificación y genera un ticket `SOC-Tier1`.
3. **Contención Perimetral Crítica (Tor / Ransomware):** Pulsa **`+ SSH Brute Force (Tor)`** (`185.220.101.45`) y **`+ EDR WannaCry Hash`**. El score supera `70/100`: el estado cambia a `CONTAINED` y en la pestaña **Containment Blacklist** aparecen las reglas exactas de `FortiGate` / `iptables` con su TTL de expiración.
4. **Prueba del Guardián Anti-Self-DoS:** Pulsa **`+ Anti-Self-DoS Guard (Spoofed 8.8.8.8)`**. Un atacante falsifica la IP del DNS `8.8.8.8` junto a un hash malicioso para provocar un autobloqueo. Haz clic en el incidente: verás que el incidente se escala (`CONTAINED`, score `89/100`), **pero la acción `block_ip` aparece como `SKIPPED_PROTECTED`**, protegiendo la continuidad operativa de la red.
5. **Auditoría y Respuesta Humana (*Human-in-the-Loop*):** Abre cualquier incidente para mostrar el **Immutable Audit Timeline**, libera una IP desde la Blacklist (`Unblock`) o cierra el incidente (`Mark Closed`) y verifica cómo cada acción humana queda registrada.

---

## Matriz de Decisión de Playbooks YAML

Los playbooks declarativos en [`playbooks/`](playbooks/) (`brute_force_ssh.yaml`, `suspicious_ip.yaml`, `malware_hash.yaml`) se montan en solo lectura y evalúan pesos configurables entre AbuseIPDB, VirusTotal, nodos Tor y severidad base:

| Risk Score | Estado Final | Respuesta Automatizada |
| :---: | :---: | :--- |
| **0 – 29** | `FALSE_POSITIVE` | Registro en auditoría y cierre automático sin escalamiento |
| **30 – 70** | `TRIAGED` | Notificación a canal SOC (Discord/Slack/Log) + Ticket `SOC-Tier1` |
| **71 – 100** | `CONTAINED` | Verificación **Anti-Self-DoS** → Bloqueo en Blacklist con TTL + regla `FortiGate`/`iptables` + Alerta `CRITICAL` + Ticket `SOC-Tier2 / IR` |

---

## Endpoints Principales (REST API)

| Método | Endpoint | Servicio | Seguridad | Descripción |
| :--- | :--- | :--- | :---: | :--- |
| `POST` | `/api/v1/alerts` | `ingest-api` | Validación Bean | Ingesta normalizada JSON (valida IPv4/IPv6 offline y hash hex) |
| `POST` | `/api/v1/webhooks/wazuh` | `ingest-api` | `X-Ingest-Token` opc. | Receptor nativo de alertas **Wazuh Manager** (`ossec.conf` Integrator) |
| `POST` | `/api/v1/webhooks/suricata` | `ingest-api` | `X-Ingest-Token` opc. | Receptor nativo de eventos **Suricata EVE JSON** |
| `GET` | `/api/v1/incidents` | `ingest-api` | Público UI | Listado paginado con filtros por `status`, `severity`, `sourceIp` y `eventType` |
| `GET` | `/api/v1/incidents/{id}` | `ingest-api` | Público UI | Detalle enriquecido, acciones ejecutadas y línea de tiempo de auditoría |
| `PATCH` | `/api/v1/incidents/{id}/enrichment` | `ingest-api` | `X-API-Key` | Callback interno en tiempo constante desde `soar-engine` |
| `POST` | `/api/v1/incidents/{id}/reprocess` | `ingest-api` | Público UI | Re-evalúa un incidente contra los playbooks activos |
| `PATCH` | `/api/v1/incidents/{id}/status` | `ingest-api` | Público UI | Override manual del analista SOC con nota forense en `audit_logs` |
| `GET` | `/api/v1/blacklist` | `ingest-api` | Público UI | Lista de IPs bloqueadas, comandos de firewall y expiración TTL |
| `GET` | `/api/v1/blacklist/feed.txt` | `ingest-api` | Público EDL | **External Dynamic List (`text/plain`)** para FortiGate, Palo Alto, pfSense e `ipset` |
| `POST` | `/api/v1/blacklist` | `ingest-api` | `X-API-Key` | Registra bloqueo perimetral validando guardián Anti-Self-DoS |
| `DELETE` | `/api/v1/blacklist/{id}` | `ingest-api` | Público UI | Desbloqueo manual de IP con registro en auditoría |
| `GET` | `/api/v1/metrics` | `ingest-api` | Público UI | KPIs del SOC (MTTR en ms, tasa de automatización, top atacantes) |
| `GET` | `/api/v1/playbooks` | `soar-engine` | Público UI | Estructura y reglas de los playbooks YAML cargados |
| `GET` | `/api/v1/engine/status` | `soar-engine` | Público UI | Estado del modo `hybrid`, caché TTL, protección OPSEC e IPs protegidas |
| `POST` | `/api/v1/playbooks/reload` | `soar-engine` | `X-API-Key` | Recarga en caliente de archivos YAML sin reiniciar el motor |

---

## Ejecución Local de Pruebas Automatizadas

```bash
# 1. Spring Boot Ingest API (JUnit 5 + MockMvc + Flyway + H2)
cd ingest-api && mvn test

# 2. Python SOAR Engine (Pytest + FastAPI TestClient)
cd soar-engine && pytest -v

# 3. React SOC Dashboard (TypeScript Typecheck + Vite Production Build)
cd frontend && npm ci && npm run build
```

---

## Estructura del Repositorio

```text
soar-system/
├── docker-compose.yml          # Orquestación con redes segmentadas (edge-net / data-net)
├── .env.example                # Plantilla de configuración Zero-Config
├── docs/
│   └── ARCHITECTURE.md         # Diagramas C4, Secuencia, ER, ADRs y Roadmap
├── SECURITY.md                 # Modelo de amenazas STRIDE y controles OWASP API
├── scripts/
│   └── demo.sh                 # Demostración práctica automatizada por terminal
├── playbooks/                  # Reglas declarativas YAML mapeadas a MITRE ATT&CK
│   ├── brute_force_ssh.yaml
│   ├── suspicious_ip.yaml
│   └── malware_hash.yaml
├── ingest-api/                 # Microservicio Java 21 / Spring Boot 3.4 / Flyway
├── soar-engine/                # Motor Python 3.12 / FastAPI / Threat Intel & Responder
├── simulator/                  # Simulador CLI multi-escenario (usuario non-root)
└── frontend/                   # SOC Command Center (React 18 + TS + Tailwind + Nginx Proxy)
```
