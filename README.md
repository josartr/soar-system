# Mini-SOAR Platform — Security Orchestration, Automation & Response

[![Mini-SOAR CI](https://github.com/josartr/soar-system/actions/workflows/ci.yml/badge.svg)](https://github.com/josartr/soar-system/actions/workflows/ci.yml)
![Java 21](https://img.shields.io/badge/Java-21-orange?logo=openjdk)
![Spring Boot 3](https://img.shields.io/badge/Spring%20Boot-3.4-6DB33F?logo=springboot)
![Python 3.12](https://img.shields.io/badge/Python-3.12-3776AB?logo=python)
![FastAPI](https://img.shields.io/badge/FastAPI-0.115-009688?logo=fastapi)
![PostgreSQL 16](https://img.shields.io/badge/PostgreSQL-16-4169E1?logo=postgresql)
![React + TypeScript](https://img.shields.io/badge/React-18%20%2B%20TS-61DAFB?logo=react)
![Docker Compose](https://img.shields.io/badge/Docker-Compose-2496ED?logo=docker)

Plataforma **Mini-SOAR modular** orientada a automatizar el ciclo de vida de incidentes de ciberseguridad en un SOC: **Ingesta → Enriquecimiento (Threat Intelligence) → Orquestación (Playbooks YAML) → Contención Automática → Auditoría y Dashboard**.

---

## Caso de Ingeniería (Problema vs. Solución)

- **Problema:** Los equipos SOC sufren de *alert fatigue* (fatiga de alertas) debido al volumen de eventos provenientes de SIEMs, Firewalls y EDRs (Wazuh, FortiGate, Suricata), lo que eleva el **MTTR** (Mean Time to Respond) y expone la infraestructura ante ataques automatizados como fuerza bruta SSH, escaneos activos o malware.
- **Solución:** Pipeline SOAR desacoplado basado en microservicios que valida y persiste alertas en PostgreSQL (Spring Boot 3), las enriquece con inteligencia de amenazas (AbuseIPDB / VirusTotal o modo `mock` local determinista), evalúa **playbooks declarativos en YAML** mapeados a **MITRE ATT&CK**, y ejecuta acciones de respuesta proporcionales en milisegundos.

---

## Arquitectura del Sistema

```mermaid
flowchart LR
    SIM["Alert Simulator / SIEM<br/>(Wazuh, FortiGate, Suricata, EDR)"] -->|POST /api/v1/alerts| API["ingest-api<br/>(Spring Boot 3 / Java 21)"]
    API -->|Persiste Incidente + AuditLog| DB[("PostgreSQL 16<br/>Flyway Migrations")]
    API -->|Async Webhook + X-API-Key| ENG["soar-engine<br/>(Python 3.12 / FastAPI)"]
    ENG -->|Consulta IP / Hash| TI["Threat Intelligence<br/>(AbuseIPDB / VirusTotal / Mock)"]
    ENG -->|Evalúa Reglas & Score| PB["Playbooks YAML<br/>(MITRE ATT&CK)"]
    PB -->|Score > 70| BLK["Contención Automática<br/>(Blacklist + FortiGate / iptables)"]
    PB -->|Score 30-70| NOTIF["Notificación & Ticket<br/>(Discord / Slack / SOC Queue)"]
    PB -->|Score < 30| FP["Marcar Falso Positivo<br/>(Reduce Alert Fatigue)"]
    ENG -->|PATCH Enrichment + X-API-Key| API
    UI["SOC Dashboard<br/>(React + Vite + Tailwind)"] -->|REST API| API
    UI -->|Playbooks API| ENG
```

---

## Estructura del Repositorio

```text
soar-system/
├── docker-compose.yml          # Orquesta PostgreSQL, Spring Boot, Python, React y Simulator
├── .env.example                # Plantilla de variables de entorno sin secretos
├── playbooks/                  # Reglas declarativas de decisión automatizada (YAML)
│   ├── brute_force_ssh.yaml    # MITRE T1110 - Fuerza bruta SSH
│   ├── suspicious_ip.yaml      # MITRE T1595 - Escaneo de puertos / IPS / WAF
│   └── malware_hash.yaml       # MITRE T1204 - Detección de hash malicioso / C2
├── ingest-api/                 # Microservicio Spring Boot 3 (Java 21, JPA, Flyway, OpenAPI)
├── soar-engine/                # Motor Python (FastAPI, Threat Intel, Playbook Engine, Responder)
├── simulator/                  # CLI Python que simula ataques reales multi-fuente
└── frontend/                   # Dashboard SOC en React + TypeScript + Tailwind CSS
```

---

## Cómo Probarlo en 2 Minutos (Zero-Config)

El proyecto incluye **`THREAT_INTEL_MODE=mock`** por defecto, por lo que **no necesitas API keys externas** para clonar y ejecutar la demostración completa.

### 1. Clonar y configurar variables de entorno
```bash
git clone https://github.com/josartr/soar-system.git
cd soar-system
cp .env.example .env
```

### 2. Levantar toda la plataforma con Docker Compose
```bash
docker compose up --build -d
```

### 3. Ejecutar el simulador de ataques (opcional por CLI o desde el Dashboard)
```bash
docker compose --profile simulator up --build simulator
```

### 4. Abrir los servicios
| Servicio | URL | Descripción |
| :--- | :--- | :--- |
| **SOC Dashboard (React)** | http://localhost:5173 | Panel en vivo con KPIs, simulador 1-clic, inspector de incidentes, blacklist y playbooks |
| **Swagger UI (Spring Boot)** | http://localhost:8080/swagger-ui.html | Documentación OpenAPI interactiva de la API de Ingesta |
| **SOAR Engine Docs (FastAPI)** | http://localhost:8000/docs | API del motor de orquestación y playbooks |

---

## Motor de Playbooks y Matriz de Decisión

Cada playbook en [`playbooks/`](playbooks/) define disparadores (`event_types`, `source_systems`), pesos de scoring (AbuseIPDB + VirusTotal + severidad base) y umbrales de respuesta:

| Rango de Risk Score | Estado Final | Acciones Automatizadas |
| :---: | :---: | :--- |
| **0 – 29** | `FALSE_POSITIVE` | Registra en auditoría y descarta escalamiento para reducir *alert fatigue* |
| **30 – 70** | `TRIAGED` | Envía notificación a Discord/Slack (o log estructurado) y crea ticket `SOC-Tier1` |
| **71 – 100** | `CONTAINED` | Bloquea la IP en PostgreSQL + genera regla `FortiGate` / `iptables`, notifica severidad `CRITICAL` y escala a `SOC-Tier2 / IR` |

---

## Modos de Threat Intelligence

Configura `THREAT_INTEL_MODE` en tu archivo `.env`:
- `mock` *(por defecto)*: Dataset local determinista con IPs maliciosas (nodos Tor, botnets, C2), IPs corporativas RFC1918 y hashes conocidos (EICAR, WannaCry).
- `live`: Consulta en tiempo real a las APIs de **AbuseIPDB v2** y **VirusTotal v3** (requiere `ABUSEIPDB_API_KEY` y `VIRUSTOTAL_API_KEY`).
- `hybrid`: Intenta consulta real y hace fallback automático al dataset local ante rate-limits o falta de conectividad.

---

## Endpoints Principales (REST API)

| Método | Endpoint | Servicio | Descripción |
| :--- | :--- | :--- | :--- |
| `POST` | `/api/v1/alerts` | `ingest-api` | Recibe alertas JSON (valida IP, severidad y campos requeridos) y dispara el motor SOAR |
| `GET` | `/api/v1/incidents` | `ingest-api` | Lista incidentes paginados con filtros (`status`, `severity`, `sourceIp`, `eventType`) |
| `GET` | `/api/v1/incidents/{id}` | `ingest-api` | Detalle completo con enriquecimiento JSON, acciones tomadas y línea de tiempo de auditoría |
| `PATCH` | `/api/v1/incidents/{id}/enrichment` | `ingest-api` | Callback interno protegido por `X-API-Key` para guardar resultados del motor SOAR |
| `PATCH` | `/api/v1/incidents/{id}/status` | `ingest-api` | Permite al analista cerrar, reabrir o marcar como falso positivo con registro de auditoría |
| `GET/POST/DELETE` | `/api/v1/blacklist` | `ingest-api` | Gestión de IPs contenidas y comandos de firewall generados |
| `GET` | `/api/v1/metrics` | `ingest-api` | KPIs del SOC (total incidentes, tasa de automatización, MTTR promedio en ms, top atacantes) |
| `GET` | `/api/v1/playbooks` | `soar-engine` | Devuelve los playbooks YAML cargados dinámicamente |

---

## Ejecución de Tests Automatizados

### Spring Boot (`ingest-api`) — JUnit 5 + MockMvc + Flyway + H2
```bash
cd ingest-api
mvn test
```

### Python (`soar-engine`) — Pytest + FastAPI TestClient
```bash
cd soar-engine
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
pytest -v
```

### Frontend (`frontend`) — TypeScript + Vite Build
```bash
cd frontend
npm install && npm run build
```

---

## Buenas Prácticas de Seguridad & DevOps Implementadas

- **Separación de responsabilidades:** Ingesta transaccional y auditoría en Java/Spring Boot; inteligencia de amenazas y automatización declarativa en Python/FastAPI.
- **Validación estricta de entradas:** Jakarta Validation (`@Valid`, regex IPv4/IPv6) y modelos Pydantic v2 para prevenir payloads malformados.
- **Autenticación servicio-a-servicio:** Comunicación interna protegida mediante cabecera `X-API-Key` configurable por entorno.
- **Migraciones versionadas:** Esquema PostgreSQL gestionado con **Flyway** (`V1__init_schema.sql`) y validación Hibernate (`ddl-auto: validate`).
- **Contenedores endurecidos:** Imágenes multi-stage livianas ejecutándose con usuarios no-root (`soar`) y `healthchecks` en Docker Compose.
- **Gestión segura de secretos:** Ninguna credencial hardcodeada; plantilla `.env.example` y `.gitignore` estricto.
