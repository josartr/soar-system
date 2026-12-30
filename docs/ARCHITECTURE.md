# Arquitectura del Sistema — Mini-SOAR Platform

Este documento detalla el diseño arquitectónico, el flujo transaccional de datos, el modelo relacional y las decisiones de ingeniería (ADRs) detrás de **Mini-SOAR Platform**.

---

## 1. Visión de Contenedores y Segmentación de Red (Modelo C4 - Nivel 2)

El sistema aplica el patrón de **microservicios desacoplados con aislamiento de red en dos capas** (`soar-edge-net` y `soar-data-net`) para garantizar que ni el cliente web ni el motor externo de enriquecimiento tengan conectividad directa con el motor de base de datos PostgreSQL.

```mermaid
flowchart TB
    subgraph Client["Capa Cliente / Analista SOC"]
        Browser["Navegador Web<br/>(Analista SOC)"]
        SIEM["Fuentes de Telemetría / Simulador<br/>(Wazuh, FortiGate, Suricata, EDR)"]
    end

    subgraph EdgeNet["Red Docker: soar-edge-net (Capa de Aplicación y Orquestación)"]
        Nginx["soar-frontend<br/>(React 18 + TS + Nginx Unprivileged :8080)<br/>Reverse Proxy & Security Headers"]
        Ingest["soar-ingest-api<br/>(Java 21 / Spring Boot 3.4 :8080)<br/>Validación, Persistencia, Auditoría & Métricas"]
        Engine["soar-engine<br/>(Python 3.12 / FastAPI :8000)<br/>Threat Intel, Motor YAML & Respuesta"]
    end

    subgraph DataNet["Red Docker: soar-data-net (Capa de Persistencia Aislada)"]
        PG[("soar-postgres<br/>(PostgreSQL 16 + Flyway)<br/>Bind local 127.0.0.1:5432")]
    end

    subgraph External["APIs Externas Opcionales (Modo Live / Hybrid)"]
        TI["AbuseIPDB v2 & VirusTotal v3"]
        WH["Webhooks SOC (Discord / Slack)"]
    end

    Browser -->|HTTP :5173| Nginx
    Nginx -->|Proxy /api/*| Ingest
    Nginx -->|Proxy /api/v1/playbooks| Engine
    SIEM -->|POST /api/v1/alerts| Ingest
    Ingest -->|JDBC Transaccional| PG
    Ingest -->|Async Dispatch + X-API-Key| Engine
    Engine -->|PATCH /enrichment + X-API-Key| Ingest
    Engine -->|POST /blacklist + X-API-Key| Ingest
    Engine -.->|HTTPS| TI
    Engine -.->|HTTPS| WH
```

---

## 2. Flujo de Secuencia End-to-End de un Incidente

El pipeline desacopla la **ingesta síncrona** (baja latencia y garantía de persistencia inmediata) de la **orquestación asíncrona** (consultas de Threat Intelligence y evaluación de playbooks):

```mermaid
sequenceDiagram
    autonumber
    actor Fuente as SIEM / Simulador
    participant API as ingest-api (Spring Boot)
    participant DB as PostgreSQL 16
    participant Pool as Bounded ThreadPool
    participant SOAR as soar-engine (FastAPI)
    participant TI as ThreatIntel (Mock/Live)

    Fuente->>API: POST /api/v1/alerts (JSON)
    API->>API: Valida IPv4/IPv6 offline (@ValidIpAddress) y SHA-256 hex
    API->>DB: INSERT incident (status=OPEN) + audit_log (ALERT_INGESTED)
    API->>Pool: dispatchIncidentAsync(incident)
    API-->>Fuente: HTTP 201 Created (Incident UUID)

    Pool->>SOAR: POST /api/v1/orchestrate (Header: X-API-Key)
    SOAR->>SOAR: hmac.compare_digest(X-API-Key) + Pydantic Validation
    SOAR->>TI: enrich(source_ip, file_hash)
    TI-->>SOAR: ThreatIntelReport (AbuseIPDB + VirusTotal + Tor)
    SOAR->>SOAR: Evalúa Playbook YAML (MITRE ATT&CK) y calcula Risk Score (0-100)

    alt Risk Score > 70 (Contención Automática)
        SOAR->>SOAR: Verifica Guardián Anti-Self-DoS (Loopback / SOAR_PROTECTED_IPS)
        alt IP Externa No Protegida
            SOAR->>API: POST /api/v1/blacklist (Header: X-API-Key)
            API->>DB: UPSERT blocked_ips (TTL) + audit_log (IP_BLOCKED)
        else IP Crítica Protegida (ej. 8.8.8.8 / 127.0.0.1)
            SOAR->>SOAR: Marca acción block_ip = skipped_protected
        end
    end

    SOAR->>API: PATCH /api/v1/incidents/{id}/enrichment (Header: X-API-Key)
    API->>API: MessageDigest.isEqual(X-API-Key)
    API->>DB: UPDATE incident (status, risk_score, enrichment) + audit_log (PLAYBOOK_EXECUTED)
```

---

## 3. Modelo Entidad-Relación (PostgreSQL + Flyway)

El esquema relacional está controlado mediante migraciones versionadas con **Flyway** (`V1__init_schema.sql`) y verificado estrictamente al arranque por Hibernate (`ddl-auto: validate`).

```mermaid
erDiagram
    INCIDENTS ||--o{ AUDIT_LOGS : "registra trazabilidad"
    INCIDENTS ||--o| BLOCKED_IPS : "origina bloqueo"

    INCIDENTS {
        uuid id PK
        varchar source_system
        varchar event_type
        varchar source_ip
        varchar target_host
        varchar file_hash
        varchar severity "LOW | MEDIUM | HIGH | CRITICAL"
        varchar status "OPEN | TRIAGED | CONTAINED | FALSE_POSITIVE | CLOSED"
        int risk_score "0..100"
        varchar playbook_id
        varchar playbook_name
        varchar matched_rule
        varchar mitre_technique
        text raw_log
        text enrichment_json
        text actions_taken_json
        bigint processing_time_ms
        timestamptz created_at
        timestamptz updated_at
    }

    BLOCKED_IPS {
        uuid id PK
        varchar ip_address UK
        varchar reason
        varchar firewall_profile
        varchar firewall_command
        uuid incident_id FK
        boolean active
        timestamptz blocked_at
        timestamptz expires_at
    }

    AUDIT_LOGS {
        uuid id PK
        uuid incident_id FK
        varchar actor
        varchar action
        text details
        timestamptz created_at
    }
```

---

## 4. Decisiones de Arquitectura (ADRs)

### ADR-01: Arquitectura Políglota (Spring Boot 3 + Python FastAPI)
- **Contexto:** Un sistema SOAR combina dos cargas de trabajo distintas: (1) ingesta transaccional confiable, auditoría inmutable y consultas paginadas de estado; y (2) integración ágil con APIs de inteligencia de amenazas y evaluación dinámica de reglas declarativas en YAML.
- **Decisión:** Utilizar **Java 21 + Spring Boot 3.4** (`ingest-api`) como núcleo transaccional (Spring Data JPA, Flyway, Bean Validation) y **Python 3.12 + FastAPI** (`soar-engine`) como motor asíncrono de enriquecimiento y ejecución de playbooks.
- **Consecuencia:** Separación limpia de responsabilidades y demostración práctica de interoperabilidad segura servicio-a-servicio mediante REST y esquemas tipados.

### ADR-02: Despacho Asíncrono Acotado y Tolerancia a Fallos por Reintentos
- **Contexto:** Si el motor SOAR o una API externa de Threat Intel tarda varios segundos o se reinicia, el webhook de ingesta no debe bloquear al SIEM emisor ni agotar los hilos del servidor JVM.
- **Decisión:** Persistir inmediatamente el incidente en estado `OPEN` dentro de una transacción ACID, despachar la orquestación en un `ThreadPoolTaskExecutor` acotado (`core=4, max=16, queue=250`) con timeouts HTTP explícitos (`3s` conexión / `8s` lectura), y ejecutar un `@Scheduled` de recuperación que reintenta incidentes `OPEN` pendientes, además de expirar automáticamente reglas de `blocked_ips` cuyo `expires_at` haya vencido.

### ADR-03: Threat Intelligence Determinista (`mock` / `hybrid` / `live`)
- **Contexto:** Las APIs reales (AbuseIPDB, VirusTotal) requieren claves privadas y poseen límites estrictos de cuota que dificultan la evaluación reproducible en CI/CD o presentaciones académicas.
- **Decisión:** Implementar un adaptador con tres modos configurables por entorno (`THREAT_INTEL_MODE`). El modo `mock` ofrece respuestas deterministas realistas (nodos Tor, botnets, servidores C2, hashes WannaCry/EICAR y redes internas RFC1918), mientras que `hybrid` consulta las APIs reales con *fallback* transparente ante errores de red o *rate-limiting*.

### ADR-04: Nginx Unprivileged como Pasarela de Borde (Reverse Proxy)
- **Contexto:** Exponer múltiples orígenes y puertos al navegador introduce fricción de CORS y acopla el frontend a URLs locales rígidas.
- **Decisión:** Configurar el contenedor `frontend` sobre `nginxinc/nginx-unprivileged` para servir el SPA en React e interceptar `/api/*` enrutando internamente hacia `ingest-api` y `soar-engine` a través de `soar-edge-net`, añadiendo cabeceras de seguridad HTTP (`X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Permissions-Policy`).

---

## 5. Limitaciones Conocidas y Evolución Futura (Roadmap)

Como proyecto académico de ingeniería orientado a portafolio, se documentan de forma transparente las simplificaciones adoptadas y su evolución natural hacia un entorno SOC productivo de gran escala:

1. **Cola de Mensajes Persistente:** Sustituir el despacho HTTP asíncrono + reintento programado por un broker dedicado (**RabbitMQ** o **Apache Kafka**) con *Dead-Letter Queues (DLQ)* para absorber ráfagas superiores a 10,000 eventos por segundo.
2. **Autenticación de Analistas (OIDC / RBAC):** Actualmente las acciones de interfaz de usuario del analista operan en modo laboratorio sin login para facilitar demostraciones en 1 clic, mientras que los callbacks entre microservicios exigen `X-API-Key`. El siguiente paso natural es integrar **Spring Security + JWT/OIDC** con roles (`SOC_ANALYST_T1`, `SOC_RESPONDER_T2`, `SOC_ADMIN`).
3. **Conectores Activos de Contención:** Las reglas `FortiGate` e `iptables` se generan, auditan y almacenan con TTL en PostgreSQL y logs estructurados; en un laboratorio de red virtualizado (GNS3 / EVE-NG) pueden conectarse directamente a la REST API de FortiOS o un agente `nftables` mediante SSH/mTLS.
