# Esquema de Seguridad y Modelo de Amenazas — Mini-SOAR Platform

Al tratarse de una plataforma de automatización de ciberseguridad (**SOAR**), el propio sistema es un activo crítico: una vulnerabilidad en el motor de respuesta podría ser explotada por un atacante para provocar una autodenegación de servicio (**Self-DoS**), inyectar rutas (**SSRF**) o manipular registros de auditoría.

Este documento resume el **Modelo de Amenazas (STRIDE)** y los controles **OWASP API Security Top 10** implementados en el código.

---

## 1. Matriz de Amenazas STRIDE y Controles Implementados

| Categoría STRIDE | Vector de Ataque en un SOAR | Control de Ingeniería Implementado | Ubicación en Código |
| :--- | :--- | :--- | :--- |
| **S — Spoofing** (Suplantación) | Un actor externo invoca los endpoints internos de enriquecimiento, recarga de playbooks o bloqueo de IPs haciéndose pasar por `soar-engine`. | Autenticación servicio-a-servicio mediante cabecera `X-API-Key` verificada en **tiempo constante** (`MessageDigest.isEqual` en Java y `hmac.compare_digest` en Python) para prevenir ataques laterales de temporización (*timing attacks*). | `ingest-api/.../ApiKeyValidator.java`<br/>`soar-engine/app/main.py` |
| **T — Tampering** (Manipulación / Log Forging) | Inyección de saltos de línea (`CRLF: \r\n`) en logs crudos o motivos de bloqueo para falsificar entradas en archivos de auditoría, o alteración de playbooks en contenedor. | Sanitización de caracteres de control (`\r`, `\n`, `\0`) antes de persistir auditoría/reglas, volumen `./playbooks` montado en modo **solo lectura (`:ro`)** y carga YAML segura mediante `yaml.safe_load()`. | `BlacklistService.java`<br/>`IncidentService.java`<br/>`playbook_engine.py`<br/>`docker-compose.yml` |
| **R — Repudiation** (Repudio) | Cambio manual de estado de un incidente o liberación de una IP bloqueada sin trazabilidad forense. | Tabla relacional `audit_logs` con marcas de tiempo UTC (`TIMESTAMPTZ`) que registra cada transición automática (`ALERT_INGESTED`, `PLAYBOOK_EXECUTED`, `IP_BLOCKED`, `IP_BLOCK_EXPIRED`) y manual (`STATUS_UPDATED`, `IP_UNBLOCKED`, `REPROCESS_TRIGGERED`). | `V1__init_schema.sql`<br/>`AuditLog.java` |
| **I — Information Disclosure** (Fuga de Información) | Exposición pública de detalles internos de infraestructura en Spring Actuator, cabeceras de versión de servidor web o acceso directo al puerto de PostgreSQL. | `management.endpoint.health.show-details: never`, `server_tokens off` en Nginx, puerto PostgreSQL restringido a `127.0.0.1` y aislamiento en red privada `soar-data-net`. | `application.yml`<br/>`frontend/nginx.conf`<br/>`docker-compose.yml` |
| **D — Denial of Service** (Self-DoS y Agotamiento de Hilos) | 1) **IP Spoofing**: el atacante falsifica como IP origen un servidor DNS (`8.8.8.8`), gateway o `127.0.0.1` junto a un payload crítico para engañar al SOAR y que bloquee infraestructura propia.<br/>2) Ráfaga masiva de alertas que agote hilos asíncronos. | 1) **Guardián Anti-Self-DoS**: doble barrera en `responder.py` y `BlacklistService.java` que impide bloquear rangos loopback, multicast, link-local e IPs protegidas (`SOAR_PROTECTED_IPS`).<br/>2) `ThreadPoolTaskExecutor` acotado (`max=16, queue=250`) y timeouts HTTP estrictos (`3s`/`8s`). | `responder.py`<br/>`BlacklistService.java`<br/>`WebConfig.java` |
| **E — Elevation of Privilege** (Escalada de Privilegios) | Ejecución de contenedores como `root` o inyección de rutas (SSRF / Path Traversal) en el campo `fileHash` al consultar VirusTotal (`/files/{hash}`). | 1) **100% contenedores non-root** (`soar` UID 1000 y `nginx-unprivileged`) con `no-new-privileges:true`.<br/>2) Validación estricta offline de IPv4/IPv6 (`@ValidIpAddress` / `ipaddress`) y regex hexadecimal estricto `^[a-fA-F0-9]{32,128}$` en `fileHash`. | `IpAddressValidator.java`<br/>`schemas.py`<br/>`threat_intel.py`<br/>`Dockerfile`s |

---

## 2. Validación Defensiva de Entradas (Defense-in-Depth)

La validación se aplica en ambas fronteras de microservicios (nunca se asume confianza implícita):

1. **Validación Offline de Direcciones IPv4 e IPv6:**
   - En `IpAddressValidator.java`, las direcciones IPv4 se validan por octetos exactos (`0–255`) y las direcciones IPv6 se verifican exigiendo exclusivamente caracteres hexadecimales/dos puntos antes de invocar `InetAddress.getByName()`, evitando consultas DNS salientes (prevención de *DNS-based SSRF / latency DoS*) y rechazando cadenas malformadas como `":::::::"`.
2. **Prevención de SSRF / Path Traversal en Threat Intelligence:**
   - Tanto `AlertIngestRequest.java` como `OrchestrateRequest` (`schemas.py`) y `ThreatIntelService._live_enrich` exigen que `file_hash` sea estrictamente hexadecimal de 32 a 128 caracteres, bloqueando intentos como `../ip_addresses/127.0.0.1`.
3. **Expiración Automática de Reglas de Contención (TTL):**
   - Los bloqueos generados por playbooks son proporcionales y temporales (`24h`, `48h`, `72h`). Una tarea programada en `BlacklistService.expireOutdatedBlocks()` libera automáticamente las IPs vencidas y audita el evento `IP_BLOCK_EXPIRED`.

---

## 3. Buenas Prácticas de Secretos y Configuración

- Ninguna clave privada ni credencial real reside en el historial de Git.
- El archivo `.env` está excluido en `.gitignore`; se distribuye únicamente `.env.example` con valores de desarrollo local.
- Para despliegues fuera de entorno local se debe rotar `POSTGRES_PASSWORD` y `SOAR_INTERNAL_API_KEY` (mínimo 32 bytes aleatorios criptográficos: `openssl rand -hex 32`).
