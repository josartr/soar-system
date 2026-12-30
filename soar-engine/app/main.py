import hmac
import json
import logging
import time
from typing import Optional

import httpx
from fastapi import FastAPI, Header, HTTPException
from fastapi.middleware.cors import CORSMiddleware

from app.actions.responder import ResponseExecutor
from app.config import settings
from app.enrichment.threat_intel import ThreatIntelService
from app.engine.playbook_engine import PlaybookEngine
from app.schemas import OrchestrateRequest, OrchestrationResult

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s - %(message)s",
)
logger = logging.getLogger("soar-engine")

app = FastAPI(
    title="Mini-SOAR Orchestration Engine",
    description="Threat Intelligence Enrichment (AbuseIPDB/VirusTotal/Mock), YAML Playbook Evaluator, and Automated Responder.",
    version="1.0.0",
)

allowed_origins = [o.strip() for o in settings.cors_allowed_origins.split(",") if o.strip()]
app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins or ["http://localhost:5173"],
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Content-Type", "Accept", "X-API-Key"],
)

threat_intel_service = ThreatIntelService()
playbook_engine = PlaybookEngine(settings.playbooks_dir)
response_executor = ResponseExecutor()


def verify_internal_api_key(provided_key: Optional[str]) -> None:
    expected = settings.soar_internal_api_key
    if not provided_key or not expected or not hmac.compare_digest(provided_key, expected):
        raise HTTPException(status_code=401, detail="Invalid or missing X-API-Key")


@app.get("/health")
@app.get("/api/v1/engine/status")
async def health() -> dict:
    return {
        "status": "UP",
        "service": "soar-engine",
        "threat_intel_mode": threat_intel_service.mode,
        "live_keys_configured": {
            "abuseipdb": bool(settings.abuseipdb_api_key.strip()),
            "virustotal": bool(settings.virustotal_api_key.strip()),
        },
        "webhooks_configured": {
            "discord": bool(settings.discord_webhook_url.strip()),
            "slack": bool(settings.slack_webhook_url.strip()),
        },
        "cache_ttl_seconds": threat_intel_service.cache_ttl,
        "cache_entries": threat_intel_service.cache_size,
        "protected_ips": [p.strip() for p in settings.soar_protected_ips.split(",") if p.strip()],
        "playbooks_loaded": len(playbook_engine.playbooks),
    }


@app.get("/api/v1/playbooks")
async def list_playbooks() -> dict:
    return {
        "count": len(playbook_engine.playbooks),
        "playbooks": playbook_engine.list_playbooks(),
    }


@app.post("/api/v1/playbooks/reload")
async def reload_playbooks(
    x_api_key: Optional[str] = Header(default=None, alias="X-API-Key"),
) -> dict:
    verify_internal_api_key(x_api_key)
    playbook_engine.reload()
    return {"status": "reloaded", "count": len(playbook_engine.playbooks)}


@app.post("/api/v1/orchestrate", response_model=OrchestrationResult)
async def orchestrate(
    request: OrchestrateRequest,
    x_api_key: Optional[str] = Header(default=None, alias="X-API-Key"),
) -> OrchestrationResult:
    verify_internal_api_key(x_api_key)

    start = time.perf_counter()

    # 1. Threat Intelligence Enrichment
    intel = await threat_intel_service.enrich(request.source_ip, request.file_hash)

    # 2. Match Playbook & Evaluate Risk Score
    playbook = playbook_engine.match_playbook(request.event_type, request.source_system)
    if not playbook:
        raise HTTPException(status_code=500, detail="No active SOAR playbooks available")

    risk_score = playbook_engine.calculate_risk_score(playbook, request, intel)
    rule = playbook_engine.select_rule(playbook, risk_score)
    target_status = rule.get("target_status", "TRIAGED")
    mitre = playbook.get("mitre_attack", {})
    mitre_technique = f"{mitre.get('technique_id', 'N/A')} - {mitre.get('technique_name', 'Unknown')}"

    # 3. Execute Automated Response Actions
    actions_taken = await response_executor.execute_actions(
        actions=rule.get("actions", []),
        request=request,
        intel=intel,
        risk_score=risk_score,
        playbook_name=playbook.get("name", "Unknown Playbook"),
    )

    elapsed_ms = max(1, int((time.perf_counter() - start) * 1000))

    result = OrchestrationResult(
        incident_id=request.incident_id,
        risk_score=risk_score,
        target_status=target_status,
        playbook_id=playbook.get("id", "unknown"),
        playbook_name=playbook.get("name", "Unknown Playbook"),
        matched_rule=rule.get("name", "Unnamed Rule"),
        mitre_technique=mitre_technique,
        enrichment=intel,
        actions_taken=actions_taken,
        processing_time_ms=elapsed_ms,
    )

    # 4. Callback to Spring Boot Ingest API to persist enrichment & status
    await _callback_ingest_api(result)

    logger.info(
        "Orchestrated incident=%s ip=%s score=%d status=%s playbook=%s time=%dms",
        request.incident_id,
        request.source_ip,
        risk_score,
        target_status,
        result.playbook_id,
        elapsed_ms,
    )
    return result


async def _callback_ingest_api(result: OrchestrationResult) -> None:
    payload = {
        "riskScore": result.risk_score,
        "status": result.target_status,
        "playbookId": result.playbook_id,
        "playbookName": result.playbook_name,
        "matchedRule": result.matched_rule,
        "mitreTechnique": result.mitre_technique,
        "enrichmentJson": json.dumps(result.enrichment.model_dump()),
        "actionsTakenJson": json.dumps([a.model_dump() for a in result.actions_taken]),
        "processingTimeMs": result.processing_time_ms,
        "summaryNote": (
            f"Playbook '{result.playbook_name}' matched '{result.matched_rule}' "
            f"(risk_score={result.risk_score}, actions={len(result.actions_taken)}) -> {result.target_status}"
        ),
    }

    try:
        async with httpx.AsyncClient(timeout=6.0) as client:
            resp = await client.patch(
                f"{settings.ingest_api_url}/api/v1/incidents/{result.incident_id}/enrichment",
                headers={"X-API-Key": settings.soar_internal_api_key},
                json=payload,
            )
            if resp.status_code >= 300:
                logger.warning("Ingest API callback returned %d: %s", resp.status_code, resp.text)
    except Exception as exc:
        logger.warning("Failed to callback ingest-api for incident %s: %s", result.incident_id, exc)
