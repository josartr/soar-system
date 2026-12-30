from pathlib import Path
import pytest
from fastapi.testclient import TestClient

from app.config import settings
from app.enrichment.threat_intel import ThreatIntelService
from app.engine.playbook_engine import PlaybookEngine
from app.main import app
from app.schemas import OrchestrateRequest

PLAYBOOKS_PATH = str(Path(__file__).resolve().parents[2] / "playbooks")


@pytest.mark.asyncio
async def test_mock_and_hybrid_threat_intel_with_ttl_cache():
    service = ThreatIntelService(mode="hybrid", cache_ttl_seconds=120)

    first = await service.enrich("185.220.101.45")
    assert first.abuseipdb_confidence >= 90
    assert first.is_tor is True
    assert first.cached is False

    second = await service.enrich("185.220.101.45")
    assert second.cached is True
    assert service.cache_size >= 1

    internal = await service.enrich("192.168.10.25")
    assert internal.abuseipdb_confidence <= 10
    assert internal.country_code == "LOCAL"
    assert internal.mode == "opsec-internal"


@pytest.mark.asyncio
async def test_playbook_engine_scoring_and_rule_selection():
    engine = PlaybookEngine(PLAYBOOKS_PATH)
    assert len(engine.playbooks) >= 3

    pb = engine.match_playbook("SSH_BRUTE_FORCE", "WAZUH")
    assert pb is not None
    assert pb["id"] == "pb-brute-force-ssh"

    intel_svc = ThreatIntelService(mode="mock")

    # High risk Tor exit node -> CONTAINED
    high_req = OrchestrateRequest(
        incident_id="00000000-0000-0000-0000-000000000001",
        source_system="WAZUH",
        event_type="SSH_BRUTE_FORCE",
        source_ip="185.220.101.45",
        severity="HIGH",
    )
    high_intel = await intel_svc.enrich(high_req.source_ip)
    high_score = engine.calculate_risk_score(pb, high_req, high_intel)
    high_rule = engine.select_rule(pb, high_score)
    assert high_score > 70
    assert high_rule["target_status"] == "CONTAINED"

    # Low risk internal IP -> FALSE_POSITIVE
    low_req = OrchestrateRequest(
        incident_id="00000000-0000-0000-0000-000000000002",
        source_system="WAZUH",
        event_type="SSH_BRUTE_FORCE",
        source_ip="10.0.1.15",
        severity="LOW",
    )
    low_intel = await intel_svc.enrich(low_req.source_ip)
    low_score = engine.calculate_risk_score(pb, low_req, low_intel)
    low_rule = engine.select_rule(pb, low_score)
    assert low_score < 30
    assert low_rule["target_status"] == "FALSE_POSITIVE"


def test_fastapi_endpoints_and_api_key_protection():
    client = TestClient(app)

    health = client.get("/health")
    assert health.status_code == 200
    assert health.json()["status"] == "UP"

    playbooks = client.get("/api/v1/playbooks")
    assert playbooks.status_code == 200
    assert playbooks.json()["count"] >= 3

    # Reload endpoint without API key -> 401
    unauth_reload = client.post("/api/v1/playbooks/reload")
    assert unauth_reload.status_code == 401

    auth_reload = client.post(
        "/api/v1/playbooks/reload",
        headers={"X-API-Key": settings.soar_internal_api_key},
    )
    assert auth_reload.status_code == 200

    # Orchestrate without API key -> 401
    unauth = client.post(
        "/api/v1/orchestrate",
        json={
            "incident_id": "00000000-0000-0000-0000-000000000003",
            "source_system": "FORTIGATE",
            "event_type": "PORT_SCAN",
            "source_ip": "91.240.118.172",
            "severity": "MEDIUM",
        },
    )
    assert unauth.status_code == 401

    # Valid API key -> 200 with orchestration result
    ok = client.post(
        "/api/v1/orchestrate",
        headers={"X-API-Key": settings.soar_internal_api_key},
        json={
            "incident_id": "00000000-0000-0000-0000-000000000004",
            "source_system": "FORTIGATE",
            "event_type": "PORT_SCAN",
            "source_ip": "91.240.118.172",
            "severity": "MEDIUM",
        },
    )
    assert ok.status_code == 200
    body = ok.json()
    assert 30 <= body["risk_score"] <= 70
    assert body["target_status"] == "TRIAGED"


def test_anti_ssrf_input_validation_and_anti_self_dos_guardrail():
    client = TestClient(app)
    headers = {"X-API-Key": settings.soar_internal_api_key}

    # Path traversal in file_hash must be rejected with 422
    bad_hash = client.post(
        "/api/v1/orchestrate",
        headers=headers,
        json={
            "incident_id": "00000000-0000-0000-0000-000000000005",
            "source_system": "EDR",
            "event_type": "MALWARE_DETECTED",
            "source_ip": "194.26.135.10",
            "file_hash": "../ip_addresses/127.0.0.1",
            "severity": "CRITICAL",
        },
    )
    assert bad_hash.status_code == 422

    # Malformed IPv6 must be rejected with 422
    bad_ip = client.post(
        "/api/v1/orchestrate",
        headers=headers,
        json={
            "incident_id": "00000000-0000-0000-0000-000000000006",
            "source_system": "SURICATA",
            "event_type": "PORT_SCAN",
            "source_ip": ":::::::",
            "severity": "HIGH",
        },
    )
    assert bad_ip.status_code == 422

    # Spoofed critical DNS IP 8.8.8.8 + EICAR hash -> CONTAINED status, but block_ip is skipped_protected
    guarded = client.post(
        "/api/v1/orchestrate",
        headers=headers,
        json={
            "incident_id": "00000000-0000-0000-0000-000000000007",
            "source_system": "EDR",
            "event_type": "MALWARE_DETECTED",
            "source_ip": "8.8.8.8",
            "file_hash": "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",
            "severity": "CRITICAL",
        },
    )
    assert guarded.status_code == 200
    result = guarded.json()
    assert result["target_status"] == "CONTAINED"
    block_actions = [a for a in result["actions_taken"] if a["action_type"] == "block_ip"]
    assert len(block_actions) == 1
    assert block_actions[0]["status"] == "skipped_protected"
