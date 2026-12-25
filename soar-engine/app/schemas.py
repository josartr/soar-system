from typing import Any, Optional
from pydantic import BaseModel, Field


class OrchestrateRequest(BaseModel):
    incident_id: str
    source_system: str
    event_type: str
    source_ip: str
    target_host: Optional[str] = None
    file_hash: Optional[str] = None
    severity: str = "MEDIUM"
    raw_log: Optional[str] = None


class ThreatIntelReport(BaseModel):
    mode: str
    ip_address: str
    abuseipdb_confidence: int = Field(ge=0, le=100)
    abuseipdb_reports: int = 0
    country_code: str = "UNKNOWN"
    isp: str = "Unknown ISP"
    is_tor: bool = False
    virustotal_malicious: int = 0
    virustotal_total: int = 70
    virustotal_score: int = Field(default=0, ge=0, le=100)
    file_hash_verdict: Optional[str] = None
    categories: list[str] = Field(default_factory=list)


class ActionResult(BaseModel):
    action_type: str
    status: str  # success | simulated | failed
    details: dict[str, Any] = Field(default_factory=dict)


class OrchestrationResult(BaseModel):
    incident_id: str
    risk_score: int
    target_status: str
    playbook_id: str
    playbook_name: str
    matched_rule: str
    mitre_technique: str
    enrichment: ThreatIntelReport
    actions_taken: list[ActionResult]
    processing_time_ms: int
