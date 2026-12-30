import ipaddress
import re
from typing import Any, Optional
from pydantic import BaseModel, Field, field_validator

HEX_HASH_RE = re.compile(r"^[a-fA-F0-9]{32,128}$")
ALLOWED_SEVERITIES = {"LOW", "MEDIUM", "HIGH", "CRITICAL"}


class OrchestrateRequest(BaseModel):
    incident_id: str = Field(min_length=1, max_length=128)
    source_system: str = Field(min_length=1, max_length=64)
    event_type: str = Field(min_length=1, max_length=64)
    source_ip: str = Field(min_length=2, max_length=64)
    target_host: Optional[str] = Field(default=None, max_length=128)
    file_hash: Optional[str] = Field(default=None, max_length=128)
    severity: str = "MEDIUM"
    raw_log: Optional[str] = Field(default=None, max_length=4000)

    @field_validator("source_ip")
    @classmethod
    def validate_ip(cls, value: str) -> str:
        cleaned = value.strip()
        ipaddress.ip_address(cleaned)
        return cleaned

    @field_validator("file_hash")
    @classmethod
    def validate_file_hash(cls, value: Optional[str]) -> Optional[str]:
        if value is None or not value.strip():
            return None
        cleaned = value.strip().lower()
        if not HEX_HASH_RE.match(cleaned):
            raise ValueError("file_hash must be a valid hexadecimal hash (MD5/SHA-1/SHA-256/SHA-512)")
        return cleaned

    @field_validator("severity")
    @classmethod
    def validate_severity(cls, value: str) -> str:
        cleaned = value.strip().upper()
        if cleaned not in ALLOWED_SEVERITIES:
            raise ValueError(f"severity must be one of {sorted(ALLOWED_SEVERITIES)}")
        return cleaned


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
    cached: bool = False


class ActionResult(BaseModel):
    action_type: str
    status: str  # success | simulated | skipped_protected | failed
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
