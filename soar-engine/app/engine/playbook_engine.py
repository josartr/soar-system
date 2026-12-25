import logging
from pathlib import Path
from typing import Any, Optional

import yaml

from app.schemas import OrchestrateRequest, ThreatIntelReport

logger = logging.getLogger(__name__)


class PlaybookEngine:
    """Loads declarative YAML playbooks, calculates composite risk scores, and selects response rules."""

    def __init__(self, playbooks_dir: str) -> None:
        self.playbooks_dir = Path(playbooks_dir)
        self.playbooks: list[dict[str, Any]] = []
        self.reload()

    def reload(self) -> None:
        loaded: list[dict[str, Any]] = []
        if not self.playbooks_dir.exists():
            logger.warning("Playbooks directory does not exist: %s", self.playbooks_dir)
            self.playbooks = []
            return

        for path in sorted(self.playbooks_dir.glob("*.yaml")):
            try:
                with path.open("r", encoding="utf-8") as fh:
                    pb = yaml.safe_load(fh)
                if isinstance(pb, dict) and pb.get("enabled", True):
                    pb["_file"] = path.name
                    loaded.append(pb)
            except Exception as exc:
                logger.error("Failed to load playbook %s: %s", path.name, exc)

        self.playbooks = loaded
        logger.info("Loaded %d SOAR playbooks from %s", len(self.playbooks), self.playbooks_dir)

    def list_playbooks(self) -> list[dict[str, Any]]:
        return [
            {
                "id": pb.get("id"),
                "name": pb.get("name"),
                "version": pb.get("version", "1.0"),
                "description": (pb.get("description") or "").strip(),
                "file": pb.get("_file"),
                "mitre_attack": pb.get("mitre_attack", {}),
                "trigger": pb.get("trigger", {}),
                "rules": [
                    {
                        "name": r.get("name"),
                        "min_score": r.get("min_score"),
                        "max_score": r.get("max_score"),
                        "target_status": r.get("target_status"),
                        "actions": [a.get("type") for a in r.get("actions", [])],
                    }
                    for r in pb.get("rules", [])
                ],
            }
            for pb in self.playbooks
        ]

    def match_playbook(self, event_type: str, source_system: str) -> Optional[dict[str, Any]]:
        evt = event_type.upper()
        src = source_system.upper()

        for pb in self.playbooks:
            trigger = pb.get("trigger", {})
            event_types = [e.upper() for e in trigger.get("event_types", [])]
            sources = [s.upper() for s in trigger.get("source_systems", ["*"])]
            if (evt in event_types or "*" in event_types) and (src in sources or "*" in sources):
                return pb

        # Fallback to first available playbook if none matched explicitly
        return self.playbooks[0] if self.playbooks else None

    def calculate_risk_score(
        self,
        playbook: dict[str, Any],
        request: OrchestrateRequest,
        intel: ThreatIntelReport,
    ) -> int:
        scoring = playbook.get("risk_scoring", {})
        abuse_w = float(scoring.get("abuseipdb_weight", 0.6))
        vt_w = float(scoring.get("virustotal_weight", 0.4))
        severity_bonuses = scoring.get("base_severity_bonus", {})
        sev_bonus = int(severity_bonuses.get(request.severity.upper(), 10))

        weighted_intel = (intel.abuseipdb_confidence * abuse_w) + (intel.virustotal_score * vt_w)
        tor_bonus = 10 if intel.is_tor else 0

        # If intel is completely clean (0 abuse & 0 VT) and internal IP, cap bonus so false positives stay < 30
        if intel.abuseipdb_confidence <= 5 and intel.virustotal_score == 0:
            raw_score = int(round(weighted_intel + min(sev_bonus, 15)))
        else:
            raw_score = int(round(weighted_intel + sev_bonus + tor_bonus))

        return max(0, min(100, raw_score))

    def select_rule(self, playbook: dict[str, Any], risk_score: int) -> dict[str, Any]:
        for rule in playbook.get("rules", []):
            min_s = int(rule.get("min_score", 0))
            max_s = int(rule.get("max_score", 100))
            if min_s <= risk_score <= max_s:
                return rule

        return {
            "name": "Default Triage Fallback",
            "target_status": "TRIAGED",
            "actions": [],
        }
