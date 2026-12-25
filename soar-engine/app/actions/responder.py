import logging
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx

from app.config import settings
from app.schemas import ActionResult, OrchestrateRequest, ThreatIntelReport

logger = logging.getLogger(__name__)


class ResponseExecutor:
    """Executes automated SOAR playbook response actions (containment, notifications, ticketing)."""

    async def execute_actions(
        self,
        actions: list[dict[str, Any]],
        request: OrchestrateRequest,
        intel: ThreatIntelReport,
        risk_score: int,
        playbook_name: str,
    ) -> list[ActionResult]:
        results: list[ActionResult] = []
        for action_def in actions:
            action_type = action_def.get("type", "unknown")
            params = action_def.get("params", {}) or {}
            try:
                if action_type == "block_ip":
                    res = await self._block_ip(request, params)
                elif action_type == "send_notification":
                    res = await self._send_notification(request, intel, risk_score, playbook_name, params)
                elif action_type == "create_ticket":
                    res = self._create_ticket(request, risk_score, playbook_name, params)
                elif action_type == "mark_false_positive":
                    res = ActionResult(
                        action_type="mark_false_positive",
                        status="success",
                        details={"reason": params.get("reason", "Risk score below threshold")},
                    )
                else:
                    res = ActionResult(
                        action_type=action_type,
                        status="failed",
                        details={"error": f"Unsupported action type: {action_type}"},
                    )
                results.append(res)
            except Exception as exc:
                logger.exception("Action '%s' failed for incident %s", action_type, request.incident_id)
                results.append(
                    ActionResult(
                        action_type=action_type,
                        status="failed",
                        details={"error": str(exc)},
                    )
                )
        return results

    async def _block_ip(self, request: OrchestrateRequest, params: dict[str, Any]) -> ActionResult:
        ip = request.source_ip
        profile = params.get("firewall_profile", "iptables-dmz-drop")
        duration_hours = int(params.get("duration_hours", 24))
        reason = params.get("reason", "Automated SOAR containment")

        if "fortigate" in profile.lower():
            fw_cmd = (
                f"config firewall address | edit SOAR_BLK_{ip} | set subnet {ip}/32 | next | end "
                f"&& append addrgrp SOAR_BLACKLIST SOAR_BLK_{ip}"
            )
        else:
            fw_cmd = f"iptables -I INPUT 1 -s {ip} -j DROP -m comment --comment 'SOAR:{request.incident_id[:8]}'"

        # Append to local lab containment rules log for auditability
        log_path = Path(settings.containment_log_path)
        try:
            log_path.parent.mkdir(parents=True, exist_ok=True)
            timestamp = datetime.now(timezone.utc).isoformat()
            with log_path.open("a", encoding="utf-8") as fh:
                fh.write(f"[{timestamp}] incident={request.incident_id} profile={profile} cmd=\"{fw_cmd}\"\n")
        except OSError as exc:
            logger.warning("Could not write containment log: %s", exc)

        # Register in ingest-api PostgreSQL containment blocklist
        api_status = "simulated"
        try:
            async with httpx.AsyncClient(timeout=6.0) as client:
                resp = await client.post(
                    f"{settings.ingest_api_url}/api/v1/blacklist",
                    json={
                        "ipAddress": ip,
                        "reason": reason,
                        "firewallProfile": profile,
                        "firewallCommand": fw_cmd,
                        "incidentId": request.incident_id,
                        "durationHours": duration_hours,
                    },
                )
                if resp.status_code in (200, 201):
                    api_status = "success"
        except Exception as exc:
            logger.warning("Failed to sync blocklist with ingest-api: %s", exc)

        return ActionResult(
            action_type="block_ip",
            status=api_status,
            details={
                "ip_address": ip,
                "firewall_profile": profile,
                "firewall_command": fw_cmd,
                "duration_hours": duration_hours,
            },
        )

    async def _send_notification(
        self,
        request: OrchestrateRequest,
        intel: ThreatIntelReport,
        risk_score: int,
        playbook_name: str,
        params: dict[str, Any],
    ) -> ActionResult:
        channel = params.get("channel", "soc-alerts")
        severity = params.get("severity", "WARNING")
        message = params.get("message", "SOAR automated security alert")

        payload_text = (
            f"[{severity}] {message}\n"
            f"Incident: `{request.incident_id}` | Event: `{request.event_type}` ({request.source_system})\n"
            f"Source IP: `{request.source_ip}` ({intel.country_code} / {intel.isp}) | Risk Score: **{risk_score}/100**\n"
            f"Playbook: {playbook_name}"
        )

        delivered_to = "local-log-simulation"
        status = "simulated"

        async with httpx.AsyncClient(timeout=6.0) as client:
            if settings.discord_webhook_url:
                resp = await client.post(
                    settings.discord_webhook_url,
                    json={"content": payload_text},
                )
                if resp.status_code < 300:
                    delivered_to = "discord-webhook"
                    status = "success"
            elif settings.slack_webhook_url:
                resp = await client.post(
                    settings.slack_webhook_url,
                    json={"text": payload_text},
                )
                if resp.status_code < 300:
                    delivered_to = "slack-webhook"
                    status = "success"

        logger.info("SOC NOTIFICATION [%s -> %s]: %s", channel, delivered_to, message)

        return ActionResult(
            action_type="send_notification",
            status=status,
            details={
                "channel": channel,
                "severity": severity,
                "delivery": delivered_to,
                "message": message,
            },
        )

    def _create_ticket(
        self,
        request: OrchestrateRequest,
        risk_score: int,
        playbook_name: str,
        params: dict[str, Any],
    ) -> ActionResult:
        queue = params.get("queue", "SOC-Tier1")
        priority = params.get("priority", "MEDIUM")
        ticket_id = f"SOC-{uuid.uuid4().hex[:6].upper()}"

        logger.info(
            "CREATED SOC TICKET %s queue=%s priority=%s incident=%s risk=%d",
            ticket_id,
            queue,
            priority,
            request.incident_id,
            risk_score,
        )

        return ActionResult(
            action_type="create_ticket",
            status="success",
            details={
                "ticket_id": ticket_id,
                "queue": queue,
                "priority": priority,
                "summary": f"[{priority}] {request.event_type} from {request.source_ip} ({playbook_name})",
            },
        )
