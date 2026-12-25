package com.soar.ingest.dto;

import com.soar.ingest.model.AuditLog;
import com.soar.ingest.model.Incident;
import com.soar.ingest.model.IncidentStatus;
import com.soar.ingest.model.Severity;

import java.time.OffsetDateTime;
import java.util.List;
import java.util.UUID;

public record IncidentResponse(
        UUID id,
        String sourceSystem,
        String eventType,
        String sourceIp,
        String targetHost,
        String fileHash,
        Severity severity,
        IncidentStatus status,
        Integer riskScore,
        String playbookId,
        String playbookName,
        String matchedRule,
        String mitreTechnique,
        String rawLog,
        String enrichmentJson,
        String actionsTakenJson,
        Long processingTimeMs,
        OffsetDateTime createdAt,
        OffsetDateTime updatedAt,
        List<AuditLog> auditTrail
) {
    public static IncidentResponse from(Incident i, List<AuditLog> auditTrail) {
        return new IncidentResponse(
                i.getId(),
                i.getSourceSystem(),
                i.getEventType(),
                i.getSourceIp(),
                i.getTargetHost(),
                i.getFileHash(),
                i.getSeverity(),
                i.getStatus(),
                i.getRiskScore(),
                i.getPlaybookId(),
                i.getPlaybookName(),
                i.getMatchedRule(),
                i.getMitreTechnique(),
                i.getRawLog(),
                i.getEnrichmentJson(),
                i.getActionsTakenJson(),
                i.getProcessingTimeMs(),
                i.getCreatedAt(),
                i.getUpdatedAt(),
                auditTrail
        );
    }
}
