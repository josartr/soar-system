package com.soar.ingest.service;

import com.soar.ingest.dto.*;
import com.soar.ingest.exception.ResourceNotFoundException;
import com.soar.ingest.model.AuditLog;
import com.soar.ingest.model.Incident;
import com.soar.ingest.model.IncidentStatus;
import com.soar.ingest.model.Severity;
import com.soar.ingest.repository.AuditLogRepository;
import com.soar.ingest.repository.BlockedIpRepository;
import com.soar.ingest.repository.IncidentRepository;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Pageable;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

@Service
public class IncidentService {

    private final IncidentRepository incidentRepository;
    private final AuditLogRepository auditLogRepository;
    private final BlockedIpRepository blockedIpRepository;
    private final SoarEngineClient soarEngineClient;
    private final String internalApiKey;

    public IncidentService(
            IncidentRepository incidentRepository,
            AuditLogRepository auditLogRepository,
            BlockedIpRepository blockedIpRepository,
            SoarEngineClient soarEngineClient,
            @Value("${soar.security.internal-api-key}") String internalApiKey
    ) {
        this.incidentRepository = incidentRepository;
        this.auditLogRepository = auditLogRepository;
        this.blockedIpRepository = blockedIpRepository;
        this.soarEngineClient = soarEngineClient;
        this.internalApiKey = internalApiKey;
    }

    @Transactional
    public IncidentResponse ingestAlert(AlertIngestRequest request) {
        Incident incident = new Incident();
        incident.setSourceSystem(request.sourceSystem().trim().toUpperCase());
        incident.setEventType(request.eventType().trim().toUpperCase());
        incident.setSourceIp(request.sourceIp().trim());
        incident.setTargetHost(request.targetHost());
        incident.setFileHash(request.fileHash());
        incident.setSeverity(request.severity());
        incident.setStatus(IncidentStatus.OPEN);
        incident.setRawLog(request.rawLog());

        Incident saved = incidentRepository.save(incident);

        AuditLog audit = auditLogRepository.save(new AuditLog(
                saved.getId(),
                "ingest-api",
                "ALERT_INGESTED",
                String.format("Alert ingested from %s [%s] source_ip=%s severity=%s",
                        saved.getSourceSystem(), saved.getEventType(), saved.getSourceIp(), saved.getSeverity())
        ));

        soarEngineClient.dispatchIncidentAsync(saved);

        return IncidentResponse.from(saved, List.of(audit));
    }

    @Transactional(readOnly = true)
    public Page<IncidentResponse> listIncidents(
            IncidentStatus status,
            Severity severity,
            String sourceIp,
            String eventType,
            Pageable pageable
    ) {
        String normalizedIp = (sourceIp == null || sourceIp.isBlank()) ? null : sourceIp.trim();
        String normalizedEvent = (eventType == null || eventType.isBlank()) ? null : eventType.trim().toUpperCase();

        return incidentRepository
                .findFiltered(status, severity, normalizedIp, normalizedEvent, pageable)
                .map(i -> IncidentResponse.from(i, List.of()));
    }

    @Transactional(readOnly = true)
    public IncidentResponse getIncident(UUID id) {
        Incident incident = incidentRepository.findById(id)
                .orElseThrow(() -> new ResourceNotFoundException("Incident not found: " + id));
        List<AuditLog> trail = auditLogRepository.findByIncidentIdOrderByCreatedAtAsc(id);
        return IncidentResponse.from(incident, trail);
    }

    @Transactional
    public IncidentResponse applyEnrichment(UUID id, String apiKey, EnrichmentUpdateRequest request) {
        validateInternalApiKey(apiKey);

        Incident incident = incidentRepository.findById(id)
                .orElseThrow(() -> new ResourceNotFoundException("Incident not found: " + id));

        incident.setRiskScore(request.riskScore());
        incident.setStatus(request.status());
        incident.setPlaybookId(request.playbookId());
        incident.setPlaybookName(request.playbookName());
        incident.setMatchedRule(request.matchedRule());
        incident.setMitreTechnique(request.mitreTechnique());
        incident.setEnrichmentJson(request.enrichmentJson());
        incident.setActionsTakenJson(request.actionsTakenJson());
        incident.setProcessingTimeMs(request.processingTimeMs());

        Incident saved = incidentRepository.save(incident);

        String details = request.summaryNote() != null && !request.summaryNote().isBlank()
                ? request.summaryNote()
                : String.format("Playbook '%s' evaluated risk_score=%d -> status=%s",
                request.playbookName(), request.riskScore(), request.status());

        auditLogRepository.save(new AuditLog(
                saved.getId(),
                "soar-engine",
                "PLAYBOOK_EXECUTED",
                details
        ));

        List<AuditLog> trail = auditLogRepository.findByIncidentIdOrderByCreatedAtAsc(id);
        return IncidentResponse.from(saved, trail);
    }

    @Transactional
    public IncidentResponse updateStatus(UUID id, StatusUpdateRequest request) {
        Incident incident = incidentRepository.findById(id)
                .orElseThrow(() -> new ResourceNotFoundException("Incident not found: " + id));

        IncidentStatus previous = incident.getStatus();
        incident.setStatus(request.status());
        Incident saved = incidentRepository.save(incident);

        String actor = (request.actor() == null || request.actor().isBlank()) ? "soc-analyst" : request.actor().trim();
        String note = (request.note() == null || request.note().isBlank())
                ? String.format("Status changed manually from %s to %s", previous, request.status())
                : request.note().trim();

        auditLogRepository.save(new AuditLog(
                saved.getId(),
                actor,
                "STATUS_UPDATED",
                note
        ));

        List<AuditLog> trail = auditLogRepository.findByIncidentIdOrderByCreatedAtAsc(id);
        return IncidentResponse.from(saved, trail);
    }

    @Transactional(readOnly = true)
    public SocMetricsResponse getMetrics() {
        long total = incidentRepository.count();

        Map<String, Long> byStatus = new LinkedHashMap<>();
        for (IncidentStatus s : IncidentStatus.values()) {
            byStatus.put(s.name(), incidentRepository.countByStatus(s));
        }

        Map<String, Long> bySeverity = new LinkedHashMap<>();
        for (Severity sev : Severity.values()) {
            bySeverity.put(sev.name(), incidentRepository.countBySeverity(sev));
        }

        long activeBlockedIps = blockedIpRepository.countByActiveTrue();
        Double avgRisk = incidentRepository.findAverageRiskScore();
        Double avgTimeMs = incidentRepository.findAverageProcessingTimeMs();

        long automated = total - byStatus.getOrDefault(IncidentStatus.OPEN.name(), 0L);
        double automationRate = total > 0 ? Math.round((automated * 1000.0) / total) / 10.0 : 0.0;

        List<SocMetricsResponse.TopAttacker> topAttackers = incidentRepository
                .findTopSourceIps(PageRequest.of(0, 5))
                .stream()
                .map(row -> new SocMetricsResponse.TopAttacker((String) row[0], ((Number) row[1]).longValue()))
                .toList();

        return new SocMetricsResponse(
                total,
                byStatus,
                bySeverity,
                activeBlockedIps,
                avgRisk != null ? Math.round(avgRisk * 10.0) / 10.0 : 0.0,
                avgTimeMs != null ? Math.round(avgTimeMs * 10.0) / 10.0 : 0.0,
                automationRate,
                topAttackers
        );
    }

    public void validateInternalApiKey(String providedKey) {
        if (providedKey == null || !providedKey.equals(internalApiKey)) {
            throw new SecurityException("Invalid or missing X-API-Key header");
        }
    }
}
