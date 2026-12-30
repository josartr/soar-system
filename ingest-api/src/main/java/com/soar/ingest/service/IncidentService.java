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
import com.soar.ingest.security.ApiKeyValidator;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Pageable;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.OffsetDateTime;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

@Service
public class IncidentService {

    private static final Logger log = LoggerFactory.getLogger(IncidentService.class);

    private final IncidentRepository incidentRepository;
    private final AuditLogRepository auditLogRepository;
    private final BlockedIpRepository blockedIpRepository;
    private final SoarEngineClient soarEngineClient;
    private final ApiKeyValidator apiKeyValidator;

    public IncidentService(
            IncidentRepository incidentRepository,
            AuditLogRepository auditLogRepository,
            BlockedIpRepository blockedIpRepository,
            SoarEngineClient soarEngineClient,
            ApiKeyValidator apiKeyValidator
    ) {
        this.incidentRepository = incidentRepository;
        this.auditLogRepository = auditLogRepository;
        this.blockedIpRepository = blockedIpRepository;
        this.soarEngineClient = soarEngineClient;
        this.apiKeyValidator = apiKeyValidator;
    }

    @Transactional
    public IncidentResponse ingestAlert(AlertIngestRequest request) {
        Incident incident = new Incident();
        incident.setSourceSystem(sanitizeSingleLine(request.sourceSystem()).toUpperCase());
        incident.setEventType(sanitizeSingleLine(request.eventType()).toUpperCase());
        incident.setSourceIp(sanitizeSingleLine(request.sourceIp()));
        incident.setTargetHost(normalizeOptional(request.targetHost()));
        incident.setFileHash(normalizeOptional(request.fileHash()));
        incident.setSeverity(request.severity());
        incident.setStatus(IncidentStatus.OPEN);
        incident.setRawLog(normalizeOptional(request.rawLog()));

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
        apiKeyValidator.validate(apiKey);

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
                ? sanitizeSingleLine(request.summaryNote())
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

        String actor = (request.actor() == null || request.actor().isBlank())
                ? "soc-analyst"
                : sanitizeSingleLine(request.actor());
        String note = (request.note() == null || request.note().isBlank())
                ? String.format("Status changed manually from %s to %s", previous, request.status())
                : sanitizeSingleLine(request.note());

        auditLogRepository.save(new AuditLog(
                saved.getId(),
                actor,
                "STATUS_UPDATED",
                note
        ));

        List<AuditLog> trail = auditLogRepository.findByIncidentIdOrderByCreatedAtAsc(id);
        return IncidentResponse.from(saved, trail);
    }

    @Transactional
    public IncidentResponse reprocessIncident(UUID id) {
        Incident incident = incidentRepository.findById(id)
                .orElseThrow(() -> new ResourceNotFoundException("Incident not found: " + id));

        auditLogRepository.save(new AuditLog(
                incident.getId(),
                "soc-analyst",
                "REPROCESS_TRIGGERED",
                "Manual SOAR orchestration re-evaluation requested"
        ));

        soarEngineClient.dispatchIncidentAsync(incident);

        List<AuditLog> trail = auditLogRepository.findByIncidentIdOrderByCreatedAtAsc(id);
        return IncidentResponse.from(incident, trail);
    }

    /**
     * Resilience mechanism: periodically retries OPEN incidents that were not yet enriched
     * (e.g., if soar-engine was restarting during initial alert burst).
     */
    @Scheduled(fixedDelayString = "${soar.engine.retry-open-ms:30000}")
    @Transactional(readOnly = true)
    public void retryPendingOpenIncidents() {
        if (!soarEngineClient.isEngineEnabled()) {
            return;
        }
        OffsetDateTime threshold = OffsetDateTime.now().minusSeconds(15);
        List<Incident> pending = incidentRepository.findByStatusOrderByCreatedAtAsc(IncidentStatus.OPEN)
                .stream()
                .filter(i -> i.getRiskScore() == null && i.getCreatedAt() != null && i.getCreatedAt().isBefore(threshold))
                .limit(10)
                .toList();

        for (Incident incident : pending) {
            log.info("Retrying SOAR engine dispatch for pending OPEN incident {}", incident.getId());
            soarEngineClient.dispatchIncidentAsync(incident);
        }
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

    private static String sanitizeSingleLine(String input) {
        if (input == null) {
            return "";
        }
        return input.replace('\r', ' ').replace('\n', ' ').replace('\0', ' ').trim();
    }

    private static String normalizeOptional(String input) {
        if (input == null || input.isBlank()) {
            return null;
        }
        return sanitizeSingleLine(input);
    }
}
