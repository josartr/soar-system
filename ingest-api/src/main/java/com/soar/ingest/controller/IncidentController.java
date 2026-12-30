package com.soar.ingest.controller;

import com.soar.ingest.dto.EnrichmentUpdateRequest;
import com.soar.ingest.dto.IncidentResponse;
import com.soar.ingest.dto.SocMetricsResponse;
import com.soar.ingest.dto.StatusUpdateRequest;
import com.soar.ingest.model.IncidentStatus;
import com.soar.ingest.model.Severity;
import com.soar.ingest.service.IncidentService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.UUID;

@RestController
@RequestMapping("/api/v1")
@Tag(name = "Incidents & Metrics", description = "Incident management, SOAR enrichment callbacks, and SOC KPIs")
public class IncidentController {

    private final IncidentService incidentService;

    public IncidentController(IncidentService incidentService) {
        this.incidentService = incidentService;
    }

    @GetMapping("/incidents")
    @Operation(summary = "List incidents", description = "Returns paginated incidents with optional filtering by status, severity, source IP, or event type.")
    public ResponseEntity<Page<IncidentResponse>> listIncidents(
            @RequestParam(required = false) IncidentStatus status,
            @RequestParam(required = false) Severity severity,
            @RequestParam(required = false) String sourceIp,
            @RequestParam(required = false) String eventType,
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "25") int size
    ) {
        int safeSize = Math.min(Math.max(size, 1), 100);
        return ResponseEntity.ok(
                incidentService.listIncidents(status, severity, sourceIp, eventType, PageRequest.of(page, safeSize))
        );
    }

    @GetMapping("/incidents/{id}")
    @Operation(summary = "Get incident details", description = "Returns full incident data including enrichment payload, actions taken, and audit timeline.")
    public ResponseEntity<IncidentResponse> getIncident(@PathVariable UUID id) {
        return ResponseEntity.ok(incidentService.getIncident(id));
    }

    @PatchMapping("/incidents/{id}/enrichment")
    @Operation(summary = "Apply SOAR enrichment & playbook result", description = "Internal endpoint called by soar-engine using X-API-Key.")
    public ResponseEntity<IncidentResponse> applyEnrichment(
            @PathVariable UUID id,
            @RequestHeader(value = "X-API-Key", required = false) String apiKey,
            @Valid @RequestBody EnrichmentUpdateRequest request
    ) {
        return ResponseEntity.ok(incidentService.applyEnrichment(id, apiKey, request));
    }

    @PatchMapping("/incidents/{id}/status")
    @Operation(summary = "Update incident status manually", description = "Allows a SOC analyst to update incident status with an audit note.")
    public ResponseEntity<IncidentResponse> updateStatus(
            @PathVariable UUID id,
            @Valid @RequestBody StatusUpdateRequest request
    ) {
        return ResponseEntity.ok(incidentService.updateStatus(id, request));
    }

    @PostMapping("/incidents/{id}/reprocess")
    @Operation(summary = "Re-run SOAR orchestration", description = "Re-dispatches an incident to the SOAR Engine for Threat Intel enrichment and playbook evaluation.")
    public ResponseEntity<IncidentResponse> reprocessIncident(@PathVariable UUID id) {
        return ResponseEntity.ok(incidentService.reprocessIncident(id));
    }

    @GetMapping("/metrics")
    @Operation(summary = "Get SOC KPIs", description = "Returns aggregated counts, MTTR/automation time, automation rate, and top attacking IPs.")
    public ResponseEntity<SocMetricsResponse> getMetrics() {
        return ResponseEntity.ok(incidentService.getMetrics());
    }
}
