package com.soar.ingest.controller;

import com.soar.ingest.dto.AlertIngestRequest;
import com.soar.ingest.dto.IncidentResponse;
import com.soar.ingest.service.IncidentService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/v1/alerts")
@Tag(name = "Alert Ingestion", description = "Webhook endpoint for SIEM, IDS/IPS, Firewall, and EDR alerts")
public class AlertController {

    private final IncidentService incidentService;

    public AlertController(IncidentService incidentService) {
        this.incidentService = incidentService;
    }

    @PostMapping
    @Operation(summary = "Ingest a security alert", description = "Validates, persists, audits, and dispatches the alert to the SOAR Engine.")
    public ResponseEntity<IncidentResponse> ingestAlert(@Valid @RequestBody AlertIngestRequest request) {
        IncidentResponse created = incidentService.ingestAlert(request);
        return ResponseEntity.status(HttpStatus.CREATED).body(created);
    }
}
