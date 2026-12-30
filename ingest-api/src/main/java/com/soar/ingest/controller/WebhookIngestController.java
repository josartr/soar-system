package com.soar.ingest.controller;

import com.fasterxml.jackson.databind.JsonNode;
import com.soar.ingest.dto.AlertIngestRequest;
import com.soar.ingest.dto.IncidentResponse;
import com.soar.ingest.service.IncidentService;
import com.soar.ingest.service.WebhookParserService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.ConstraintViolation;
import jakarta.validation.Validator;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Set;
import java.util.stream.Collectors;

@RestController
@RequestMapping("/api/v1/webhooks")
@Tag(name = "Native SIEM & IDS Webhooks", description = "Production webhook receivers for Wazuh Manager and Suricata EVE JSON")
public class WebhookIngestController {

    private final WebhookParserService webhookParserService;
    private final IncidentService incidentService;
    private final Validator validator;
    private final String expectedIngestToken;

    public WebhookIngestController(
            WebhookParserService webhookParserService,
            IncidentService incidentService,
            Validator validator,
            @Value("${soar.security.ingest-token:}") String expectedIngestToken
    ) {
        this.webhookParserService = webhookParserService;
        this.incidentService = incidentService;
        this.validator = validator;
        this.expectedIngestToken = expectedIngestToken != null ? expectedIngestToken.trim() : "";
    }

    @PostMapping("/wazuh")
    @Operation(
            summary = "Ingest native Wazuh alert JSON",
            description = "Accepts direct Wazuh Integrator / Active Response JSON alerts and maps rule level, groups, agent, syscheck SHA-256, and data.srcip."
    )
    public ResponseEntity<IncidentResponse> ingestWazuh(
            @RequestHeader(value = "X-Ingest-Token", required = false) String ingestToken,
            @RequestBody JsonNode payload
    ) {
        verifyIngestTokenIfConfigured(ingestToken);
        AlertIngestRequest normalized = webhookParserService.parseWazuhAlert(payload);
        validateNormalized(normalized);
        return ResponseEntity.status(HttpStatus.CREATED).body(incidentService.ingestAlert(normalized));
    }

    @PostMapping("/suricata")
    @Operation(
            summary = "Ingest native Suricata EVE JSON alert",
            description = "Accepts Suricata EVE JSON alert records and maps signature, category, severity (1-4), and src_ip."
    )
    public ResponseEntity<IncidentResponse> ingestSuricata(
            @RequestHeader(value = "X-Ingest-Token", required = false) String ingestToken,
            @RequestBody JsonNode payload
    ) {
        verifyIngestTokenIfConfigured(ingestToken);
        AlertIngestRequest normalized = webhookParserService.parseSuricataEve(payload);
        validateNormalized(normalized);
        return ResponseEntity.status(HttpStatus.CREATED).body(incidentService.ingestAlert(normalized));
    }

    private void verifyIngestTokenIfConfigured(String providedToken) {
        if (expectedIngestToken.isEmpty()) {
            return;
        }
        if (providedToken == null || !MessageDigest.isEqual(
                providedToken.getBytes(StandardCharsets.UTF_8),
                expectedIngestToken.getBytes(StandardCharsets.UTF_8)
        )) {
            throw new SecurityException("Invalid or missing X-Ingest-Token header");
        }
    }

    private void validateNormalized(AlertIngestRequest request) {
        Set<ConstraintViolation<AlertIngestRequest>> violations = validator.validate(request);
        if (!violations.isEmpty()) {
            String msg = violations.stream()
                    .map(v -> v.getPropertyPath() + ": " + v.getMessage())
                    .collect(Collectors.joining("; "));
            throw new IllegalArgumentException("Invalid SIEM webhook field(s): " + msg);
        }
    }
}
