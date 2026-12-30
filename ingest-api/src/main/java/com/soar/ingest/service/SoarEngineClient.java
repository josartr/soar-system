package com.soar.ingest.service;

import com.soar.ingest.model.Incident;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.MediaType;
import org.springframework.scheduling.annotation.Async;
import org.springframework.stereotype.Service;
import org.springframework.web.client.RestClient;

import java.util.HashMap;
import java.util.Map;

@Service
public class SoarEngineClient {

    private static final Logger log = LoggerFactory.getLogger(SoarEngineClient.class);

    private final RestClient restClient;
    private final boolean engineEnabled;
    private final String internalApiKey;

    public SoarEngineClient(
            RestClient soarEngineRestClient,
            @Value("${soar.engine.enabled:true}") boolean engineEnabled,
            @Value("${soar.security.internal-api-key}") String internalApiKey
    ) {
        this.restClient = soarEngineRestClient;
        this.engineEnabled = engineEnabled;
        this.internalApiKey = internalApiKey;
    }

    public boolean isEngineEnabled() {
        return engineEnabled;
    }

    @Async("soarTaskExecutor")
    public void dispatchIncidentAsync(Incident incident) {
        if (!engineEnabled) {
            log.debug("SOAR engine dispatch disabled; skipping incident {}", incident.getId());
            return;
        }

        Map<String, Object> payload = new HashMap<>();
        payload.put("incident_id", incident.getId().toString());
        payload.put("source_system", incident.getSourceSystem());
        payload.put("event_type", incident.getEventType());
        payload.put("source_ip", incident.getSourceIp());
        payload.put("target_host", incident.getTargetHost());
        payload.put("file_hash", incident.getFileHash());
        payload.put("severity", incident.getSeverity().name());
        payload.put("raw_log", incident.getRawLog());

        try {
            restClient.post()
                    .uri("/api/v1/orchestrate")
                    .header("X-API-Key", internalApiKey)
                    .contentType(MediaType.APPLICATION_JSON)
                    .body(payload)
                    .retrieve()
                    .toBodilessEntity();
            log.info("Dispatched incident {} to SOAR engine successfully", incident.getId());
        } catch (Exception ex) {
            log.warn("Could not dispatch incident {} to SOAR engine (will remain OPEN for retry): {}",
                    incident.getId(), ex.getMessage());
        }
    }
}
