package com.soar.ingest;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.soar.ingest.dto.AlertIngestRequest;
import com.soar.ingest.dto.BlockIpRequest;
import com.soar.ingest.dto.EnrichmentUpdateRequest;
import com.soar.ingest.model.IncidentStatus;
import com.soar.ingest.model.Severity;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;

import java.util.UUID;

import static org.hamcrest.Matchers.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class IncidentIngestIntegrationTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    @Test
    void shouldIngestEnrichBlockAndReportMetrics() throws Exception {
        AlertIngestRequest alert = new AlertIngestRequest(
                "WAZUH",
                "SSH_BRUTE_FORCE",
                "185.220.101.45",
                "rhel9-prod-01",
                null,
                Severity.HIGH,
                "Failed password for invalid user admin from 185.220.101.45 port 54122 ssh2"
        );

        String responseBody = mockMvc.perform(post("/api/v1/alerts")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(alert)))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.id").isNotEmpty())
                .andExpect(jsonPath("$.status").value("OPEN"))
                .andExpect(jsonPath("$.sourceIp").value("185.220.101.45"))
                .andExpect(jsonPath("$.auditTrail", hasSize(1)))
                .andReturn()
                .getResponse()
                .getContentAsString();

        String incidentId = objectMapper.readTree(responseBody).get("id").asText();

        // Enrichment callback without API key should fail with 401
        EnrichmentUpdateRequest enrichment = new EnrichmentUpdateRequest(
                92,
                IncidentStatus.CONTAINED,
                "pb-brute-force-ssh",
                "SSH Brute Force Automated Containment",
                "High Risk - Automated IP Containment",
                "T1110",
                "{\"abuseipdb_score\":95}",
                "[{\"action\":\"block_ip\",\"status\":\"success\"}]",
                142L,
                "Blocked high-risk SSH brute force IP"
        );

        mockMvc.perform(patch("/api/v1/incidents/{id}/enrichment", incidentId)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(enrichment)))
                .andExpect(status().isUnauthorized());

        // Enrichment callback with valid X-API-Key should succeed
        mockMvc.perform(patch("/api/v1/incidents/{id}/enrichment", incidentId)
                        .header("X-API-Key", "test-internal-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(enrichment)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.riskScore").value(92))
                .andExpect(jsonPath("$.status").value("CONTAINED"))
                .andExpect(jsonPath("$.auditTrail", hasSize(2)));

        // Block IP via containment blacklist
        BlockIpRequest blockReq = new BlockIpRequest(
                "185.220.101.45",
                "Automated SOAR containment",
                "fortigate-edge-ips",
                "config firewall address; edit SOAR_BLK_185.220.101.45",
                UUID.fromString(incidentId),
                24
        );

        mockMvc.perform(post("/api/v1/blacklist")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(blockReq)))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.ipAddress").value("185.220.101.45"))
                .andExpect(jsonPath("$.active").value(true));

        // Verify metrics endpoint
        mockMvc.perform(get("/api/v1/metrics"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalIncidents", greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.activeBlockedIps", greaterThanOrEqualTo(1)));
    }

    @Test
    void shouldRejectInvalidIpAddress() throws Exception {
        AlertIngestRequest badAlert = new AlertIngestRequest(
                "SURICATA",
                "PORT_SCAN",
                "not-an-ip-address",
                "dmz-fw-01",
                null,
                Severity.MEDIUM,
                "invalid ip test"
        );

        mockMvc.perform(post("/api/v1/alerts")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(badAlert)))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.details.sourceIp").exists());
    }
}
