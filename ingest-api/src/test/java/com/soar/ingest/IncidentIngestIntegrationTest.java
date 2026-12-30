package com.soar.ingest;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.soar.ingest.dto.AlertIngestRequest;
import com.soar.ingest.dto.BlockIpRequest;
import com.soar.ingest.dto.EnrichmentUpdateRequest;
import com.soar.ingest.dto.StatusUpdateRequest;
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

    private static final String TEST_API_KEY = "test-internal-key";

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    @Test
    void shouldIngestEnrichBlockReprocessAndReportMetrics() throws Exception {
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

        // Enrichment callback without API key must fail with 401
        EnrichmentUpdateRequest enrichment = new EnrichmentUpdateRequest(
                92,
                IncidentStatus.CONTAINED,
                "pb-brute-force-ssh",
                "SSH Brute Force Automated Containment",
                "High Risk - Automated IP Containment",
                "T1110",
                "{\"abuseipdb_score\":95}",
                "[{\"action_type\":\"block_ip\",\"status\":\"success\"}]",
                142L,
                "Blocked high-risk SSH brute force IP"
        );

        mockMvc.perform(patch("/api/v1/incidents/{id}/enrichment", incidentId)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(enrichment)))
                .andExpect(status().isUnauthorized());

        // Enrichment callback with valid X-API-Key must succeed
        mockMvc.perform(patch("/api/v1/incidents/{id}/enrichment", incidentId)
                        .header("X-API-Key", TEST_API_KEY)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(enrichment)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.riskScore").value(92))
                .andExpect(jsonPath("$.status").value("CONTAINED"))
                .andExpect(jsonPath("$.auditTrail", hasSize(2)));

        // Blacklist registration without API key must fail with 401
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
                .andExpect(status().isUnauthorized());

        // Blacklist registration with valid API key must succeed
        mockMvc.perform(post("/api/v1/blacklist")
                        .header("X-API-Key", TEST_API_KEY)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(blockReq)))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.ipAddress").value("185.220.101.45"))
                .andExpect(jsonPath("$.active").value(true));

        // Manual reprocess and analyst status update must append audit logs
        mockMvc.perform(post("/api/v1/incidents/{id}/reprocess", incidentId))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.auditTrail", hasSize(4)));

        StatusUpdateRequest closeReq = new StatusUpdateRequest(IncidentStatus.CLOSED, "analyst-01", "Verified perimeter block");
        mockMvc.perform(patch("/api/v1/incidents/{id}/status", incidentId)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(closeReq)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("CLOSED"))
                .andExpect(jsonPath("$.auditTrail", hasSize(5)));

        // Verify metrics endpoint
        mockMvc.perform(get("/api/v1/metrics"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalIncidents", greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.activeBlockedIps", greaterThanOrEqualTo(1)));
    }

    @Test
    void shouldRejectInvalidIpv4MalformedIpv6AndNonHexFileHash() throws Exception {
        // Invalid hostname instead of IP
        AlertIngestRequest badIp = new AlertIngestRequest(
                "SURICATA", "PORT_SCAN", "not-an-ip-address", "dmz-fw-01", null, Severity.MEDIUM, "invalid ip"
        );
        mockMvc.perform(post("/api/v1/alerts")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(badIp)))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.details.sourceIp").exists());

        // Malformed IPv6 (colons only) must be rejected offline
        AlertIngestRequest badIpv6 = new AlertIngestRequest(
                "SURICATA", "PORT_SCAN", ":::::::", "dmz-fw-01", null, Severity.MEDIUM, "invalid ipv6"
        );
        mockMvc.perform(post("/api/v1/alerts")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(badIpv6)))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.details.sourceIp").exists());

        // Valid IPv6 address must be accepted
        AlertIngestRequest validIpv6 = new AlertIngestRequest(
                "SURICATA", "PORT_SCAN", "2001:db8::8a2e:370:7334", "dmz-fw-01", null, Severity.LOW, "valid ipv6"
        );
        mockMvc.perform(post("/api/v1/alerts")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(validIpv6)))
                .andExpect(status().isCreated());

        // Path traversal attempt in fileHash (Anti-SSRF) must be rejected
        AlertIngestRequest traversalHash = new AlertIngestRequest(
                "EDR", "MALWARE_DETECTED", "194.26.135.10", "wkst-01", "../ip_addresses/127.0.0.1", Severity.CRITICAL, "ssrf test"
        );
        mockMvc.perform(post("/api/v1/alerts")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(traversalHash)))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.details.fileHash").exists());
    }

    @Test
    void shouldPreventBlockingProtectedAndLoopbackIpsAntiSelfDos() throws Exception {
        BlockIpRequest loopbackReq = new BlockIpRequest(
                "127.0.0.1", "Spoofed loopback", "iptables-drop", null, null, 24
        );
        mockMvc.perform(post("/api/v1/blacklist")
                        .header("X-API-Key", TEST_API_KEY)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(loopbackReq)))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.message", containsString("Anti-Self-DoS")));

        BlockIpRequest dnsReq = new BlockIpRequest(
                "8.8.8.8", "Spoofed public DNS", "fortigate-edge-ips", null, null, 24
        );
        mockMvc.perform(post("/api/v1/blacklist")
                        .header("X-API-Key", TEST_API_KEY)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(dnsReq)))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.message", containsString("Anti-Self-DoS")));
    }
}
