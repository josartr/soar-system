package com.soar.ingest.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.soar.ingest.dto.AlertIngestRequest;
import com.soar.ingest.model.Severity;
import org.springframework.stereotype.Service;

/**
 * Translates native SIEM and IDS/IPS webhook payloads (Wazuh Manager, Suricata EVE JSON)
 * into normalized SOAR AlertIngestRequest objects for real-world deployments.
 */
@Service
public class WebhookParserService {

    /**
     * Parses a native Wazuh Integrator / Active Response JSON alert.
     * Expected structure matches Wazuh /var/ossec/logs/alerts/alerts.json.
     */
    public AlertIngestRequest parseWazuhAlert(JsonNode root) {
        if (root == null || !root.isObject()) {
            throw new IllegalArgumentException("Invalid Wazuh JSON payload");
        }

        JsonNode rule = root.path("rule");
        int level = rule.path("level").asInt(5);
        Severity severity = mapWazuhLevel(level);

        String srcIp = firstNonBlank(
                root.path("data").path("srcip").asText(null),
                root.path("data").path("src_ip").asText(null),
                root.path("srcip").asText(null)
        );
        if (srcIp == null) {
            throw new IllegalArgumentException("Wazuh alert missing data.srcip / source IP field");
        }

        String agentName = firstNonBlank(
                root.path("agent").path("name").asText(null),
                root.path("predecoder").path("hostname").asText(null),
                "wazuh-agent"
        );

        String sha256 = firstNonBlank(
                root.path("syscheck").path("sha256_after").asText(null),
                root.path("data").path("sha256").asText(null)
        );
        if (sha256 != null && !sha256.matches("^[a-fA-F0-9]{32,128}$")) {
            sha256 = null;
        }

        String eventType = inferWazuhEventType(rule, sha256);
        String ruleId = rule.path("id").asText("0000");
        String description = rule.path("description").asText("Wazuh security rule triggered");
        String fullLog = firstNonBlank(
                root.path("full_log").asText(null),
                String.format("[Wazuh Rule %s - L%d] %s", ruleId, level, description)
        );

        return new AlertIngestRequest(
                "WAZUH",
                eventType,
                srcIp.trim(),
                truncate(agentName, 128),
                sha256,
                severity,
                truncate(fullLog, 4000)
        );
    }

    /**
     * Parses a native Suricata EVE JSON alert event.
     */
    public AlertIngestRequest parseSuricataEve(JsonNode root) {
        if (root == null || !root.isObject()) {
            throw new IllegalArgumentException("Invalid Suricata EVE JSON payload");
        }

        String srcIp = firstNonBlank(
                root.path("src_ip").asText(null),
                root.path("source_ip").asText(null)
        );
        if (srcIp == null) {
            throw new IllegalArgumentException("Suricata EVE payload missing src_ip");
        }

        JsonNode alert = root.path("alert");
        int suricataSev = alert.path("severity").asInt(2);
        Severity severity = switch (suricataSev) {
            case 1 -> Severity.CRITICAL;
            case 2 -> Severity.HIGH;
            case 3 -> Severity.MEDIUM;
            default -> Severity.LOW;
        };

        String signature = alert.path("signature").asText("Suricata IDS Signature Match");
        String category = alert.path("category").asText("");
        String destIp = firstNonBlank(root.path("dest_ip").asText(null), root.path("in_iface").asText(null), "perimeter-sensor");
        int destPort = root.path("dest_port").asInt(0);

        String eventType = inferSuricataEventType(signature, category);
        String rawLog = String.format(
                "SURICATA EVE [gid:%d sid:%d rev:%d] %s (%s) %s -> %s%s",
                alert.path("gid").asInt(1),
                alert.path("signature_id").asInt(0),
                alert.path("rev").asInt(1),
                signature,
                category.isBlank() ? "IDS" : category,
                srcIp,
                destIp,
                destPort > 0 ? ":" + destPort : ""
        );

        return new AlertIngestRequest(
                "SURICATA",
                eventType,
                srcIp.trim(),
                truncate(destIp, 128),
                null,
                severity,
                truncate(rawLog, 4000)
        );
    }

    private static Severity mapWazuhLevel(int level) {
        if (level >= 12) return Severity.CRITICAL;
        if (level >= 9) return Severity.HIGH;
        if (level >= 5) return Severity.MEDIUM;
        return Severity.LOW;
    }

    private static String inferWazuhEventType(JsonNode rule, String sha256) {
        if (sha256 != null) {
            return "MALWARE_DETECTED";
        }
        StringBuilder groupsAndDesc = new StringBuilder();
        groupsAndDesc.append(rule.path("description").asText("")).append(" ");
        JsonNode groups = rule.path("groups");
        if (groups.isArray()) {
            groups.forEach(g -> groupsAndDesc.append(g.asText("")).append(" "));
        }
        String text = groupsAndDesc.toString().toLowerCase();

        if (text.contains("ssh") || text.contains("authentication_failed") || text.contains("brute")) {
            return "SSH_BRUTE_FORCE";
        }
        if (text.contains("malware") || text.contains("rootcheck") || text.contains("trojan") || text.contains("virus")) {
            return "MALWARE_DETECTED";
        }
        if (text.contains("sql") || text.contains("sqli") || text.contains("web")) {
            return "WAF_SQLI_ATTEMPT";
        }
        if (text.contains("scan") || text.contains("recon")) {
            return "PORT_SCAN";
        }
        return "SUSPICIOUS_IP";
    }

    private static String inferSuricataEventType(String signature, String category) {
        String combined = (signature + " " + category).toLowerCase();
        if (combined.contains("sql") || combined.contains("injection") || combined.contains("xss")) {
            return "WAF_SQLI_ATTEMPT";
        }
        if (combined.contains("ssh") || combined.contains("brute")) {
            return "SSH_BRUTE_FORCE";
        }
        if (combined.contains("scan") || combined.contains("nmap") || combined.contains("recon")) {
            return "PORT_SCAN";
        }
        if (combined.contains("malware") || combined.contains("trojan") || combined.contains("c2") || combined.contains("ransom")) {
            return "MALWARE_DETECTED";
        }
        return "IPS_SIGNATURE_MATCH";
    }

    private static String firstNonBlank(String... candidates) {
        for (String c : candidates) {
            if (c != null && !c.isBlank() && !"null".equalsIgnoreCase(c.trim())) {
                return c.trim();
            }
        }
        return null;
    }

    private static String truncate(String value, int maxLen) {
        if (value == null) return null;
        return value.length() <= maxLen ? value : value.substring(0, maxLen);
    }
}
