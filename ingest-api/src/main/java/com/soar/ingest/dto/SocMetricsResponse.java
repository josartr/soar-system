package com.soar.ingest.dto;

import java.util.List;
import java.util.Map;

public record SocMetricsResponse(
        long totalIncidents,
        Map<String, Long> byStatus,
        Map<String, Long> bySeverity,
        long activeBlockedIps,
        double averageRiskScore,
        double averageAutomationTimeMs,
        double automationRatePercent,
        List<TopAttacker> topAttackers
) {
    public record TopAttacker(String ipAddress, long incidentCount) {}
}
