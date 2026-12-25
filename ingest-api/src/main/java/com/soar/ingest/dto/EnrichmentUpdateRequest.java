package com.soar.ingest.dto;

import com.soar.ingest.model.IncidentStatus;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotNull;

public record EnrichmentUpdateRequest(
        @NotNull @Min(0) @Max(100)
        Integer riskScore,

        @NotNull
        IncidentStatus status,

        String playbookId,
        String playbookName,
        String matchedRule,
        String mitreTechnique,
        String enrichmentJson,
        String actionsTakenJson,
        Long processingTimeMs,
        String summaryNote
) {}
