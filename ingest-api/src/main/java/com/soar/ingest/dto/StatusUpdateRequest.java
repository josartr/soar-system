package com.soar.ingest.dto;

import com.soar.ingest.model.IncidentStatus;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;

public record StatusUpdateRequest(
        @NotNull
        IncidentStatus status,

        @Size(max = 128)
        String actor,

        @Size(max = 512)
        String note
) {}
