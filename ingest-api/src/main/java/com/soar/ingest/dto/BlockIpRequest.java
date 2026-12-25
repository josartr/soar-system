package com.soar.ingest.dto;

import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

import java.util.UUID;

public record BlockIpRequest(
        @NotBlank
        @Pattern(
                regexp = "^((25[0-5]|(2[0-4]|1\\d|[1-9]|)\\d)\\.?\\b){4}$|^([0-9a-fA-F:]+)$",
                message = "ipAddress must be a valid IPv4 or IPv6 address"
        )
        String ipAddress,

        @NotBlank
        @Size(max = 512)
        String reason,

        @Size(max = 128)
        String firewallProfile,

        @Size(max = 512)
        String firewallCommand,

        UUID incidentId,

        @Min(1)
        Integer durationHours
) {}
