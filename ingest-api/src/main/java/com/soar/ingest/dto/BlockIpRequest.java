package com.soar.ingest.dto;

import com.soar.ingest.validation.ValidIpAddress;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

import java.util.UUID;

public record BlockIpRequest(
        @NotBlank
        @ValidIpAddress(message = "ipAddress must be a valid IPv4 or IPv6 address")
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
        @Max(8760)
        Integer durationHours
) {}
