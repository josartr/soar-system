package com.soar.ingest.dto;

import com.soar.ingest.model.Severity;
import com.soar.ingest.validation.ValidIpAddress;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

public record AlertIngestRequest(
        @NotBlank(message = "sourceSystem is required (e.g., WAZUH, SURICATA, FORTIGATE, EDR)")
        @Size(max = 64)
        String sourceSystem,

        @NotBlank(message = "eventType is required (e.g., SSH_BRUTE_FORCE, PORT_SCAN, MALWARE_DETECTED)")
        @Size(max = 64)
        String eventType,

        @NotBlank(message = "sourceIp is required")
        @ValidIpAddress(message = "sourceIp must be a valid IPv4 or IPv6 address")
        String sourceIp,

        @Size(max = 128)
        String targetHost,

        @Size(max = 128)
        @Pattern(
                regexp = "^$|^[a-fA-F0-9]{32,128}$",
                message = "fileHash must be a valid hexadecimal hash (MD5, SHA-1, SHA-256, or SHA-512)"
        )
        String fileHash,

        @NotNull(message = "severity is required (LOW, MEDIUM, HIGH, CRITICAL)")
        Severity severity,

        @Size(max = 4000)
        String rawLog
) {}
