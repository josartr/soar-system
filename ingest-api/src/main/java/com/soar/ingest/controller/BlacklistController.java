package com.soar.ingest.controller;

import com.soar.ingest.dto.BlockIpRequest;
import com.soar.ingest.model.BlockedIp;
import com.soar.ingest.service.BlacklistService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.List;
import java.util.UUID;
import java.util.stream.Collectors;

@RestController
@RequestMapping("/api/v1/blacklist")
@Tag(name = "Containment Blacklist", description = "Automated firewall/IPS IP blocklist and External Dynamic List (EDL) feed")
public class BlacklistController {

    private final BlacklistService blacklistService;

    public BlacklistController(BlacklistService blacklistService) {
        this.blacklistService = blacklistService;
    }

    @GetMapping
    @Operation(summary = "List blocked IPs")
    public ResponseEntity<List<BlockedIp>> listBlockedIps(
            @RequestParam(defaultValue = "false") boolean activeOnly
    ) {
        return ResponseEntity.ok(blacklistService.listAll(activeOnly));
    }

    @GetMapping(value = "/feed.txt", produces = MediaType.TEXT_PLAIN_VALUE)
    @Operation(
            summary = "External Dynamic List (EDL) Firewall Threat Feed",
            description = "Plain-text IP feed (one active blocked IP per line) consumable directly by FortiGate Threat Feeds, Palo Alto EDL, pfSense pfBlockerNG, and Linux ipset/nftables."
    )
    public ResponseEntity<String> getExternalDynamicListFeed() {
        String body = blacklistService.listAll(true).stream()
                .map(BlockedIp::getIpAddress)
                .distinct()
                .collect(Collectors.joining("\n"));
        return ResponseEntity.ok(body.isEmpty() ? "" : body + "\n");
    }

    @PostMapping
    @Operation(
            summary = "Block an IP address (Internal SOAR Action)",
            description = "Protected by X-API-Key and Anti-Self-DoS guardrails. Adds or refreshes an IP address in the containment blocklist."
    )
    public ResponseEntity<BlockedIp> blockIp(
            @RequestHeader(value = "X-API-Key", required = false) String apiKey,
            @Valid @RequestBody BlockIpRequest request
    ) {
        return ResponseEntity.status(HttpStatus.CREATED).body(blacklistService.blockIp(apiKey, request));
    }

    @DeleteMapping("/{id}")
    @Operation(summary = "Unblock an IP address", description = "Marks an IP address as inactive in the containment blocklist and logs the action.")
    public ResponseEntity<BlockedIp> unblockIp(@PathVariable UUID id) {
        return ResponseEntity.ok(blacklistService.unblockIp(id));
    }
}
