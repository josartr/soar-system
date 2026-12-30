package com.soar.ingest.service;

import com.soar.ingest.dto.BlockIpRequest;
import com.soar.ingest.exception.ResourceNotFoundException;
import com.soar.ingest.model.AuditLog;
import com.soar.ingest.model.BlockedIp;
import com.soar.ingest.repository.AuditLogRepository;
import com.soar.ingest.repository.BlockedIpRepository;
import com.soar.ingest.security.ApiKeyValidator;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.net.InetAddress;
import java.time.OffsetDateTime;
import java.util.Arrays;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;

@Service
public class BlacklistService {

    private static final Logger log = LoggerFactory.getLogger(BlacklistService.class);

    private final BlockedIpRepository blockedIpRepository;
    private final AuditLogRepository auditLogRepository;
    private final ApiKeyValidator apiKeyValidator;
    private final Set<String> protectedIps;

    public BlacklistService(
            BlockedIpRepository blockedIpRepository,
            AuditLogRepository auditLogRepository,
            ApiKeyValidator apiKeyValidator,
            @Value("${soar.security.protected-ips:127.0.0.1,::1,0.0.0.0,8.8.8.8,8.8.4.4,1.1.1.1}") String protectedIpsRaw
    ) {
        this.blockedIpRepository = blockedIpRepository;
        this.auditLogRepository = auditLogRepository;
        this.apiKeyValidator = apiKeyValidator;
        this.protectedIps = Arrays.stream(protectedIpsRaw.split(","))
                .map(String::trim)
                .filter(s -> !s.isEmpty())
                .collect(Collectors.toUnmodifiableSet());
    }

    @Transactional(readOnly = true)
    public List<BlockedIp> listAll(boolean activeOnly) {
        return activeOnly
                ? blockedIpRepository.findByActiveTrueOrderByBlockedAtDesc()
                : blockedIpRepository.findAllByOrderByBlockedAtDesc();
    }

    @Transactional
    public BlockedIp blockIp(String apiKey, BlockIpRequest request) {
        apiKeyValidator.validate(apiKey);

        String ip = sanitizeSingleLine(request.ipAddress());
        enforceAntiSelfDosGuardrail(ip);

        int durationHours = request.durationHours() != null ? request.durationHours() : 24;
        String profile = (request.firewallProfile() == null || request.firewallProfile().isBlank())
                ? "iptables-drop"
                : sanitizeSingleLine(request.firewallProfile());
        String command = (request.firewallCommand() == null || request.firewallCommand().isBlank())
                ? String.format("iptables -A INPUT -s %s -j DROP", ip)
                : sanitizeSingleLine(request.firewallCommand());
        String reason = sanitizeSingleLine(request.reason());

        BlockedIp entry = blockedIpRepository.findByIpAddress(ip).orElseGet(BlockedIp::new);
        entry.setIpAddress(ip);
        entry.setReason(reason);
        entry.setFirewallProfile(profile);
        entry.setFirewallCommand(command);
        entry.setIncidentId(request.incidentId());
        entry.setActive(true);
        entry.setBlockedAt(OffsetDateTime.now());
        entry.setExpiresAt(OffsetDateTime.now().plusHours(durationHours));

        BlockedIp saved = blockedIpRepository.save(entry);

        auditLogRepository.save(new AuditLog(
                request.incidentId(),
                "soar-containment",
                "IP_BLOCKED",
                String.format("Blocked IP %s via profile '%s' (%dh): %s", ip, profile, durationHours, command)
        ));

        return saved;
    }

    @Transactional
    public BlockedIp unblockIp(UUID id) {
        BlockedIp entry = blockedIpRepository.findById(id)
                .orElseThrow(() -> new ResourceNotFoundException("Blocked IP entry not found: " + id));
        entry.setActive(false);
        BlockedIp saved = blockedIpRepository.save(entry);

        auditLogRepository.save(new AuditLog(
                entry.getIncidentId(),
                "soc-analyst",
                "IP_UNBLOCKED",
                String.format("Unblocked IP %s from containment blacklist", entry.getIpAddress())
        ));

        return saved;
    }

    /**
     * Automatically releases temporary containment rules once their TTL expires.
     */
    @Scheduled(fixedDelayString = "${soar.containment.expiration-check-ms:60000}")
    @Transactional
    public int expireOutdatedBlocks() {
        List<BlockedIp> expired = blockedIpRepository.findByActiveTrueAndExpiresAtBefore(OffsetDateTime.now());
        for (BlockedIp entry : expired) {
            entry.setActive(false);
            blockedIpRepository.save(entry);
            auditLogRepository.save(new AuditLog(
                    entry.getIncidentId(),
                    "soar-scheduler",
                    "IP_BLOCK_EXPIRED",
                    String.format("Containment TTL expired for IP %s; rule automatically released", entry.getIpAddress())
            ));
            log.info("Auto-expired containment rule for IP {}", entry.getIpAddress());
        }
        return expired.size();
    }

    private void enforceAntiSelfDosGuardrail(String ip) {
        if (protectedIps.contains(ip)) {
            throw new IllegalArgumentException(
                    "Refusing to block protected infrastructure IP (Anti-Self-DoS guardrail): " + ip
            );
        }
        try {
            InetAddress addr = InetAddress.getByName(ip);
            if (addr.isLoopbackAddress() || addr.isAnyLocalAddress()
                    || addr.isLinkLocalAddress() || addr.isMulticastAddress()) {
                throw new IllegalArgumentException(
                        "Refusing to block loopback/reserved IP range (Anti-Self-DoS guardrail): " + ip
                );
            }
        } catch (IllegalArgumentException ex) {
            throw ex;
        } catch (Exception ex) {
            throw new IllegalArgumentException("Invalid IP literal: " + ip);
        }
    }

    private static String sanitizeSingleLine(String input) {
        if (input == null) {
            return "";
        }
        return input.replace('\r', ' ').replace('\n', ' ').replace('\0', ' ').trim();
    }
}
