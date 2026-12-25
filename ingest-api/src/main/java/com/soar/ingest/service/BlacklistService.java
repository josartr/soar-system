package com.soar.ingest.service;

import com.soar.ingest.dto.BlockIpRequest;
import com.soar.ingest.exception.ResourceNotFoundException;
import com.soar.ingest.model.AuditLog;
import com.soar.ingest.model.BlockedIp;
import com.soar.ingest.repository.AuditLogRepository;
import com.soar.ingest.repository.BlockedIpRepository;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.OffsetDateTime;
import java.util.List;
import java.util.UUID;

@Service
public class BlacklistService {

    private final BlockedIpRepository blockedIpRepository;
    private final AuditLogRepository auditLogRepository;

    public BlacklistService(BlockedIpRepository blockedIpRepository, AuditLogRepository auditLogRepository) {
        this.blockedIpRepository = blockedIpRepository;
        this.auditLogRepository = auditLogRepository;
    }

    @Transactional(readOnly = true)
    public List<BlockedIp> listAll(boolean activeOnly) {
        return activeOnly
                ? blockedIpRepository.findByActiveTrueOrderByBlockedAtDesc()
                : blockedIpRepository.findAllByOrderByBlockedAtDesc();
    }

    @Transactional
    public BlockedIp blockIp(BlockIpRequest request) {
        String ip = request.ipAddress().trim();
        int durationHours = request.durationHours() != null ? request.durationHours() : 24;
        String profile = (request.firewallProfile() == null || request.firewallProfile().isBlank())
                ? "iptables-drop"
                : request.firewallProfile().trim();
        String command = (request.firewallCommand() == null || request.firewallCommand().isBlank())
                ? String.format("iptables -A INPUT -s %s -j DROP", ip)
                : request.firewallCommand().trim();

        BlockedIp entry = blockedIpRepository.findByIpAddress(ip).orElseGet(BlockedIp::new);
        entry.setIpAddress(ip);
        entry.setReason(request.reason().trim());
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
}
