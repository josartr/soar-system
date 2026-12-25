package com.soar.ingest.model;

import jakarta.persistence.*;
import java.time.OffsetDateTime;
import java.util.UUID;

@Entity
@Table(name = "blocked_ips")
public class BlockedIp {

    @Id
    @Column(nullable = false, updatable = false)
    private UUID id;

    @Column(name = "ip_address", nullable = false, unique = true, length = 64)
    private String ipAddress;

    @Column(nullable = false, length = 512)
    private String reason;

    @Column(name = "firewall_profile", nullable = false, length = 128)
    private String firewallProfile;

    @Column(name = "firewall_command", nullable = false, length = 512)
    private String firewallCommand;

    @Column(name = "incident_id")
    private UUID incidentId;

    @Column(nullable = false)
    private boolean active = true;

    @Column(name = "blocked_at", nullable = false)
    private OffsetDateTime blockedAt;

    @Column(name = "expires_at")
    private OffsetDateTime expiresAt;

    @PrePersist
    public void prePersist() {
        if (this.id == null) {
            this.id = UUID.randomUUID();
        }
        if (this.blockedAt == null) {
            this.blockedAt = OffsetDateTime.now();
        }
    }

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }

    public String getIpAddress() { return ipAddress; }
    public void setIpAddress(String ipAddress) { this.ipAddress = ipAddress; }

    public String getReason() { return reason; }
    public void setReason(String reason) { this.reason = reason; }

    public String getFirewallProfile() { return firewallProfile; }
    public void setFirewallProfile(String firewallProfile) { this.firewallProfile = firewallProfile; }

    public String getFirewallCommand() { return firewallCommand; }
    public void setFirewallCommand(String firewallCommand) { this.firewallCommand = firewallCommand; }

    public UUID getIncidentId() { return incidentId; }
    public void setIncidentId(UUID incidentId) { this.incidentId = incidentId; }

    public boolean isActive() { return active; }
    public void setActive(boolean active) { this.active = active; }

    public OffsetDateTime getBlockedAt() { return blockedAt; }
    public void setBlockedAt(OffsetDateTime blockedAt) { this.blockedAt = blockedAt; }

    public OffsetDateTime getExpiresAt() { return expiresAt; }
    public void setExpiresAt(OffsetDateTime expiresAt) { this.expiresAt = expiresAt; }
}
