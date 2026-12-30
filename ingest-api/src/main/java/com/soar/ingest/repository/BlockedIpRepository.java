package com.soar.ingest.repository;

import com.soar.ingest.model.BlockedIp;
import org.springframework.data.jpa.repository.JpaRepository;

import java.time.OffsetDateTime;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface BlockedIpRepository extends JpaRepository<BlockedIp, UUID> {

    Optional<BlockedIp> findByIpAddress(String ipAddress);

    List<BlockedIp> findByActiveTrueOrderByBlockedAtDesc();

    List<BlockedIp> findAllByOrderByBlockedAtDesc();

    List<BlockedIp> findByActiveTrueAndExpiresAtBefore(OffsetDateTime now);

    long countByActiveTrue();
}
