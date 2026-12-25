package com.soar.ingest.repository;

import com.soar.ingest.model.AuditLog;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface AuditLogRepository extends JpaRepository<AuditLog, UUID> {

    List<AuditLog> findByIncidentIdOrderByCreatedAtAsc(UUID incidentId);

    List<AuditLog> findTop50ByOrderByCreatedAtDesc();
}
