package com.soar.ingest.repository;

import com.soar.ingest.model.Incident;
import com.soar.ingest.model.IncidentStatus;
import com.soar.ingest.model.Severity;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.List;
import java.util.UUID;

public interface IncidentRepository extends JpaRepository<Incident, UUID> {

    @Query("""
        SELECT i FROM Incident i
        WHERE (:status IS NULL OR i.status = :status)
          AND (:severity IS NULL OR i.severity = :severity)
          AND (:sourceIp IS NULL OR i.sourceIp = :sourceIp)
          AND (:eventType IS NULL OR i.eventType = :eventType)
        ORDER BY i.createdAt DESC
        """)
    Page<Incident> findFiltered(
            @Param("status") IncidentStatus status,
            @Param("severity") Severity severity,
            @Param("sourceIp") String sourceIp,
            @Param("eventType") String eventType,
            Pageable pageable
    );

    List<Incident> findByStatusOrderByCreatedAtAsc(IncidentStatus status);

    long countByStatus(IncidentStatus status);

    long countBySeverity(Severity severity);

    @Query("SELECT AVG(i.riskScore) FROM Incident i WHERE i.riskScore IS NOT NULL")
    Double findAverageRiskScore();

    @Query("SELECT AVG(i.processingTimeMs) FROM Incident i WHERE i.processingTimeMs IS NOT NULL")
    Double findAverageProcessingTimeMs();

    @Query("""
        SELECT i.sourceIp, COUNT(i) AS cnt
        FROM Incident i
        GROUP BY i.sourceIp
        ORDER BY cnt DESC
        """)
    List<Object[]> findTopSourceIps(Pageable pageable);
}
