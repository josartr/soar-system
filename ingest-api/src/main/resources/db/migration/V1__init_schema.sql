-- ==============================================================================
-- V1: Initial Mini-SOAR PostgreSQL Schema
-- ==============================================================================

CREATE TABLE incidents (
    id                  UUID PRIMARY KEY,
    source_system       VARCHAR(64)  NOT NULL,
    event_type          VARCHAR(64)  NOT NULL,
    source_ip           VARCHAR(64)  NOT NULL,
    target_host         VARCHAR(128),
    file_hash           VARCHAR(128),
    severity            VARCHAR(20)  NOT NULL,
    status              VARCHAR(32)  NOT NULL,
    risk_score          INTEGER,
    playbook_id         VARCHAR(128),
    playbook_name       VARCHAR(256),
    matched_rule        VARCHAR(256),
    mitre_technique     VARCHAR(64),
    raw_log             TEXT,
    enrichment_json     TEXT,
    actions_taken_json  TEXT,
    processing_time_ms  BIGINT,
    created_at          TIMESTAMP WITH TIME ZONE NOT NULL,
    updated_at          TIMESTAMP WITH TIME ZONE NOT NULL
);

CREATE INDEX idx_incidents_status     ON incidents (status);
CREATE INDEX idx_incidents_severity   ON incidents (severity);
CREATE INDEX idx_incidents_source_ip  ON incidents (source_ip);
CREATE INDEX idx_incidents_created_at ON incidents (created_at DESC);

CREATE TABLE blocked_ips (
    id                UUID PRIMARY KEY,
    ip_address        VARCHAR(64)  NOT NULL UNIQUE,
    reason            VARCHAR(512) NOT NULL,
    firewall_profile  VARCHAR(128) NOT NULL,
    firewall_command  VARCHAR(512) NOT NULL,
    incident_id       UUID REFERENCES incidents(id) ON DELETE SET NULL,
    active            BOOLEAN      NOT NULL DEFAULT TRUE,
    blocked_at        TIMESTAMP WITH TIME ZONE NOT NULL,
    expires_at        TIMESTAMP WITH TIME ZONE
);

CREATE INDEX idx_blocked_ips_active ON blocked_ips (active);

CREATE TABLE audit_logs (
    id           UUID PRIMARY KEY,
    incident_id  UUID REFERENCES incidents(id) ON DELETE CASCADE,
    actor        VARCHAR(128) NOT NULL,
    action       VARCHAR(128) NOT NULL,
    details      TEXT,
    created_at   TIMESTAMP WITH TIME ZONE NOT NULL
);

CREATE INDEX idx_audit_logs_incident_id ON audit_logs (incident_id);
CREATE INDEX idx_audit_logs_created_at  ON audit_logs (created_at DESC);
