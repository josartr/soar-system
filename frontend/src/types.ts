export type Severity = 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL'
export type IncidentStatus = 'OPEN' | 'TRIAGED' | 'CONTAINED' | 'FALSE_POSITIVE' | 'CLOSED'

export interface AuditLog {
  id: string
  incidentId: string | null
  actor: string
  action: string
  details: string
  createdAt: string
}

export interface Incident {
  id: string
  sourceSystem: string
  eventType: string
  sourceIp: string
  targetHost: string | null
  fileHash: string | null
  severity: Severity
  status: IncidentStatus
  riskScore: number | null
  playbookId: string | null
  playbookName: string | null
  matchedRule: string | null
  mitreTechnique: string | null
  rawLog: string | null
  enrichmentJson: string | null
  actionsTakenJson: string | null
  processingTimeMs: number | null
  createdAt: string
  updatedAt: string
  auditTrail: AuditLog[]
}

export interface PagedIncidents {
  content: Incident[]
  totalElements: number
  totalPages: number
  number: number
  size: number
}

export interface BlockedIp {
  id: string
  ipAddress: string
  reason: string
  firewallProfile: string
  firewallCommand: string
  incidentId: string | null
  active: boolean
  blockedAt: string
  expiresAt: string | null
}

export interface SocMetrics {
  totalIncidents: number
  byStatus: Record<string, number>
  bySeverity: Record<string, number>
  activeBlockedIps: number
  averageRiskScore: number
  averageAutomationTimeMs: number
  automationRatePercent: number
  topAttackers: { ipAddress: string; incidentCount: number }[]
}

export interface PlaybookSummary {
  id: string
  name: string
  version: string
  description: string
  file: string
  mitre_attack: {
    tactic?: string
    technique_id?: string
    technique_name?: string
  }
  trigger: {
    event_types?: string[]
    source_systems?: string[]
  }
  rules: {
    name: string
    min_score: number
    max_score: number
    target_status: string
    actions: string[]
  }[]
}

export interface ThreatIntelPayload {
  mode: string
  ip_address: string
  abuseipdb_confidence: number
  abuseipdb_reports: number
  country_code: string
  isp: string
  is_tor: boolean
  virustotal_malicious: number
  virustotal_total: number
  virustotal_score: number
  file_hash_verdict: string | null
  categories: string[]
  cached?: boolean
}

export interface EngineStatus {
  status: string
  service: string
  threat_intel_mode: string
  live_keys_configured: {
    abuseipdb: boolean
    virustotal: boolean
  }
  webhooks_configured: {
    discord: boolean
    slack: boolean
  }
  cache_ttl_seconds: number
  cache_entries: number
  protected_ips: string[]
  playbooks_loaded: number
}
