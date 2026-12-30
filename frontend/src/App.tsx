import { FormEvent, useCallback, useEffect, useState } from 'react'
import {
  Activity,
  AlertTriangle,
  Ban,
  BookOpen,
  CheckCircle2,
  Clock,
  Flame,
  Play,
  Plus,
  RefreshCw,
  Search,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  X,
  Zap,
} from 'lucide-react'
import { api } from './api'
import { BlockedIp, Incident, IncidentStatus, PlaybookSummary, Severity, SocMetrics } from './types'

type Tab = 'incidents' | 'blacklist' | 'playbooks'

const STATUS_BADGE: Record<IncidentStatus, string> = {
  OPEN: 'bg-sky-500/15 text-sky-300 border-sky-500/30',
  TRIAGED: 'bg-amber-500/15 text-amber-300 border-amber-500/30',
  CONTAINED: 'bg-rose-500/15 text-rose-300 border-rose-500/30',
  FALSE_POSITIVE: 'bg-slate-500/20 text-slate-300 border-slate-500/30',
  CLOSED: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30',
}

const SEVERITY_BADGE: Record<Severity, string> = {
  LOW: 'bg-slate-700/60 text-slate-200',
  MEDIUM: 'bg-amber-500/20 text-amber-300',
  HIGH: 'bg-orange-500/20 text-orange-300',
  CRITICAL: 'bg-rose-600/25 text-rose-300',
}

const QUICK_SIMULATIONS = [
  {
    label: 'SSH Brute Force (Tor → CONTAINED)',
    tone: 'border-rose-500/40 bg-rose-500/10 hover:bg-rose-500/20 text-rose-200',
    payload: {
      sourceSystem: 'WAZUH',
      eventType: 'SSH_BRUTE_FORCE',
      sourceIp: '185.220.101.45',
      targetHost: 'rhel9-bastion-01',
      severity: 'HIGH' as Severity,
      rawLog: 'sshd[9821]: Failed password for invalid user root from 185.220.101.45 port 52190 ssh2 (34 attempts in 60s)',
    },
  },
  {
    label: 'FortiGate Port Scan (→ TRIAGED)',
    tone: 'border-amber-500/40 bg-amber-500/10 hover:bg-amber-500/20 text-amber-200',
    payload: {
      sourceSystem: 'FORTIGATE',
      eventType: 'PORT_SCAN',
      sourceIp: '91.240.118.172',
      targetHost: 'fg-edge-fw-01',
      severity: 'MEDIUM' as Severity,
      rawLog: 'type=utm subtype=ips action=detected srcip=91.240.118.172 dstport=443 attack=TCP.SYN.PortScan',
    },
  },
  {
    label: 'EDR WannaCry Hash (→ CONTAINED)',
    tone: 'border-fuchsia-500/40 bg-fuchsia-500/10 hover:bg-fuchsia-500/20 text-fuchsia-200',
    payload: {
      sourceSystem: 'EDR',
      eventType: 'MALWARE_DETECTED',
      sourceIp: '194.26.135.10',
      targetHost: 'wkst-finance-04',
      fileHash: 'ed01ebfbc9eb5bbea545af4d01bf5f1071661840480439c6e5babe8e080e41aa',
      severity: 'CRITICAL' as Severity,
      rawLog: 'EDR: WannaCry SHA-256 matched on dropper.exe communicating with C2 194.26.135.10',
    },
  },
  {
    label: 'Internal SSH Mistype (→ FALSE_POSITIVE)',
    tone: 'border-emerald-500/40 bg-emerald-500/10 hover:bg-emerald-500/20 text-emerald-200',
    payload: {
      sourceSystem: 'LINUX_AUTH',
      eventType: 'SSH_BRUTE_FORCE',
      sourceIp: '10.0.12.40',
      targetHost: 'rhel9-app-02',
      severity: 'LOW' as Severity,
      rawLog: 'sshd[4102]: Failed password for devops from 10.0.12.40 (3 attempts)',
    },
  },
  {
    label: 'Anti-Self-DoS Guard (Spoofed 8.8.8.8)',
    tone: 'border-sky-500/40 bg-sky-500/10 hover:bg-sky-500/20 text-sky-200',
    payload: {
      sourceSystem: 'EDR',
      eventType: 'MALWARE_DETECTED',
      sourceIp: '8.8.8.8',
      targetHost: 'dns-relay-01',
      fileHash: '275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f',
      severity: 'CRITICAL' as Severity,
      rawLog: 'Spoofed source IP 8.8.8.8 with EICAR SHA-256 payload attempting to trigger DNS self-blackhole',
    },
  },
]

function riskColor(score: number | null): string {
  if (score === null) return 'text-slate-400'
  if (score > 70) return 'text-rose-400'
  if (score >= 30) return 'text-amber-400'
  return 'text-emerald-400'
}

function safeJsonParse<T>(raw: string | null): T | null {
  if (!raw) return null
  try {
    return JSON.parse(raw) as T
  } catch {
    return null
  }
}

export default function App() {
  const [tab, setTab] = useState<Tab>('incidents')
  const [metrics, setMetrics] = useState<SocMetrics | null>(null)
  const [incidents, setIncidents] = useState<Incident[]>([])
  const [blacklist, setBlacklist] = useState<BlockedIp[]>([])
  const [playbooks, setPlaybooks] = useState<PlaybookSummary[]>([])
  const [selectedIncident, setSelectedIncident] = useState<Incident | null>(null)

  const [statusFilter, setStatusFilter] = useState('')
  const [severityFilter, setSeverityFilter] = useState('')
  const [ipFilter, setIpFilter] = useState('')
  const [autoRefresh, setAutoRefresh] = useState(true)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [simulating, setSimulating] = useState<string | null>(null)
  const [showCustomForm, setShowCustomForm] = useState(false)

  // Custom Alert Builder state for live demos
  const [customSource, setCustomSource] = useState('SURICATA')
  const [customEvent, setCustomEvent] = useState('WAF_SQLI_ATTEMPT')
  const [customIp, setCustomIp] = useState('45.155.205.233')
  const [customHost, setCustomHost] = useState('api-gateway-dmz')
  const [customHash, setCustomHash] = useState('')
  const [customSeverity, setCustomSeverity] = useState<Severity>('CRITICAL')
  const [customLog, setCustomLog] = useState(
    'ET WEB_SERVER SQL Injection UNION SELECT attempt from 45.155.205.233 -> /api/login'
  )

  const fetchAll = useCallback(async () => {
    setLoading(true)
    setError(null)
    try {
      const [m, incPage, bl] = await Promise.all([
        api.getMetrics(),
        api.listIncidents({
          status: statusFilter || undefined,
          severity: severityFilter || undefined,
          sourceIp: ipFilter.trim() || undefined,
          size: 50,
        }),
        api.listBlacklist(),
      ])
      setMetrics(m)
      setIncidents(incPage.content)
      setBlacklist(bl)

      try {
        const pb = await api.listPlaybooks()
        setPlaybooks(pb.playbooks)
      } catch {
        // Engine may still be starting; keep existing playbooks
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to connect to Mini-SOAR API')
    } finally {
      setLoading(false)
    }
  }, [statusFilter, severityFilter, ipFilter])

  useEffect(() => {
    fetchAll()
  }, [fetchAll])

  useEffect(() => {
    if (!autoRefresh) return
    const timer = setInterval(fetchAll, 5000)
    return () => clearInterval(timer)
  }, [autoRefresh, fetchAll])

  const openIncident = async (id: string) => {
    try {
      const detail = await api.getIncident(id)
      setSelectedIncident(detail)
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load incident details')
    }
  }

  const handleSimulate = async (sim: (typeof QUICK_SIMULATIONS)[number]) => {
    setSimulating(sim.label)
    setError(null)
    try {
      await api.ingestAlert(sim.payload)
      setTimeout(fetchAll, 800)
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to ingest simulated alert')
    } finally {
      setSimulating(null)
    }
  }

  const handleRunAttackWave = async () => {
    setSimulating('wave')
    setError(null)
    try {
      for (const sim of QUICK_SIMULATIONS) {
        await api.ingestAlert(sim.payload)
      }
      setTimeout(fetchAll, 1000)
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to run attack wave')
    } finally {
      setSimulating(null)
    }
  }

  const handleCustomSubmit = async (e: FormEvent) => {
    e.preventDefault()
    setSimulating('custom')
    setError(null)
    try {
      await api.ingestAlert({
        sourceSystem: customSource,
        eventType: customEvent,
        sourceIp: customIp.trim(),
        targetHost: customHost.trim() || undefined,
        fileHash: customHash.trim() || undefined,
        severity: customSeverity,
        rawLog: customLog.trim() || undefined,
      })
      setShowCustomForm(false)
      setTimeout(fetchAll, 800)
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Validation error submitting custom alert')
    } finally {
      setSimulating(null)
    }
  }

  const handleStatusOverride = async (id: string, status: IncidentStatus) => {
    try {
      const updated = await api.updateIncidentStatus(id, status, `Analyst marked incident as ${status} via SOC UI`)
      setSelectedIncident(updated)
      fetchAll()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to update status')
    }
  }

  const handleReprocess = async (id: string) => {
    try {
      await api.reprocessIncident(id)
      setTimeout(async () => {
        const refreshed = await api.getIncident(id)
        setSelectedIncident(refreshed)
        fetchAll()
      }, 900)
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to reprocess incident')
    }
  }

  const handleUnblock = async (id: string) => {
    try {
      await api.unblockIp(id)
      fetchAll()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to unblock IP')
    }
  }

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100">
      {/* Header */}
      <header className="sticky top-0 z-20 border-b border-slate-800/80 bg-slate-950/90 backdrop-blur">
        <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-4 px-6 py-4">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-emerald-500/15 ring-1 ring-emerald-500/30">
              <Shield className="h-5 w-5 text-emerald-400" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <h1 className="text-lg font-semibold tracking-tight text-white">Mini-SOAR Command Center</h1>
                <span className="rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 font-mono text-[10px] font-medium text-emerald-300">
                  SOC v1.1 · Hardened
                </span>
              </div>
              <p className="text-xs text-slate-400">
                Spring Boot 3 Ingest API · FastAPI Playbook Engine · PostgreSQL 16 Audit Trail
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2.5">
            <button
              onClick={() => setShowCustomForm((v) => !v)}
              className="flex items-center gap-1.5 rounded-lg border border-violet-500/40 bg-violet-500/10 px-3 py-1.5 text-xs font-medium text-violet-200 transition hover:bg-violet-500/20"
            >
              <Plus className="h-3.5 w-3.5" />
              Custom Alert
            </button>
            <button
              onClick={() => setAutoRefresh((v) => !v)}
              className={`flex items-center gap-2 rounded-lg border px-3 py-1.5 text-xs font-medium transition ${
                autoRefresh
                  ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-300'
                  : 'border-slate-700 bg-slate-900 text-slate-400'
              }`}
            >
              <Activity className={`h-3.5 w-3.5 ${autoRefresh ? 'animate-pulse' : ''}`} />
              Live Poll: {autoRefresh ? 'ON' : 'OFF'}
            </button>
            <button
              onClick={fetchAll}
              disabled={loading}
              className="flex items-center gap-2 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800 disabled:opacity-50"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
              Refresh
            </button>
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-7xl space-y-6 px-6 py-6">
        {error && (
          <div className="flex items-center justify-between rounded-xl border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-sm text-rose-200">
            <span className="flex items-center gap-2">
              <AlertTriangle className="h-4 w-4 shrink-0" />
              {error}
            </span>
            <button onClick={() => setError(null)} className="text-rose-300 hover:text-white">
              <X className="h-4 w-4" />
            </button>
          </div>
        )}

        {/* Quick Simulator Bar */}
        <section className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
          <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-slate-300">
              <Zap className="h-4 w-4 text-amber-400" />
              Live SOAR Attack &amp; Guardrail Simulator
            </div>
            <button
              disabled={simulating !== null}
              onClick={handleRunAttackWave}
              className="flex items-center gap-1.5 rounded-lg bg-emerald-600/20 px-3 py-1.5 text-xs font-semibold text-emerald-300 ring-1 ring-emerald-500/40 transition hover:bg-emerald-600/30 disabled:opacity-50"
            >
              <Play className="h-3.5 w-3.5" />
              {simulating === 'wave' ? 'Dispatching 5 Scenarios...' : 'Run Full SOC Demo Wave (5 Scenarios)'}
            </button>
          </div>
          <div className="flex flex-wrap gap-2">
            {QUICK_SIMULATIONS.map((sim) => (
              <button
                key={sim.label}
                disabled={simulating !== null}
                onClick={() => handleSimulate(sim)}
                className={`rounded-lg border px-3 py-1.5 text-xs font-medium transition disabled:opacity-50 ${sim.tone}`}
              >
                {simulating === sim.label ? 'Sending...' : `+ ${sim.label}`}
              </button>
            ))}
          </div>

          {showCustomForm && (
            <form onSubmit={handleCustomSubmit} className="mt-4 border-t border-slate-800 pt-4">
              <div className="mb-2.5 text-xs font-semibold text-violet-300">
                Custom Webhook Payload Builder (POST /api/v1/alerts)
              </div>
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-3 lg:grid-cols-6">
                <div>
                  <label className="mb-1 block text-[11px] text-slate-400">Source System</label>
                  <select
                    value={customSource}
                    onChange={(e) => setCustomSource(e.target.value)}
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-200"
                  >
                    <option value="WAZUH">WAZUH</option>
                    <option value="SURICATA">SURICATA</option>
                    <option value="FORTIGATE">FORTIGATE</option>
                    <option value="EDR">EDR</option>
                    <option value="LINUX_AUTH">LINUX_AUTH</option>
                  </select>
                </div>
                <div>
                  <label className="mb-1 block text-[11px] text-slate-400">Event Type</label>
                  <select
                    value={customEvent}
                    onChange={(e) => setCustomEvent(e.target.value)}
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-200"
                  >
                    <option value="SSH_BRUTE_FORCE">SSH_BRUTE_FORCE</option>
                    <option value="PORT_SCAN">PORT_SCAN</option>
                    <option value="WAF_SQLI_ATTEMPT">WAF_SQLI_ATTEMPT</option>
                    <option value="MALWARE_DETECTED">MALWARE_DETECTED</option>
                  </select>
                </div>
                <div>
                  <label className="mb-1 block text-[11px] text-slate-400">Source IP (IPv4/IPv6)</label>
                  <input
                    value={customIp}
                    onChange={(e) => setCustomIp(e.target.value)}
                    placeholder="e.g. 45.155.205.233"
                    required
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-xs text-emerald-300"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-[11px] text-slate-400">Target Host</label>
                  <input
                    value={customHost}
                    onChange={(e) => setCustomHost(e.target.value)}
                    placeholder="api-gateway-dmz"
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-xs text-slate-200"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-[11px] text-slate-400">Severity</label>
                  <select
                    value={customSeverity}
                    onChange={(e) => setCustomSeverity(e.target.value as Severity)}
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-200"
                  >
                    <option value="LOW">LOW</option>
                    <option value="MEDIUM">MEDIUM</option>
                    <option value="HIGH">HIGH</option>
                    <option value="CRITICAL">CRITICAL</option>
                  </select>
                </div>
                <div>
                  <label className="mb-1 block text-[11px] text-slate-400">SHA-256 Hash (Optional)</label>
                  <input
                    value={customHash}
                    onChange={(e) => setCustomHash(e.target.value)}
                    placeholder="64-char hex"
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-xs text-slate-200"
                  />
                </div>
              </div>
              <div className="mt-3 flex flex-wrap items-center gap-3">
                <input
                  value={customLog}
                  onChange={(e) => setCustomLog(e.target.value)}
                  placeholder="Raw SIEM/Firewall log line..."
                  className="min-w-[260px] flex-1 rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 font-mono text-xs text-slate-300"
                />
                <button
                  type="submit"
                  disabled={simulating !== null}
                  className="rounded-lg bg-violet-600 px-4 py-1.5 text-xs font-semibold text-white transition hover:bg-violet-500 disabled:opacity-50"
                >
                  {simulating === 'custom' ? 'Dispatching...' : 'Dispatch Alert'}
                </button>
              </div>
            </form>
          )}
        </section>

        {/* KPI Cards */}
        <section className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-5">
          <KpiCard
            title="Total Incidents"
            value={metrics ? String(metrics.totalIncidents) : '—'}
            sub="Ingested & audited"
            icon={<ShieldAlert className="h-4 w-4 text-sky-400" />}
          />
          <KpiCard
            title="Auto-Contained"
            value={metrics ? String(metrics.byStatus.CONTAINED ?? 0) : '—'}
            sub="High-risk threats (>70)"
            icon={<ShieldCheck className="h-4 w-4 text-rose-400" />}
          />
          <KpiCard
            title="Active Blocklist"
            value={metrics ? String(metrics.activeBlockedIps) : '—'}
            sub="Firewall / IPS entries"
            icon={<Ban className="h-4 w-4 text-orange-400" />}
          />
          <KpiCard
            title="Avg Automation MTTR"
            value={metrics ? `${metrics.averageAutomationTimeMs} ms` : '—'}
            sub="End-to-end playbook speed"
            icon={<Clock className="h-4 w-4 text-emerald-400" />}
          />
          <KpiCard
            title="Automation Rate"
            value={metrics ? `${metrics.automationRatePercent}%` : '—'}
            sub={`Avg Risk Score: ${metrics?.averageRiskScore ?? 0}/100`}
            icon={<CheckCircle2 className="h-4 w-4 text-violet-400" />}
          />
        </section>

        {/* SOC Telemetry Strip: Top Attackers & Pipeline Breakdown */}
        {metrics && metrics.totalIncidents > 0 && (
          <section className="grid grid-cols-1 gap-4 lg:grid-cols-2">
            <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-4">
              <div className="mb-3 flex items-center justify-between text-xs font-semibold uppercase tracking-wider text-slate-400">
                <span>SOAR Decision Distribution</span>
                <span className="font-mono text-[11px] text-slate-500">
                  Noise Reduced: {metrics.byStatus.FALSE_POSITIVE ?? 0} FP
                </span>
              </div>
              <div className="grid grid-cols-5 gap-2 text-center text-xs">
                {(['OPEN', 'TRIAGED', 'CONTAINED', 'FALSE_POSITIVE', 'CLOSED'] as IncidentStatus[]).map((st) => (
                  <div key={st} className="rounded-lg border border-slate-800/80 bg-slate-950/70 p-2.5">
                    <div className="truncate font-mono text-[10px] text-slate-400">{st}</div>
                    <div className="mt-1 text-lg font-bold text-white">{metrics.byStatus[st] ?? 0}</div>
                  </div>
                ))}
              </div>
            </div>

            <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-4">
              <div className="mb-3 flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-slate-400">
                <Flame className="h-3.5 w-3.5 text-rose-400" />
                Top Threat Actors (Source IPs)
              </div>
              <div className="flex flex-wrap gap-2">
                {metrics.topAttackers.map((att) => (
                  <button
                    key={att.ipAddress}
                    onClick={() => {
                      setTab('incidents')
                      setIpFilter((prev) => (prev === att.ipAddress ? '' : att.ipAddress))
                    }}
                    className={`flex items-center gap-2 rounded-lg border px-3 py-2 font-mono text-xs transition ${
                      ipFilter === att.ipAddress
                        ? 'border-emerald-500/50 bg-emerald-500/15 text-emerald-200'
                        : 'border-slate-800 bg-slate-950/80 text-slate-200 hover:border-slate-700'
                    }`}
                  >
                    <span className="text-emerald-300">{att.ipAddress}</span>
                    <span className="rounded bg-slate-800 px-1.5 py-0.5 text-[10px] text-slate-300">
                      {att.incidentCount}x
                    </span>
                  </button>
                ))}
              </div>
            </div>
          </section>
        )}

        {/* Navigation Tabs */}
        <div className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-800 pb-3">
          <div className="flex gap-2">
            <TabButton active={tab === 'incidents'} onClick={() => setTab('incidents')}>
              <ShieldAlert className="h-4 w-4" />
              Incidents ({incidents.length})
            </TabButton>
            <TabButton active={tab === 'blacklist'} onClick={() => setTab('blacklist')}>
              <Ban className="h-4 w-4" />
              Containment Blacklist ({blacklist.filter((b) => b.active).length})
            </TabButton>
            <TabButton active={tab === 'playbooks'} onClick={() => setTab('playbooks')}>
              <BookOpen className="h-4 w-4" />
              YAML Playbooks ({playbooks.length})
            </TabButton>
          </div>

          {tab === 'incidents' && (
            <div className="flex flex-wrap items-center gap-2">
              <div className="relative">
                <Search className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-slate-500" />
                <input
                  value={ipFilter}
                  onChange={(e) => setIpFilter(e.target.value)}
                  placeholder="Filter by IP..."
                  className="w-36 rounded-lg border border-slate-700 bg-slate-900 py-1.5 pl-8 pr-2.5 font-mono text-xs text-slate-200 placeholder:text-slate-500"
                />
              </div>
              <select
                value={statusFilter}
                onChange={(e) => setStatusFilter(e.target.value)}
                className="rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs text-slate-200"
              >
                <option value="">All Statuses</option>
                <option value="OPEN">OPEN</option>
                <option value="TRIAGED">TRIAGED</option>
                <option value="CONTAINED">CONTAINED</option>
                <option value="FALSE_POSITIVE">FALSE_POSITIVE</option>
                <option value="CLOSED">CLOSED</option>
              </select>
              <select
                value={severityFilter}
                onChange={(e) => setSeverityFilter(e.target.value)}
                className="rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs text-slate-200"
              >
                <option value="">All Severities</option>
                <option value="CRITICAL">CRITICAL</option>
                <option value="HIGH">HIGH</option>
                <option value="MEDIUM">MEDIUM</option>
                <option value="LOW">LOW</option>
              </select>
            </div>
          )}
        </div>

        {/* Tab 1: Incidents Table */}
        {tab === 'incidents' && (
          <div className="overflow-hidden rounded-xl border border-slate-800 bg-slate-900/50">
            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead className="border-b border-slate-800 bg-slate-900 text-xs uppercase text-slate-400">
                  <tr>
                    <th className="px-4 py-3">Timestamp</th>
                    <th className="px-4 py-3">Source</th>
                    <th className="px-4 py-3">Event Type</th>
                    <th className="px-4 py-3">Source IP</th>
                    <th className="px-4 py-3">Severity</th>
                    <th className="px-4 py-3">Risk Score</th>
                    <th className="px-4 py-3">MITRE / Playbook</th>
                    <th className="px-4 py-3">Status</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/80">
                  {incidents.length === 0 ? (
                    <tr>
                      <td colSpan={8} className="px-4 py-10 text-center text-slate-500">
                        No incidents match current filters. Click &ldquo;Run Full SOC Demo Wave&rdquo; above to test the live SOAR pipeline.
                      </td>
                    </tr>
                  ) : (
                    incidents.map((inc) => (
                      <tr
                        key={inc.id}
                        onClick={() => openIncident(inc.id)}
                        className="cursor-pointer transition hover:bg-slate-800/60"
                      >
                        <td className="whitespace-nowrap px-4 py-3 font-mono text-xs text-slate-400">
                          {new Date(inc.createdAt).toLocaleTimeString()}
                        </td>
                        <td className="px-4 py-3 font-mono text-xs text-slate-300">{inc.sourceSystem}</td>
                        <td className="px-4 py-3 font-medium text-white">{inc.eventType}</td>
                        <td className="px-4 py-3 font-mono text-xs text-emerald-300">{inc.sourceIp}</td>
                        <td className="px-4 py-3">
                          <span className={`rounded px-2 py-0.5 text-xs font-semibold ${SEVERITY_BADGE[inc.severity]}`}>
                            {inc.severity}
                          </span>
                        </td>
                        <td className={`px-4 py-3 font-mono text-sm font-bold ${riskColor(inc.riskScore)}`}>
                          {inc.riskScore !== null ? `${inc.riskScore}/100` : 'Pending...'}
                        </td>
                        <td className="max-w-[220px] truncate px-4 py-3 text-xs text-slate-300">
                          {inc.mitreTechnique ? (
                            <span className="mr-1.5 rounded bg-violet-500/20 px-1.5 py-0.5 font-mono text-[10px] text-violet-300">
                              {inc.mitreTechnique.split(' ')[0]}
                            </span>
                          ) : null}
                          {inc.playbookName || '—'}
                        </td>
                        <td className="px-4 py-3">
                          <span className={`rounded-full border px-2.5 py-0.5 text-xs font-medium ${STATUS_BADGE[inc.status]}`}>
                            {inc.status}
                          </span>
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>
        )}

        {/* Tab 2: Containment Blacklist */}
        {tab === 'blacklist' && (
          <div className="overflow-hidden rounded-xl border border-slate-800 bg-slate-900/50">
            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead className="border-b border-slate-800 bg-slate-900 text-xs uppercase text-slate-400">
                  <tr>
                    <th className="px-4 py-3">IP Address</th>
                    <th className="px-4 py-3">Profile</th>
                    <th className="px-4 py-3">Generated Firewall Command</th>
                    <th className="px-4 py-3">TTL Expires</th>
                    <th className="px-4 py-3">State</th>
                    <th className="px-4 py-3">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/80">
                  {blacklist.length === 0 ? (
                    <tr>
                      <td colSpan={6} className="px-4 py-10 text-center text-slate-500">
                        No IPs currently blocked. Trigger a high-risk external alert (&gt;70 score) to test automated containment.
                      </td>
                    </tr>
                  ) : (
                    blacklist.map((entry) => (
                      <tr key={entry.id} className="hover:bg-slate-800/40">
                        <td className="px-4 py-3 font-mono text-xs font-semibold text-rose-300">{entry.ipAddress}</td>
                        <td className="px-4 py-3 font-mono text-xs text-slate-300">{entry.firewallProfile}</td>
                        <td className="max-w-md truncate px-4 py-3 font-mono text-xs text-emerald-300" title={entry.firewallCommand}>
                          {entry.firewallCommand}
                        </td>
                        <td className="whitespace-nowrap px-4 py-3 font-mono text-xs text-slate-400">
                          {entry.expiresAt ? new Date(entry.expiresAt).toLocaleString() : 'Permanent'}
                        </td>
                        <td className="px-4 py-3">
                          <span
                            className={`rounded-full px-2.5 py-0.5 text-xs font-medium ${
                              entry.active
                                ? 'bg-rose-500/15 text-rose-300'
                                : 'bg-slate-700/60 text-slate-400'
                            }`}
                          >
                            {entry.active ? 'BLOCKED' : 'RELEASED'}
                          </span>
                        </td>
                        <td className="px-4 py-3">
                          {entry.active && (
                            <button
                              onClick={() => handleUnblock(entry.id)}
                              className="rounded border border-slate-700 bg-slate-800 px-2.5 py-1 text-xs text-slate-200 hover:bg-slate-700"
                            >
                              Unblock
                            </button>
                          )}
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>
        )}

        {/* Tab 3: YAML Playbooks */}
        {tab === 'playbooks' && (
          <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
            {playbooks.map((pb) => (
              <div key={pb.id} className="flex flex-col justify-between rounded-xl border border-slate-800 bg-slate-900/60 p-5">
                <div className="space-y-3">
                  <div className="flex items-start justify-between gap-2">
                    <div>
                      <span className="font-mono text-xs text-emerald-400">{pb.file}</span>
                      <h3 className="mt-1 text-base font-semibold text-white">{pb.name}</h3>
                    </div>
                    {pb.mitre_attack?.technique_id && (
                      <span className="rounded bg-violet-500/20 px-2 py-0.5 font-mono text-xs text-violet-300">
                        {pb.mitre_attack.technique_id}
                      </span>
                    )}
                  </div>
                  <p className="text-xs leading-relaxed text-slate-400">{pb.description}</p>
                  <div className="flex flex-wrap gap-1.5">
                    {pb.trigger.event_types?.map((evt) => (
                      <span key={evt} className="rounded bg-slate-800 px-2 py-0.5 font-mono text-[11px] text-sky-300">
                        {evt}
                      </span>
                    ))}
                  </div>
                </div>

                <div className="mt-4 space-y-2 border-t border-slate-800 pt-3">
                  <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-500">Decision Rules</div>
                  {pb.rules.map((r) => (
                    <div key={r.name} className="rounded-lg bg-slate-950/70 p-2.5 text-xs">
                      <div className="flex items-center justify-between">
                        <span className="font-mono text-slate-300">
                          Score {r.min_score}–{r.max_score}
                        </span>
                        <span className="font-semibold text-emerald-300">→ {r.target_status}</span>
                      </div>
                      <div className="mt-1 text-[11px] text-slate-400">
                        Actions: {r.actions.join(', ') || 'log_only'}
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            ))}
          </div>
        )}
      </main>

      {/* Incident Detail Modal */}
      {selectedIncident && (
        <IncidentModal
          incident={selectedIncident}
          onClose={() => setSelectedIncident(null)}
          onUpdateStatus={handleStatusOverride}
          onReprocess={handleReprocess}
        />
      )}
    </div>
  )
}

function KpiCard({ title, value, sub, icon }: { title: string; value: string; sub: string; icon: React.ReactNode }) {
  return (
    <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
      <div className="flex items-center justify-between text-xs font-medium text-slate-400">
        <span>{title}</span>
        {icon}
      </div>
      <div className="mt-2 text-2xl font-bold tracking-tight text-white">{value}</div>
      <div className="mt-1 text-xs text-slate-500">{sub}</div>
    </div>
  )
}

function TabButton({ active, onClick, children }: { active: boolean; onClick: () => void; children: React.ReactNode }) {
  return (
    <button
      onClick={onClick}
      className={`flex items-center gap-2 rounded-lg px-3.5 py-2 text-xs font-medium transition ${
        active
          ? 'bg-emerald-500/15 text-emerald-300 ring-1 ring-emerald-500/30'
          : 'text-slate-400 hover:bg-slate-900 hover:text-slate-200'
      }`}
    >
      {children}
    </button>
  )
}

function IncidentModal({
  incident,
  onClose,
  onUpdateStatus,
  onReprocess,
}: {
  incident: Incident
  onClose: () => void
  onUpdateStatus: (id: string, status: IncidentStatus) => void
  onReprocess: (id: string) => void
}) {
  const intel = safeJsonParse<Record<string, unknown>>(incident.enrichmentJson)
  const actions = safeJsonParse<Array<{ action_type: string; status: string; details: Record<string, unknown> }>>(
    incident.actionsTakenJson
  )

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4 backdrop-blur-sm">
      <div className="max-h-[90vh] w-full max-w-3xl overflow-y-auto rounded-2xl border border-slate-800 bg-slate-900 p-6 shadow-2xl">
        <div className="flex items-start justify-between border-b border-slate-800 pb-4">
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <span className={`rounded px-2 py-0.5 text-xs font-semibold ${SEVERITY_BADGE[incident.severity]}`}>
                {incident.severity}
              </span>
              <span className={`rounded-full border px-2.5 py-0.5 text-xs font-medium ${STATUS_BADGE[incident.status]}`}>
                {incident.status}
              </span>
              {incident.mitreTechnique && (
                <span className="rounded bg-violet-500/20 px-2 py-0.5 font-mono text-xs text-violet-300">
                  MITRE {incident.mitreTechnique}
                </span>
              )}
            </div>
            <h2 className="mt-2 text-lg font-bold text-white">
              {incident.eventType} — <span className="font-mono text-emerald-300">{incident.sourceIp}</span>
            </h2>
            <p className="font-mono text-xs text-slate-400">ID: {incident.id}</p>
          </div>
          <button onClick={onClose} className="rounded-lg p-1.5 text-slate-400 hover:bg-slate-800 hover:text-white">
            <X className="h-5 w-5" />
          </button>
        </div>

        <div className="mt-4 grid grid-cols-2 gap-3 text-xs sm:grid-cols-4">
          <div className="rounded-lg bg-slate-950/70 p-3">
            <div className="text-slate-500">Risk Score</div>
            <div className={`mt-1 font-mono text-lg font-bold ${riskColor(incident.riskScore)}`}>
              {incident.riskScore ?? '—'}/100
            </div>
          </div>
          <div className="rounded-lg bg-slate-950/70 p-3">
            <div className="text-slate-500">Source System</div>
            <div className="mt-1 font-mono font-semibold text-slate-200">{incident.sourceSystem}</div>
          </div>
          <div className="rounded-lg bg-slate-950/70 p-3">
            <div className="text-slate-500">Target Host</div>
            <div className="mt-1 font-mono text-slate-200">{incident.targetHost || 'N/A'}</div>
          </div>
          <div className="rounded-lg bg-slate-950/70 p-3">
            <div className="text-slate-500">Automation Time</div>
            <div className="mt-1 font-mono text-emerald-300">
              {incident.processingTimeMs ? `${incident.processingTimeMs} ms` : '—'}
            </div>
          </div>
        </div>

        {incident.rawLog && (
          <div className="mt-4">
            <div className="mb-1.5 flex items-center gap-1.5 text-xs font-semibold text-slate-400">
              <Terminal className="h-3.5 w-3.5" /> Raw Security Log
            </div>
            <pre className="overflow-x-auto rounded-lg border border-slate-800 bg-slate-950 p-3 font-mono text-xs text-slate-300">
              {incident.rawLog}
            </pre>
          </div>
        )}

        {intel && (
          <div className="mt-4">
            <div className="mb-1.5 text-xs font-semibold text-slate-400">Threat Intelligence Enrichment</div>
            <pre className="overflow-x-auto rounded-lg border border-slate-800 bg-slate-950 p-3 font-mono text-xs text-sky-300">
              {JSON.stringify(intel, null, 2)}
            </pre>
          </div>
        )}

        {actions && actions.length > 0 && (
          <div className="mt-4">
            <div className="mb-1.5 text-xs font-semibold text-slate-400">
              Automated Playbook Actions ({incident.playbookName} · {incident.matchedRule})
            </div>
            <div className="space-y-2">
              {actions.map((act, idx) => (
                <div key={idx} className="rounded-lg border border-slate-800 bg-slate-950 p-3 text-xs">
                  <div className="flex items-center justify-between">
                    <span className="font-mono font-semibold text-emerald-300">{act.action_type}</span>
                    <span
                      className={`rounded px-2 py-0.5 font-mono text-[11px] uppercase ${
                        act.status === 'skipped_protected'
                          ? 'bg-sky-500/20 text-sky-300 ring-1 ring-sky-500/40'
                          : 'bg-slate-800 text-slate-300'
                      }`}
                    >
                      {act.status}
                    </span>
                  </div>
                  <pre className="mt-1.5 overflow-x-auto font-mono text-[11px] text-slate-400">
                    {JSON.stringify(act.details, null, 2)}
                  </pre>
                </div>
              ))}
            </div>
          </div>
        )}

        {incident.auditTrail && incident.auditTrail.length > 0 && (
          <div className="mt-4">
            <div className="mb-1.5 text-xs font-semibold text-slate-400">Immutable Audit Timeline</div>
            <div className="space-y-1.5">
              {incident.auditTrail.map((log) => (
                <div key={log.id} className="flex items-start gap-3 rounded-lg bg-slate-950/60 px-3 py-2 text-xs">
                  <span className="shrink-0 font-mono text-[11px] text-slate-500">
                    {new Date(log.createdAt).toLocaleTimeString()}
                  </span>
                  <span className="shrink-0 font-mono text-emerald-400">[{log.actor}]</span>
                  <span className="text-slate-300">{log.details}</span>
                </div>
              ))}
            </div>
          </div>
        )}

        <div className="mt-6 flex flex-wrap items-center justify-between gap-2 border-t border-slate-800 pt-4">
          <button
            onClick={() => onReprocess(incident.id)}
            className="flex items-center gap-1.5 rounded-lg border border-violet-500/40 bg-violet-500/10 px-3 py-1.5 text-xs font-medium text-violet-300 hover:bg-violet-500/20"
          >
            <RefreshCw className="h-3.5 w-3.5" />
            Re-run Playbook
          </button>
          <div className="flex flex-wrap gap-2">
            <button
              onClick={() => onUpdateStatus(incident.id, 'CLOSED')}
              className="rounded-lg bg-emerald-600/20 px-3 py-1.5 text-xs font-medium text-emerald-300 ring-1 ring-emerald-500/40 hover:bg-emerald-600/30"
            >
              Mark Closed
            </button>
            <button
              onClick={() => onUpdateStatus(incident.id, 'FALSE_POSITIVE')}
              className="rounded-lg bg-slate-700/50 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-700"
            >
              Mark False Positive
            </button>
            <button
              onClick={() => onUpdateStatus(incident.id, 'OPEN')}
              className="rounded-lg bg-sky-600/20 px-3 py-1.5 text-xs font-medium text-sky-300 ring-1 ring-sky-500/40 hover:bg-sky-600/30"
            >
              Reopen
            </button>
          </div>
        </div>
      </div>
    </div>
  )
}
