import { useCallback, useEffect, useState } from 'react'
import {
  Activity,
  AlertTriangle,
  Ban,
  BookOpen,
  Check,
  Copy,
  FlaskConical,
  Inbox,
  Moon,
  Network,
  RefreshCw,
  Search,
  Shield,
  Sun,
  X,
} from 'lucide-react'
import { api } from './api'
import { IncidentDrawer } from './components/IncidentDrawer'
import { IntegrationsView } from './components/IntegrationsView'
import { SimulatorDrawer } from './components/SimulatorDrawer'
import { BlockedIp, Incident, IncidentStatus, PlaybookSummary, Severity, SocMetrics } from './types'

type View = 'incidents' | 'blacklist' | 'playbooks' | 'integrations'
type Theme = 'dark' | 'light'

const STATUS_META: Record<IncidentStatus, { label: string; tone: string }> = {
  OPEN: { label: 'En Cola', tone: 'tone-info' },
  TRIAGED: { label: 'En Triage', tone: 'tone-warning' },
  CONTAINED: { label: 'Contenido', tone: 'tone-danger' },
  FALSE_POSITIVE: { label: 'Falso Positivo', tone: 'tone-neutral' },
  CLOSED: { label: 'Cerrado', tone: 'tone-success' },
}

const SEVERITY_META: Record<Severity, { label: string; tone: string }> = {
  LOW: { label: 'Baja', tone: 'tone-neutral' },
  MEDIUM: { label: 'Media', tone: 'tone-warning' },
  HIGH: { label: 'Alta', tone: 'tone-warning' },
  CRITICAL: { label: 'Crítica', tone: 'tone-danger' },
}

const VIEW_TITLE: Record<View, { title: string; subtitle: string }> = {
  incidents: {
    title: 'Cola Operativa de Incidentes',
    subtitle: 'Triage enriquecido con Threat Intelligence, scoring MITRE ATT&CK y trazabilidad forense',
  },
  blacklist: {
    title: 'Contención Perimetral & Feed EDL',
    subtitle: 'Direcciones IP bloqueadas activamente con expiración TTL y publicación para firewalls reales',
  },
  playbooks: {
    title: 'Playbooks Declarativos YAML',
    subtitle: 'Políticas de decisión automatizada mapeadas a tácticas y técnicas de MITRE ATT&CK',
  },
  integrations: {
    title: 'Conectores SIEM & Entorno Real',
    subtitle: 'Integración directa con Wazuh Manager, Suricata EVE, Linux SSH y Firewalls vía EDL',
  },
}

function scoreBarColor(score: number | null): string {
  if (score === null) return 'var(--text-muted)'
  if (score > 70) return 'var(--danger)'
  if (score >= 30) return 'var(--warning)'
  return 'var(--success)'
}

export default function App() {
  const [theme, setTheme] = useState<Theme>(() => {
    const saved = typeof window !== 'undefined' ? localStorage.getItem('soar-theme') : null
    return saved === 'light' ? 'light' : 'dark'
  })

  const [view, setView] = useState<View>('incidents')
  const [metrics, setMetrics] = useState<SocMetrics | null>(null)
  const [incidents, setIncidents] = useState<Incident[]>([])
  const [blacklist, setBlacklist] = useState<BlockedIp[]>([])
  const [playbooks, setPlaybooks] = useState<PlaybookSummary[]>([])
  const [selectedIncident, setSelectedIncident] = useState<Incident | null>(null)
  const [showSimulator, setShowSimulator] = useState(false)

  const [statusFilter, setStatusFilter] = useState<string>('')
  const [severityFilter, setSeverityFilter] = useState<string>('')
  const [ipFilter, setIpFilter] = useState<string>('')
  const [autoRefresh, setAutoRefresh] = useState(true)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [copiedId, setCopiedId] = useState<string | null>(null)

  useEffect(() => {
    document.documentElement.setAttribute('data-theme', theme)
    localStorage.setItem('soar-theme', theme)
  }, [theme])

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
          size: 40,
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
        // Keep previously loaded playbooks if engine is restarting
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'No se pudo conectar con la API de Mini-SOAR')
    } finally {
      setLoading(false)
    }
  }, [statusFilter, severityFilter, ipFilter])

  useEffect(() => {
    fetchAll()
  }, [fetchAll])

  useEffect(() => {
    if (!autoRefresh) return
    const timer = setInterval(fetchAll, 6000)
    return () => clearInterval(timer)
  }, [autoRefresh, fetchAll])

  const openIncident = async (id: string) => {
    try {
      const detail = await api.getIncident(id)
      setSelectedIncident(detail)
    } catch (err) {
      setError(err instanceof Error ? err.message : 'No se pudo cargar el detalle del incidente')
    }
  }

  const handleStatusUpdate = async (id: string, status: IncidentStatus, note: string) => {
    try {
      const updated = await api.updateIncidentStatus(id, status, note)
      setSelectedIncident(updated)
      fetchAll()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Error al actualizar el estado')
    }
  }

  const handleReprocess = async (id: string) => {
    try {
      await api.reprocessIncident(id)
      setTimeout(async () => {
        const refreshed = await api.getIncident(id)
        setSelectedIncident(refreshed)
        fetchAll()
      }, 850)
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Error al re-evaluar el incidente')
    }
  }

  const handleUnblock = async (id: string) => {
    try {
      await api.unblockIp(id)
      fetchAll()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Error al liberar la IP bloqueada')
    }
  }

  const copyText = (id: string, value: string) => {
    navigator.clipboard?.writeText(value)
    setCopiedId(id)
    setTimeout(() => setCopiedId(null), 1800)
  }

  const activeBlocksCount = blacklist.filter((b) => b.active).length
  const edlFeedUrl = `${typeof window !== 'undefined' ? window.location.origin : ''}/api/v1/blacklist/feed.txt`

  return (
    <div className="soc-shell">
      {/* Ergonomic Left Navigation Rail */}
      <aside className="soc-sidebar" aria-label="Navegación principal SOC">
        <div style={{ display: 'flex', flexDirection: 'column', gap: '22px' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '11px', padding: '4px 6px' }}>
            <div
              style={{
                width: '34px',
                height: '34px',
                borderRadius: '9px',
                background: 'var(--accent-soft)',
                color: 'var(--accent)',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                flexShrink: 0,
              }}
            >
              <Shield size={18} />
            </div>
            <div>
              <div style={{ fontSize: '0.93rem', fontWeight: 700, letterSpacing: '-0.01em' }}>Mini-SOAR</div>
              <div style={{ fontSize: '0.71rem', color: 'var(--text-muted)' }}>SOC Operations Center</div>
            </div>
          </div>

          <nav className="soc-nav-list" style={{ display: 'flex', flexDirection: 'column', gap: '4px' }}>
            <button
              id="nav-incidents"
              onClick={() => setView('incidents')}
              className={`soc-nav-item ${view === 'incidents' ? 'active' : ''}`}
            >
              <span style={{ display: 'flex', alignItems: 'center', gap: '9px' }}>
                <Inbox size={15} />
                Incidentes
              </span>
              <span className="soc-nav-count">{metrics?.totalIncidents ?? incidents.length}</span>
            </button>

            <button
              id="nav-blacklist"
              onClick={() => setView('blacklist')}
              className={`soc-nav-item ${view === 'blacklist' ? 'active' : ''}`}
            >
              <span style={{ display: 'flex', alignItems: 'center', gap: '9px' }}>
                <Ban size={15} />
                Contención &amp; EDL
              </span>
              <span className="soc-nav-count">{activeBlocksCount}</span>
            </button>

            <button
              id="nav-playbooks"
              onClick={() => setView('playbooks')}
              className={`soc-nav-item ${view === 'playbooks' ? 'active' : ''}`}
            >
              <span style={{ display: 'flex', alignItems: 'center', gap: '9px' }}>
                <BookOpen size={15} />
                Playbooks YAML
              </span>
              <span className="soc-nav-count">{playbooks.length}</span>
            </button>

            <button
              id="nav-integrations"
              onClick={() => setView('integrations')}
              className={`soc-nav-item ${view === 'integrations' ? 'active' : ''}`}
            >
              <span style={{ display: 'flex', alignItems: 'center', gap: '9px' }}>
                <Network size={15} />
                Conectores Reales
              </span>
            </button>
          </nav>
        </div>

        {/* Bottom Operational Health Footer */}
        <div
          className="soc-subsurface"
          style={{
            padding: '11px 12px',
            fontSize: '0.73rem',
            display: 'flex',
            flexDirection: 'column',
            gap: '4px',
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: '7px', fontWeight: 600 }}>
            <span
              style={{
                width: '7px',
                height: '7px',
                borderRadius: '999px',
                background: error ? 'var(--danger)' : 'var(--success)',
              }}
            />
            {error ? 'Revisar Conexión' : 'Pipeline Operativo'}
          </div>
          <div style={{ color: 'var(--text-muted)', fontSize: '0.7rem' }}>
            Threat Intel Híbrido · Anti-Self-DoS
          </div>
        </div>
      </aside>

      {/* Main Workspace */}
      <div className="soc-main">
        <header className="soc-topbar">
          <div>
            <h1 style={{ margin: 0, fontSize: '1.14rem', fontWeight: 700, letterSpacing: '-0.015em' }}>
              {VIEW_TITLE[view].title}
            </h1>
            <p style={{ margin: '2px 0 0', fontSize: '0.78rem', color: 'var(--text-secondary)' }}>
              {VIEW_TITLE[view].subtitle}
            </p>
          </div>

          <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
            <button
              id="open-simulator-btn"
              onClick={() => setShowSimulator(true)}
              className="soc-btn"
              title="Abrir emulador de webhooks Wazuh / Suricata y laboratorio SOC"
            >
              <FlaskConical size={14} style={{ color: 'var(--accent)' }} />
              Emulador SIEM
            </button>

            <button
              id="toggle-autorefresh-btn"
              onClick={() => setAutoRefresh((v) => !v)}
              className="soc-btn"
              title="Alternar actualización automática cada 6 segundos"
            >
              <Activity size={14} style={{ color: autoRefresh ? 'var(--success)' : 'var(--text-muted)' }} />
              Sync: {autoRefresh ? 'Activo' : 'Pausado'}
            </button>

            <button
              id="refresh-data-btn"
              onClick={fetchAll}
              disabled={loading}
              className="soc-btn"
              title="Actualizar datos ahora"
            >
              <RefreshCw size={14} className={loading ? 'animate-spin' : ''} />
            </button>

            <button
              id="toggle-theme-btn"
              onClick={() => setTheme((t) => (t === 'dark' ? 'light' : 'dark'))}
              className="soc-btn"
              title={theme === 'dark' ? 'Cambiar a modo claro diurno' : 'Cambiar a modo oscuro SOC'}
            >
              {theme === 'dark' ? <Sun size={14} /> : <Moon size={14} />}
              {theme === 'dark' ? 'Claro' : 'Oscuro'}
            </button>
          </div>
        </header>

        <main className="soc-content">
          {error && (
            <div
              className="soc-card"
              style={{
                padding: '12px 16px',
                borderLeft: '3px solid var(--danger)',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                gap: '12px',
                fontSize: '0.83rem',
              }}
            >
              <span style={{ display: 'flex', alignItems: 'center', gap: '8px', color: 'var(--danger)' }}>
                <AlertTriangle size={16} />
                {error}
              </span>
              <button onClick={() => setError(null)} className="soc-btn" style={{ padding: '4px 6px' }}>
                <X size={14} />
              </button>
            </div>
          )}

          {/* Calm, High-Signal KPI Strip */}
          <section
            style={{
              display: 'grid',
              gridTemplateColumns: 'repeat(auto-fit, minmax(205px, 1fr))',
              gap: '14px',
            }}
          >
            <MetricTile
              label="Incidentes Procesados"
              value={metrics ? String(metrics.totalIncidents) : '—'}
              detail={`Triage activo: ${metrics?.byStatus.TRIAGED ?? 0} · Ruido filtrado: ${
                metrics?.byStatus.FALSE_POSITIVE ?? 0
              }`}
            />
            <MetricTile
              label="Amenazas Contenidas"
              value={metrics ? String(metrics.byStatus.CONTAINED ?? 0) : '—'}
              detail={`Score promedio: ${metrics?.averageRiskScore ?? 0}/100`}
              accentColor="var(--danger)"
            />
            <MetricTile
              label="Feed EDL Perimetral"
              value={metrics ? `${metrics.activeBlockedIps} IPs` : '—'}
              detail="Publicadas en /blacklist/feed.txt"
              accentColor="var(--warning)"
            />
            <MetricTile
              label="Tiempo Medio (MTTR)"
              value={metrics ? `${metrics.averageAutomationTimeMs} ms` : '—'}
              detail={`Automatización: ${metrics?.automationRatePercent ?? 0}%`}
              accentColor="var(--accent)"
            />
          </section>

          {/* VIEW 1: INCIDENTS QUEUE */}
          {view === 'incidents' && (
            <>
              {/* Ergonomic Filter Bar */}
              <section
                className="soc-card"
                style={{
                  padding: '12px 16px',
                  display: 'flex',
                  flexWrap: 'wrap',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  gap: '12px',
                }}
              >
                <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', gap: '10px' }}>
                  <div style={{ position: 'relative' }}>
                    <Search
                      size={14}
                      style={{
                        position: 'absolute',
                        left: '10px',
                        top: '50%',
                        transform: 'translateY(-50%)',
                        color: 'var(--text-muted)',
                      }}
                    />
                    <input
                      id="filter-ip-input"
                      value={ipFilter}
                      onChange={(e) => setIpFilter(e.target.value)}
                      placeholder="Buscar IP origen..."
                      className="soc-input font-mono"
                      style={{ paddingLeft: '30px', width: '185px' }}
                    />
                  </div>

                  <div className="soc-segmented" role="group" aria-label="Filtrar por estado">
                    {[
                      { id: '', label: 'Todos' },
                      { id: 'CONTAINED', label: 'Contenidos' },
                      { id: 'TRIAGED', label: 'En Triage' },
                      { id: 'FALSE_POSITIVE', label: 'Falsos Positivos' },
                      { id: 'CLOSED', label: 'Cerrados' },
                    ].map((opt) => (
                      <button
                        key={opt.id || 'all'}
                        onClick={() => setStatusFilter(opt.id)}
                        className={`soc-segment-btn ${statusFilter === opt.id ? 'active' : ''}`}
                      >
                        {opt.label}
                      </button>
                    ))}
                  </div>
                </div>

                <div className="soc-segmented" role="group" aria-label="Filtrar por severidad">
                  {[
                    { id: '', label: 'Severidad: Todas' },
                    { id: 'CRITICAL', label: 'Crítica' },
                    { id: 'HIGH', label: 'Alta' },
                    { id: 'MEDIUM', label: 'Media' },
                    { id: 'LOW', label: 'Baja' },
                  ].map((opt) => (
                    <button
                      key={opt.id || 'all-sev'}
                      onClick={() => setSeverityFilter(opt.id)}
                      className={`soc-segment-btn ${severityFilter === opt.id ? 'active' : ''}`}
                    >
                      {opt.label}
                    </button>
                  ))}
                </div>
              </section>

              {/* Top Attackers Quick Filter Chips */}
              {metrics && metrics.topAttackers.length > 0 && (
                <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
                  <span style={{ fontSize: '0.74rem', color: 'var(--text-muted)', fontWeight: 500 }}>
                    Orígenes recurrentes:
                  </span>
                  {metrics.topAttackers.map((att) => {
                    const active = ipFilter === att.ipAddress
                    return (
                      <button
                        key={att.ipAddress}
                        onClick={() => setIpFilter(active ? '' : att.ipAddress)}
                        className="soc-btn font-mono tabular-nums"
                        style={{
                          padding: '3px 9px',
                          fontSize: '0.73rem',
                          borderColor: active ? 'var(--accent)' : undefined,
                          background: active ? 'var(--accent-soft)' : undefined,
                        }}
                      >
                        <span>{att.ipAddress}</span>
                        <span style={{ color: 'var(--text-muted)' }}>({att.incidentCount})</span>
                      </button>
                    )
                  })}
                </div>
              )}

              {/* Incidents Table */}
              <section className="soc-card" style={{ overflow: 'hidden' }}>
                <div style={{ overflowX: 'auto' }}>
                  <table className="soc-table">
                    <thead>
                      <tr>
                        <th>Hora</th>
                        <th>Conector</th>
                        <th>Evento Detectado</th>
                        <th>IP Origen / Destino</th>
                        <th>Severidad</th>
                        <th>Risk Score</th>
                        <th>Playbook / MITRE</th>
                        <th>Estado</th>
                      </tr>
                    </thead>
                    <tbody>
                      {incidents.length === 0 ? (
                        <tr>
                          <td
                            colSpan={8}
                            style={{ padding: '42px 20px', textAlign: 'center', color: 'var(--text-muted)' }}
                          >
                            No hay incidentes para los filtros seleccionados. Abre{' '}
                            <button
                              onClick={() => setShowSimulator(true)}
                              className="soc-btn"
                              style={{ display: 'inline-flex', marginLeft: '6px', padding: '4px 10px' }}
                            >
                              Emulador SIEM
                            </button>{' '}
                            o envía webhooks reales desde Wazuh / Suricata.
                          </td>
                        </tr>
                      ) : (
                        incidents.map((inc) => {
                          const st = STATUS_META[inc.status]
                          const sev = SEVERITY_META[inc.severity]
                          const isSelected = selectedIncident?.id === inc.id

                          return (
                            <tr
                              key={inc.id}
                              onClick={() => openIncident(inc.id)}
                              className={`clickable ${isSelected ? 'selected' : ''}`}
                            >
                              <td className="font-mono tabular-nums" style={{ fontSize: '0.76rem', color: 'var(--text-muted)' }}>
                                {new Date(inc.createdAt).toLocaleTimeString()}
                              </td>
                              <td>
                                <span className="soc-pill tone-neutral font-mono" style={{ fontSize: '0.7rem' }}>
                                  {inc.sourceSystem}
                                </span>
                              </td>
                              <td style={{ fontWeight: 600 }}>{inc.eventType}</td>
                              <td>
                                <div className="font-mono" style={{ fontSize: '0.8rem', fontWeight: 600 }}>
                                  {inc.sourceIp}
                                </div>
                                {inc.targetHost && (
                                  <div className="font-mono" style={{ fontSize: '0.7rem', color: 'var(--text-muted)' }}>
                                    → {inc.targetHost}
                                  </div>
                                )}
                              </td>
                              <td>
                                <span className={`soc-pill ${sev.tone}`}>{sev.label}</span>
                              </td>
                              <td style={{ minWidth: '125px' }}>
                                {inc.riskScore !== null ? (
                                  <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                                    <div className="soc-meter-track" style={{ width: '54px' }}>
                                      <div
                                        className="soc-meter-fill"
                                        style={{
                                          width: `${inc.riskScore}%`,
                                          background: scoreBarColor(inc.riskScore),
                                        }}
                                      />
                                    </div>
                                    <span
                                      className="font-mono tabular-nums"
                                      style={{ fontSize: '0.79rem', fontWeight: 700 }}
                                    >
                                      {inc.riskScore}
                                    </span>
                                  </div>
                                ) : (
                                  <span style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>Evaluando…</span>
                                )}
                              </td>
                              <td style={{ maxWidth: '230px' }}>
                                <div
                                  style={{
                                    display: 'flex',
                                    alignItems: 'center',
                                    gap: '6px',
                                    overflow: 'hidden',
                                    textOverflow: 'ellipsis',
                                    whiteSpace: 'nowrap',
                                  }}
                                >
                                  {inc.mitreTechnique && (
                                    <span className="font-mono" style={{ fontSize: '0.72rem', color: 'var(--accent)', fontWeight: 600 }}>
                                      {inc.mitreTechnique.split(' ')[0]}
                                    </span>
                                  )}
                                  <span
                                    style={{
                                      fontSize: '0.77rem',
                                      color: 'var(--text-secondary)',
                                      overflow: 'hidden',
                                      textOverflow: 'ellipsis',
                                    }}
                                  >
                                    {inc.playbookName || '—'}
                                  </span>
                                </div>
                              </td>
                              <td>
                                <span className={`soc-pill ${st.tone}`}>
                                  <span className="soc-dot" />
                                  {st.label}
                                </span>
                              </td>
                            </tr>
                          )
                        })
                      )}
                    </tbody>
                  </table>
                </div>
              </section>
            </>
          )}

          {/* VIEW 2: CONTAINMENT BLACKLIST & EDL FEED */}
          {view === 'blacklist' && (
            <>
              <section
                className="soc-card"
                style={{
                  padding: '14px 18px',
                  display: 'flex',
                  flexWrap: 'wrap',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  gap: '12px',
                }}
              >
                <div>
                  <div style={{ fontSize: '0.84rem', fontWeight: 600 }}>
                    External Dynamic List (EDL) para FortiGate / Palo Alto / pfSense / ipset
                  </div>
                  <div style={{ fontSize: '0.76rem', color: 'var(--text-secondary)' }}>
                    Endpoint plano actualizado automáticamente al bloquear o expirar IPs:{' '}
                    <code className="font-mono" style={{ color: 'var(--accent)' }}>
                      {edlFeedUrl}
                    </code>
                  </div>
                </div>
                <button
                  id="copy-edl-url-btn"
                  onClick={() => copyText('edl-url', edlFeedUrl)}
                  className="soc-btn"
                >
                  {copiedId === 'edl-url' ? <Check size={14} /> : <Copy size={14} />}
                  {copiedId === 'edl-url' ? 'URL Copiada' : 'Copiar URL EDL'}
                </button>
              </section>

              <section className="soc-card" style={{ overflow: 'hidden' }}>
                <div style={{ overflowX: 'auto' }}>
                  <table className="soc-table">
                    <thead>
                      <tr>
                        <th>Dirección IP</th>
                        <th>Perfil Firewall</th>
                        <th>Regla Generada</th>
                        <th>Expiración TTL</th>
                        <th>Estado</th>
                        <th>Acción</th>
                      </tr>
                    </thead>
                    <tbody>
                      {blacklist.length === 0 ? (
                        <tr>
                          <td colSpan={6} style={{ padding: '40px', textAlign: 'center', color: 'var(--text-muted)' }}>
                            No existen IPs bloqueadas actualmente.
                          </td>
                        </tr>
                      ) : (
                        blacklist.map((entry) => (
                          <tr key={entry.id}>
                            <td className="font-mono" style={{ fontWeight: 700, color: entry.active ? 'var(--danger)' : 'var(--text-muted)' }}>
                              {entry.ipAddress}
                            </td>
                            <td className="font-mono" style={{ fontSize: '0.77rem', color: 'var(--text-secondary)' }}>
                              {entry.firewallProfile}
                            </td>
                            <td style={{ maxWidth: '380px' }}>
                              <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                                <code
                                  className="font-mono"
                                  style={{
                                    fontSize: '0.73rem',
                                    color: 'var(--text-secondary)',
                                    overflow: 'hidden',
                                    textOverflow: 'ellipsis',
                                    whiteSpace: 'nowrap',
                                  }}
                                  title={entry.firewallCommand}
                                >
                                  {entry.firewallCommand}
                                </code>
                                <button
                                  onClick={() => copyText(entry.id, entry.firewallCommand)}
                                  className="soc-btn"
                                  style={{ padding: '3px 7px', fontSize: '0.68rem', flexShrink: 0 }}
                                >
                                  {copiedId === entry.id ? <Check size={11} /> : <Copy size={11} />}
                                </button>
                              </div>
                            </td>
                            <td className="font-mono tabular-nums" style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>
                              {entry.expiresAt ? new Date(entry.expiresAt).toLocaleString() : 'Permanente'}
                            </td>
                            <td>
                              <span className={`soc-pill ${entry.active ? 'tone-danger' : 'tone-neutral'}`}>
                                <span className="soc-dot" />
                                {entry.active ? 'Bloqueada' : 'Liberada'}
                              </span>
                            </td>
                            <td>
                              {entry.active && (
                                <button onClick={() => handleUnblock(entry.id)} className="soc-btn" style={{ padding: '5px 10px', fontSize: '0.75rem' }}>
                                  Liberar IP
                                </button>
                              )}
                            </td>
                          </tr>
                        ))
                      )}
                    </tbody>
                  </table>
                </div>
              </section>
            </>
          )}

          {/* VIEW 3: YAML PLAYBOOKS */}
          {view === 'playbooks' && (
            <section
              style={{
                display: 'grid',
                gridTemplateColumns: 'repeat(auto-fit, minmax(310px, 1fr))',
                gap: '16px',
              }}
            >
              {playbooks.map((pb) => (
                <article
                  key={pb.id}
                  className="soc-card"
                  style={{
                    padding: '20px',
                    display: 'flex',
                    flexDirection: 'column',
                    justifyContent: 'space-between',
                    gap: '16px',
                  }}
                >
                  <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
                    <div style={{ display: 'flex', alignItems: 'flex-start', justifyContent: 'space-between', gap: '8px' }}>
                      <div>
                        <code className="font-mono" style={{ fontSize: '0.72rem', color: 'var(--accent)' }}>
                          {pb.file}
                        </code>
                        <h3 style={{ margin: '4px 0 0', fontSize: '0.98rem', fontWeight: 700 }}>{pb.name}</h3>
                      </div>
                      {pb.mitre_attack?.technique_id && (
                        <span className="soc-pill tone-info font-mono">{pb.mitre_attack.technique_id}</span>
                      )}
                    </div>
                    <p style={{ margin: 0, fontSize: '0.8rem', color: 'var(--text-secondary)' }}>{pb.description}</p>
                    <div style={{ display: 'flex', flexWrap: 'wrap', gap: '6px' }}>
                      {pb.trigger.event_types?.map((evt) => (
                        <span key={evt} className="soc-pill tone-neutral font-mono" style={{ fontSize: '0.69rem' }}>
                          {evt}
                        </span>
                      ))}
                    </div>
                  </div>

                  <div
                    style={{
                      borderTop: '1px solid var(--border-subtle)',
                      paddingTop: '12px',
                      display: 'flex',
                      flexDirection: 'column',
                      gap: '8px',
                    }}
                  >
                    <div style={{ fontSize: '0.71rem', fontWeight: 600, color: 'var(--text-muted)', textTransform: 'uppercase' }}>
                      Matriz de Decisión Automatizada
                    </div>
                    {pb.rules.map((r) => (
                      <div key={r.name} className="soc-subsurface" style={{ padding: '9px 12px', fontSize: '0.77rem' }}>
                        <div style={{ display: 'flex', justifyContent: 'space-between', fontWeight: 600 }}>
                          <span className="font-mono tabular-nums">
                            Score {r.min_score}–{r.max_score}
                          </span>
                          <span style={{ color: 'var(--accent)' }}>→ {r.target_status}</span>
                        </div>
                        <div style={{ fontSize: '0.72rem', color: 'var(--text-muted)', marginTop: '3px' }}>
                          Acciones: {r.actions.join(' · ') || 'registro_auditoria'}
                        </div>
                      </div>
                    ))}
                  </div>
                </article>
              ))}
            </section>
          )}

          {/* VIEW 4: REAL-WORLD CONNECTORS & EDL */}
          {view === 'integrations' && <IntegrationsView />}
        </main>
      </div>

      {/* Slide-Over Forensic Incident Inspector */}
      {selectedIncident && (
        <IncidentDrawer
          incident={selectedIncident}
          onClose={() => setSelectedIncident(null)}
          onUpdateStatus={handleStatusUpdate}
          onReprocess={handleReprocess}
        />
      )}

      {/* Slide-Over SIEM Telemetry & Guardrail Simulator */}
      {showSimulator && (
        <SimulatorDrawer
          onClose={() => setShowSimulator(false)}
          onDispatched={() => {
            fetchAll()
            setShowSimulator(false)
            setView('incidents')
          }}
          onError={setError}
        />
      )}
    </div>
  )
}

function MetricTile({
  label,
  value,
  detail,
  accentColor,
}: {
  label: string
  value: string
  detail: string
  accentColor?: string
}) {
  return (
    <div className="soc-card" style={{ padding: '16px 18px' }}>
      <div style={{ fontSize: '0.76rem', fontWeight: 500, color: 'var(--text-secondary)' }}>{label}</div>
      <div
        className="tabular-nums"
        style={{
          fontSize: '1.55rem',
          fontWeight: 700,
          letterSpacing: '-0.02em',
          marginTop: '6px',
          color: accentColor || 'var(--text-primary)',
        }}
      >
        {value}
      </div>
      <div style={{ fontSize: '0.73rem', color: 'var(--text-muted)', marginTop: '4px' }}>{detail}</div>
    </div>
  )
}
