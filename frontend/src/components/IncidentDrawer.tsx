import { useEffect, useState } from 'react'
import {
  Check,
  ChevronDown,
  Copy,
  Globe,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  X,
} from 'lucide-react'
import { Incident, IncidentStatus, Severity, ThreatIntelPayload } from '../types'

const STATUS_LABEL: Record<IncidentStatus, { text: string; tone: string }> = {
  OPEN: { text: 'En Cola', tone: 'tone-info' },
  TRIAGED: { text: 'En Triage', tone: 'tone-warning' },
  CONTAINED: { text: 'Contenido', tone: 'tone-danger' },
  FALSE_POSITIVE: { text: 'Falso Positivo', tone: 'tone-neutral' },
  CLOSED: { text: 'Cerrado', tone: 'tone-success' },
}

const SEVERITY_LABEL: Record<Severity, { text: string; tone: string }> = {
  LOW: { text: 'Baja', tone: 'tone-neutral' },
  MEDIUM: { text: 'Media', tone: 'tone-warning' },
  HIGH: { text: 'Alta', tone: 'tone-warning' },
  CRITICAL: { text: 'Crítica', tone: 'tone-danger' },
}

const ACTION_TITLE: Record<string, string> = {
  block_ip: 'Contención Perimetral de IP',
  send_notification: 'Notificación al Canal SOC',
  create_ticket: 'Escalamiento de Ticket SOC',
  mark_false_positive: 'Descarte Automático de Ruido',
}

function safeParse<T>(raw: string | null): T | null {
  if (!raw) return null
  try {
    return JSON.parse(raw) as T
  } catch {
    return null
  }
}

function scoreColorVar(score: number | null): string {
  if (score === null) return 'var(--text-muted)'
  if (score > 70) return 'var(--danger)'
  if (score >= 30) return 'var(--warning)'
  return 'var(--success)'
}

interface Props {
  incident: Incident
  onClose: () => void
  onUpdateStatus: (id: string, status: IncidentStatus, note: string) => Promise<void>
  onReprocess: (id: string) => Promise<void>
}

export function IncidentDrawer({ incident, onClose, onUpdateStatus, onReprocess }: Props) {
  const [note, setNote] = useState('')
  const [copiedCmd, setCopiedCmd] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  useEffect(() => {
    setNote('')
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose()
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [incident.id, onClose])

  const intel = safeParse<ThreatIntelPayload>(incident.enrichmentJson)
  const actions = safeParse<Array<{ action_type: string; status: string; details: Record<string, unknown> }>>(
    incident.actionsTakenJson
  )

  const st = STATUS_LABEL[incident.status]
  const sev = SEVERITY_LABEL[incident.severity]
  const score = incident.riskScore ?? 0

  const copyText = (text: string) => {
    navigator.clipboard?.writeText(text)
    setCopiedCmd(text)
    setTimeout(() => setCopiedCmd(null), 1800)
  }

  const submitStatus = async (target: IncidentStatus) => {
    setBusy(true)
    try {
      const cleanNote =
        note.trim() || `Estado actualizado a ${target} por analista desde la consola operativa`
      await onUpdateStatus(incident.id, target, cleanNote)
      setNote('')
    } finally {
      setBusy(false)
    }
  }

  const triggerReprocess = async () => {
    setBusy(true)
    try {
      await onReprocess(incident.id)
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="soc-drawer-backdrop" onClick={onClose}>
      <aside
        className="soc-drawer"
        onClick={(e) => e.stopPropagation()}
        aria-label="Inspector forense de incidente"
      >
        {/* Header */}
        <div
          style={{
            padding: '18px 22px',
            borderBottom: '1px solid var(--border-subtle)',
            display: 'flex',
            alignItems: 'flex-start',
            justifyContent: 'space-between',
            gap: '12px',
          }}
        >
          <div>
            <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', gap: '8px' }}>
              <span className={`soc-pill ${st.tone}`}>
                <span className="soc-dot" />
                {st.text}
              </span>
              <span className={`soc-pill ${sev.tone}`}>Severidad {sev.text}</span>
              {incident.mitreTechnique && (
                <span className="soc-pill tone-info font-mono">
                  MITRE {incident.mitreTechnique.split(' ')[0]}
                </span>
              )}
            </div>
            <h2 style={{ margin: '10px 0 4px', fontSize: '1.08rem', fontWeight: 700 }}>
              {incident.eventType}{' '}
              <span style={{ color: 'var(--text-muted)', fontWeight: 400 }}>desde</span>{' '}
              <span className="font-mono" style={{ color: 'var(--accent)' }}>
                {incident.sourceIp}
              </span>
            </h2>
            <div
              className="font-mono tabular-nums"
              style={{ fontSize: '0.73rem', color: 'var(--text-muted)' }}
            >
              UUID: {incident.id}
            </div>
          </div>

          <button
            id="close-incident-drawer"
            onClick={onClose}
            className="soc-btn"
            style={{ padding: '6px' }}
            title="Cerrar inspector (Esc)"
          >
            <X size={16} />
          </button>
        </div>

        {/* Scrollable Body */}
        <div
          style={{
            flex: 1,
            overflowY: 'auto',
            padding: '20px 22px',
            display: 'flex',
            flexDirection: 'column',
            gap: '18px',
          }}
        >
          {/* Visual Risk Score Meter */}
          <section className="soc-subsurface" style={{ padding: '14px 16px' }}>
            <div
              style={{
                display: 'flex',
                alignItems: 'baseline',
                justifyContent: 'space-between',
                marginBottom: '8px',
              }}
            >
              <span style={{ fontSize: '0.78rem', fontWeight: 600, color: 'var(--text-secondary)' }}>
                Nivel de Riesgo Calculado (Playbook Scoring)
              </span>
              <span
                className="font-mono tabular-nums"
                style={{ fontSize: '1.2rem', fontWeight: 700, color: scoreColorVar(incident.riskScore) }}
              >
                {incident.riskScore !== null ? `${incident.riskScore} / 100` : 'Evaluando...'}
              </span>
            </div>
            <div className="soc-meter-track" style={{ height: '8px' }}>
              <div
                className="soc-meter-fill"
                style={{
                  width: `${Math.min(100, Math.max(3, score))}%`,
                  background: scoreColorVar(incident.riskScore),
                }}
              />
            </div>
            <div
              className="tabular-nums"
              style={{
                display: 'flex',
                justifyContent: 'space-between',
                fontSize: '0.7rem',
                color: 'var(--text-muted)',
                marginTop: '6px',
              }}
            >
              <span>0–29 Falso Positivo</span>
              <span>30–70 Triage Analista</span>
              <span>71–100 Contención Auto</span>
            </div>
          </section>

          {/* Context Metadata Grid */}
          <section
            style={{
              display: 'grid',
              gridTemplateColumns: 'repeat(3, minmax(0, 1fr))',
              gap: '10px',
            }}
          >
            <div className="soc-subsurface" style={{ padding: '10px 12px' }}>
              <div style={{ fontSize: '0.7rem', color: 'var(--text-muted)' }}>Fuente Telemetría</div>
              <div className="font-mono" style={{ fontSize: '0.82rem', fontWeight: 600, marginTop: '2px' }}>
                {incident.sourceSystem}
              </div>
            </div>
            <div className="soc-subsurface" style={{ padding: '10px 12px' }}>
              <div style={{ fontSize: '0.7rem', color: 'var(--text-muted)' }}>Activo Destino</div>
              <div
                className="font-mono"
                style={{
                  fontSize: '0.82rem',
                  fontWeight: 500,
                  marginTop: '2px',
                  overflow: 'hidden',
                  textOverflow: 'ellipsis',
                  whiteSpace: 'nowrap',
                }}
              >
                {incident.targetHost || 'N/A'}
              </div>
            </div>
            <div className="soc-subsurface" style={{ padding: '10px 12px' }}>
              <div style={{ fontSize: '0.7rem', color: 'var(--text-muted)' }}>Latencia SOAR</div>
              <div
                className="font-mono tabular-nums"
                style={{ fontSize: '0.82rem', fontWeight: 600, color: 'var(--accent)', marginTop: '2px' }}
              >
                {incident.processingTimeMs ? `${incident.processingTimeMs} ms` : '—'}
              </div>
            </div>
          </section>

          {/* Structured Threat Intelligence Cards (Replaces raw JSON dump) */}
          {intel && (
            <section style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
                <span style={{ fontSize: '0.78rem', fontWeight: 600, color: 'var(--text-secondary)' }}>
                  Enriquecimiento Threat Intelligence
                </span>
                <div style={{ display: 'flex', gap: '6px' }}>
                  <span className="soc-pill tone-neutral font-mono">Modo: {intel.mode}</span>
                  {intel.cached && <span className="soc-pill tone-info font-mono">Caché TTL</span>}
                </div>
              </div>

              <div
                style={{
                  display: 'grid',
                  gridTemplateColumns: 'repeat(2, minmax(0, 1fr))',
                  gap: '10px',
                }}
              >
                <div className="soc-subsurface" style={{ padding: '12px 14px' }}>
                  <div
                    style={{
                      display: 'flex',
                      justifyContent: 'space-between',
                      fontSize: '0.75rem',
                      marginBottom: '6px',
                    }}
                  >
                    <span style={{ color: 'var(--text-secondary)', fontWeight: 500 }}>AbuseIPDB</span>
                    <span className="font-mono tabular-nums" style={{ fontWeight: 700 }}>
                      {intel.abuseipdb_confidence}%
                    </span>
                  </div>
                  <div className="soc-meter-track">
                    <div
                      className="soc-meter-fill"
                      style={{
                        width: `${intel.abuseipdb_confidence}%`,
                        background: scoreColorVar(intel.abuseipdb_confidence),
                      }}
                    />
                  </div>
                  <div style={{ fontSize: '0.71rem', color: 'var(--text-muted)', marginTop: '6px' }}>
                    {intel.abuseipdb_reports} reportes comunitarios
                  </div>
                </div>

                <div className="soc-subsurface" style={{ padding: '12px 14px' }}>
                  <div
                    style={{
                      display: 'flex',
                      justifyContent: 'space-between',
                      fontSize: '0.75rem',
                      marginBottom: '6px',
                    }}
                  >
                    <span style={{ color: 'var(--text-secondary)', fontWeight: 500 }}>VirusTotal</span>
                    <span className="font-mono tabular-nums" style={{ fontWeight: 700 }}>
                      {intel.virustotal_malicious}/{intel.virustotal_total} motores
                    </span>
                  </div>
                  <div className="soc-meter-track">
                    <div
                      className="soc-meter-fill"
                      style={{
                        width: `${intel.virustotal_score}%`,
                        background: scoreColorVar(intel.virustotal_score),
                      }}
                    />
                  </div>
                  <div style={{ fontSize: '0.71rem', color: 'var(--text-muted)', marginTop: '6px' }}>
                    Índice reputacional: {intel.virustotal_score}/100
                  </div>
                </div>
              </div>

              <div className="soc-subsurface" style={{ padding: '12px 14px', fontSize: '0.8rem' }}>
                <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '8px' }}>
                  <span style={{ display: 'flex', alignItems: 'center', gap: '7px', color: 'var(--text-secondary)' }}>
                    <Globe size={14} />
                    <strong>{intel.country_code}</strong> · {intel.isp}
                  </span>
                  {intel.is_tor && <span className="soc-pill tone-danger">Nodo Tor</span>}
                </div>
                {intel.categories && intel.categories.length > 0 && (
                  <div style={{ display: 'flex', flexWrap: 'wrap', gap: '6px', marginTop: '8px' }}>
                    {intel.categories.map((cat) => (
                      <span key={cat} className="soc-pill tone-neutral" style={{ fontSize: '0.7rem' }}>
                        {cat}
                      </span>
                    ))}
                  </div>
                )}
                {intel.file_hash_verdict && (
                  <div
                    style={{
                      marginTop: '10px',
                      paddingTop: '8px',
                      borderTop: '1px solid var(--border-subtle)',
                      fontSize: '0.76rem',
                    }}
                  >
                    <span style={{ color: 'var(--text-muted)' }}>Veredicto SHA-256: </span>
                    <strong className="font-mono" style={{ color: 'var(--danger)' }}>
                      {intel.file_hash_verdict}
                    </strong>
                  </div>
                )}
              </div>
            </section>
          )}

          {/* Automated Playbook Actions */}
          {actions && actions.length > 0 && (
            <section style={{ display: 'flex', flexDirection: 'column', gap: '8px' }}>
              <div style={{ fontSize: '0.78rem', fontWeight: 600, color: 'var(--text-secondary)' }}>
                Respuesta Ejecutada · {incident.playbookName}
              </div>
              {actions.map((act, idx) => {
                const isGuarded = act.status === 'skipped_protected'
                const fwCmd = typeof act.details?.firewall_command === 'string' ? act.details.firewall_command : null
                const guardReason = typeof act.details?.reason === 'string' ? act.details.reason : null
                const ticketId = typeof act.details?.ticket_id === 'string' ? act.details.ticket_id : null
                const msg = typeof act.details?.message === 'string' ? act.details.message : null

                return (
                  <div key={idx} className="soc-subsurface" style={{ padding: '12px 14px' }}>
                    <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '8px' }}>
                      <span style={{ display: 'flex', alignItems: 'center', gap: '7px', fontSize: '0.82rem', fontWeight: 600 }}>
                        {isGuarded ? (
                          <ShieldAlert size={15} style={{ color: 'var(--info)' }} />
                        ) : (
                          <ShieldCheck size={15} style={{ color: 'var(--accent)' }} />
                        )}
                        {ACTION_TITLE[act.action_type] || act.action_type}
                      </span>
                      <span
                        className={`soc-pill font-mono ${
                          isGuarded ? 'tone-info' : act.status === 'failed' ? 'tone-danger' : 'tone-success'
                        }`}
                      >
                        {isGuarded ? 'Guardrail Anti-Self-DoS' : act.status}
                      </span>
                    </div>

                    {guardReason && (
                      <p style={{ margin: '6px 0 0', fontSize: '0.77rem', color: 'var(--text-secondary)' }}>
                        {guardReason}
                      </p>
                    )}
                    {ticketId && (
                      <p style={{ margin: '6px 0 0', fontSize: '0.77rem', color: 'var(--text-secondary)' }}>
                        Ticket asignado: <code className="font-mono">{ticketId}</code> ({String(act.details?.queue || '')})
                      </p>
                    )}
                    {msg && (
                      <p style={{ margin: '6px 0 0', fontSize: '0.77rem', color: 'var(--text-secondary)' }}>
                        {msg}
                      </p>
                    )}
                    {fwCmd && (
                      <div
                        style={{
                          marginTop: '8px',
                          display: 'flex',
                          alignItems: 'center',
                          justifyContent: 'space-between',
                          gap: '8px',
                          background: 'var(--bg-input)',
                          border: '1px solid var(--border-subtle)',
                          borderRadius: '7px',
                          padding: '7px 10px',
                        }}
                      >
                        <code
                          className="font-mono"
                          style={{
                            fontSize: '0.72rem',
                            color: 'var(--text-secondary)',
                            overflowX: 'auto',
                            whiteSpace: 'nowrap',
                          }}
                        >
                          {fwCmd}
                        </code>
                        <button
                          onClick={() => copyText(fwCmd)}
                          className="soc-btn"
                          style={{ padding: '4px 8px', fontSize: '0.7rem', flexShrink: 0 }}
                        >
                          {copiedCmd === fwCmd ? <Check size={12} /> : <Copy size={12} />}
                          {copiedCmd === fwCmd ? 'Copiado' : 'Copiar'}
                        </button>
                      </div>
                    )}
                  </div>
                )
              })}
            </section>
          )}

          {/* Raw SIEM Log */}
          {incident.rawLog && (
            <section style={{ display: 'flex', flexDirection: 'column', gap: '6px' }}>
              <div
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  gap: '6px',
                  fontSize: '0.78rem',
                  fontWeight: 600,
                  color: 'var(--text-secondary)',
                }}
              >
                <Terminal size={14} /> Evidencia Original (Log SIEM / Sensor)
              </div>
              <pre
                className="font-mono"
                style={{
                  margin: 0,
                  padding: '11px 13px',
                  borderRadius: '8px',
                  background: 'var(--bg-input)',
                  border: '1px solid var(--border-subtle)',
                  fontSize: '0.74rem',
                  color: 'var(--text-secondary)',
                  whiteSpace: 'pre-wrap',
                  wordBreak: 'break-word',
                }}
              >
                {incident.rawLog}
              </pre>
            </section>
          )}

          {/* Forensic Audit Timeline */}
          {incident.auditTrail && incident.auditTrail.length > 0 && (
            <section style={{ display: 'flex', flexDirection: 'column', gap: '8px' }}>
              <div style={{ fontSize: '0.78rem', fontWeight: 600, color: 'var(--text-secondary)' }}>
                Trazabilidad Forense Inmutable
              </div>
              <div
                style={{
                  borderLeft: '2px solid var(--border-subtle)',
                  marginLeft: '6px',
                  paddingLeft: '14px',
                  display: 'flex',
                  flexDirection: 'column',
                  gap: '10px',
                }}
              >
                {incident.auditTrail.map((entry) => (
                  <div key={entry.id} style={{ fontSize: '0.77rem' }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                      <span className="font-mono tabular-nums" style={{ fontSize: '0.7rem', color: 'var(--text-muted)' }}>
                        {new Date(entry.createdAt).toLocaleTimeString()}
                      </span>
                      <span className="font-mono" style={{ fontSize: '0.72rem', fontWeight: 600, color: 'var(--accent)' }}>
                        {entry.actor}
                      </span>
                      <span style={{ fontSize: '0.68rem', color: 'var(--text-muted)' }}>{entry.action}</span>
                    </div>
                    <div style={{ color: 'var(--text-secondary)', marginTop: '2px' }}>{entry.details}</div>
                  </div>
                ))}
              </div>
            </section>
          )}

          {/* Optional Technical JSON Accordion (Zero visual fatigue by default) */}
          {(intel || actions) && (
            <details className="soc-subsurface" style={{ padding: '10px 14px', fontSize: '0.76rem' }}>
              <summary
                style={{
                  cursor: 'pointer',
                  color: 'var(--text-muted)',
                  fontWeight: 500,
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                }}
              >
                <span>Inspeccionar JSON técnico crudo</span>
                <ChevronDown size={14} />
              </summary>
              <pre
                className="font-mono"
                style={{
                  marginTop: '10px',
                  fontSize: '0.71rem',
                  color: 'var(--text-secondary)',
                  overflowX: 'auto',
                }}
              >
                {JSON.stringify({ enrichment: intel, actions }, null, 2)}
              </pre>
            </details>
          )}
        </div>

        {/* Footer Analyst Decision Bar */}
        <div
          style={{
            padding: '14px 22px',
            borderTop: '1px solid var(--border-subtle)',
            background: 'var(--bg-surface-elevated)',
            display: 'flex',
            flexDirection: 'column',
            gap: '10px',
          }}
        >
          <input
            id="analyst-forensic-note"
            value={note}
            onChange={(e) => setNote(e.target.value)}
            placeholder="Añadir nota forense de resolución (opcional)..."
            className="soc-input"
            style={{ width: '100%' }}
          />
          <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', justifyContent: 'space-between', gap: '8px' }}>
            <button
              id="reprocess-incident-btn"
              disabled={busy}
              onClick={triggerReprocess}
              className="soc-btn"
            >
              <RefreshCw size={13} />
              Re-evaluar Playbook
            </button>
            <div style={{ display: 'flex', gap: '6px' }}>
              <button
                id="mark-fp-btn"
                disabled={busy}
                onClick={() => submitStatus('FALSE_POSITIVE')}
                className="soc-btn"
              >
                Falso Positivo
              </button>
              <button
                id="reopen-incident-btn"
                disabled={busy}
                onClick={() => submitStatus('OPEN')}
                className="soc-btn"
              >
                Reabrir
              </button>
              <button
                id="close-incident-btn"
                disabled={busy}
                onClick={() => submitStatus('CLOSED')}
                className="soc-btn soc-btn-primary"
              >
                Cerrar Incidente
              </button>
            </div>
          </div>
        </div>
      </aside>
    </div>
  )
}
