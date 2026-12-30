import { FormEvent, useState } from 'react'
import { Play, Send, X } from 'lucide-react'
import { api } from '../api'
import { Severity } from '../types'

interface Props {
  onClose: () => void
  onDispatched: () => void
  onError: (msg: string) => void
}

const NATIVE_WAZUH_SSH = {
  rule: {
    id: '5712',
    level: 10,
    description: 'sshd: brute force trying to get access to the system.',
    groups: ['syslog', 'sshd', 'authentication_failures'],
  },
  agent: { id: '014', name: 'rhel9-bastion-01' },
  data: { srcip: '185.220.101.45' },
  full_log:
    'Dec 30 21:04:19 rhel9-bastion-01 sshd[9821]: Failed password for invalid user root from 185.220.101.45 port 52190 ssh2 (34 attempts in 60s)',
}

const NATIVE_SURICATA_EVE = {
  event_type: 'alert',
  src_ip: '91.240.118.172',
  dest_ip: 'fg-edge-fw-01',
  dest_port: 443,
  alert: {
    gid: 1,
    signature_id: 2100498,
    rev: 7,
    signature: 'ET SCAN Potential TCP SYN Port Scan',
    category: 'Attempted Information Leak',
    severity: 3,
  },
}

const EDR_WANNACRY = {
  sourceSystem: 'EDR',
  eventType: 'MALWARE_DETECTED',
  sourceIp: '194.26.135.10',
  targetHost: 'wkst-finanzas-04',
  fileHash: 'ed01ebfbc9eb5bbea545af4d01bf5f1071661840480439c6e5babe8e080e41aa',
  severity: 'CRITICAL' as Severity,
  rawLog: 'EDR Alert: dropper.exe matched WannaCry SHA-256 communicating with external C2 194.26.135.10',
}

const INTERNAL_BENIGN = {
  sourceSystem: 'LINUX_AUTH',
  eventType: 'SSH_BRUTE_FORCE',
  sourceIp: '10.0.12.40',
  targetHost: 'rhel9-app-02',
  severity: 'LOW' as Severity,
  rawLog: 'sshd[4102]: Failed password for devops from 10.0.12.40 port 49112 ssh2 (2 attempts)',
}

const ANTI_SELF_DOS = {
  sourceSystem: 'EDR',
  eventType: 'MALWARE_DETECTED',
  sourceIp: '8.8.8.8',
  targetHost: 'dns-relay-01',
  fileHash: '275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f',
  severity: 'CRITICAL' as Severity,
  rawLog: 'Spoofed source IP 8.8.8.8 with EICAR SHA-256 attempting DNS self-blackhole',
}

export function SimulatorDrawer({ onClose, onDispatched, onError }: Props) {
  const [busyKey, setBusyKey] = useState<string | null>(null)

  const [sourceSystem, setSourceSystem] = useState('SURICATA')
  const [eventType, setEventType] = useState('WAF_SQLI_ATTEMPT')
  const [sourceIp, setSourceIp] = useState('45.155.205.233')
  const [targetHost, setTargetHost] = useState('api-gateway-dmz')
  const [fileHash, setFileHash] = useState('')
  const [severity, setSeverity] = useState<Severity>('CRITICAL')
  const [rawLog, setRawLog] = useState(
    'ET WEB_SERVER SQL Injection UNION SELECT attempt from 45.155.205.233 -> /api/login'
  )

  const runAction = async (key: string, fn: () => Promise<unknown>) => {
    setBusyKey(key)
    try {
      await fn()
      setTimeout(onDispatched, 750)
    } catch (err) {
      onError(err instanceof Error ? err.message : 'Error al enviar evento de prueba')
    } finally {
      setBusyKey(null)
    }
  }

  const handleFullWave = () =>
    runAction('wave', async () => {
      await api.ingestWazuhWebhook(NATIVE_WAZUH_SSH)
      await api.ingestSuricataWebhook(NATIVE_SURICATA_EVE)
      await api.ingestAlert(EDR_WANNACRY)
      await api.ingestAlert(INTERNAL_BENIGN)
      await api.ingestAlert(ANTI_SELF_DOS)
    })

  const handleCustomSubmit = async (e: FormEvent) => {
    e.preventDefault()
    await runAction('custom', () =>
      api.ingestAlert({
        sourceSystem,
        eventType,
        sourceIp: sourceIp.trim(),
        targetHost: targetHost.trim() || undefined,
        fileHash: fileHash.trim() || undefined,
        severity,
        rawLog: rawLog.trim() || undefined,
      })
    )
  }

  const scenarios = [
    {
      key: 'wazuh',
      title: 'Webhook Nativo Wazuh SIEM (Regla 5712 SSH Tor)',
      endpoint: 'POST /api/v1/webhooks/wazuh',
      expected: 'Contenido (>70)',
      tone: 'tone-danger',
      action: () => api.ingestWazuhWebhook(NATIVE_WAZUH_SSH),
    },
    {
      key: 'suricata',
      title: 'Webhook Nativo Suricata EVE (Escaneo de Puertos SYN)',
      endpoint: 'POST /api/v1/webhooks/suricata',
      expected: 'En Triage (30–70)',
      tone: 'tone-warning',
      action: () => api.ingestSuricataWebhook(NATIVE_SURICATA_EVE),
    },
    {
      key: 'edr',
      title: 'Detección EDR Hash SHA-256 WannaCry + Servidor C2',
      endpoint: 'POST /api/v1/alerts',
      expected: 'Contenido (>70)',
      tone: 'tone-danger',
      action: () => api.ingestAlert(EDR_WANNACRY),
    },
    {
      key: 'benign',
      title: 'Error de Contraseña SSH en Red Privada RFC1918 (OPSEC)',
      endpoint: 'POST /api/v1/alerts',
      expected: 'Falso Positivo (<30)',
      tone: 'tone-neutral',
      action: () => api.ingestAlert(INTERNAL_BENIGN),
    },
    {
      key: 'guardrail',
      title: 'Prueba Guardián Anti-Self-DoS (IP Spoofing DNS 8.8.8.8)',
      endpoint: 'POST /api/v1/alerts',
      expected: 'Bloqueo Omitido',
      tone: 'tone-info',
      action: () => api.ingestAlert(ANTI_SELF_DOS),
    },
  ]

  return (
    <div className="soc-drawer-backdrop" onClick={onClose}>
      <aside
        className="soc-drawer"
        onClick={(e) => e.stopPropagation()}
        aria-label="Laboratorio de pruebas y emulación SIEM"
      >
        <div
          style={{
            padding: '18px 22px',
            borderBottom: '1px solid var(--border-subtle)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
          }}
        >
          <div>
            <h2 style={{ margin: 0, fontSize: '1.02rem', fontWeight: 700 }}>
              Emulador de Telemetría SIEM &amp; Guardrails
            </h2>
            <p style={{ margin: '2px 0 0', fontSize: '0.77rem', color: 'var(--text-muted)' }}>
              Inyecta payloads reales de Wazuh, Suricata EVE y EDR contra el pipeline en vivo
            </p>
          </div>
          <button id="close-simulator-drawer" onClick={onClose} className="soc-btn" style={{ padding: '6px' }}>
            <X size={16} />
          </button>
        </div>

        <div
          style={{
            flex: 1,
            overflowY: 'auto',
            padding: '18px 22px',
            display: 'flex',
            flexDirection: 'column',
            gap: '18px',
          }}
        >
          <div
            className="soc-subsurface"
            style={{
              padding: '14px 16px',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              gap: '12px',
              flexWrap: 'wrap',
            }}
          >
            <div>
              <div style={{ fontSize: '0.84rem', fontWeight: 600 }}>Batería Completa de Validación SOC</div>
              <div style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>
                Ejecuta los 5 escenarios (Wazuh, Suricata, EDR, RFC1918 y Anti-Self-DoS)
              </div>
            </div>
            <button
              id="run-full-soc-wave-btn"
              disabled={busyKey !== null}
              onClick={handleFullWave}
              className="soc-btn soc-btn-primary"
            >
              <Play size={14} />
              {busyKey === 'wave' ? 'Enviando...' : 'Ejecutar 5 Escenarios'}
            </button>
          </div>

          <div style={{ display: 'flex', flexDirection: 'column', gap: '8px' }}>
            <div style={{ fontSize: '0.76rem', fontWeight: 600, color: 'var(--text-secondary)' }}>
              Escenarios Individuales (Webhooks Reales)
            </div>
            {scenarios.map((sc) => (
              <div
                key={sc.key}
                className="soc-subsurface"
                style={{
                  padding: '11px 14px',
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  gap: '10px',
                }}
              >
                <div style={{ minWidth: 0 }}>
                  <div style={{ fontSize: '0.82rem', fontWeight: 600 }}>{sc.title}</div>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '8px', marginTop: '4px' }}>
                    <code className="font-mono" style={{ fontSize: '0.7rem', color: 'var(--text-muted)' }}>
                      {sc.endpoint}
                    </code>
                    <span className={`soc-pill ${sc.tone}`} style={{ fontSize: '0.68rem', padding: '1px 7px' }}>
                      {sc.expected}
                    </span>
                  </div>
                </div>
                <button
                  id={`sim-btn-${sc.key}`}
                  disabled={busyKey !== null}
                  onClick={() => runAction(sc.key, sc.action)}
                  className="soc-btn"
                  style={{ flexShrink: 0 }}
                >
                  {busyKey === sc.key ? 'Enviando...' : 'Disparar'}
                </button>
              </div>
            ))}
          </div>

          <form
            onSubmit={handleCustomSubmit}
            className="soc-subsurface"
            style={{ padding: '16px', display: 'flex', flexDirection: 'column', gap: '12px' }}
          >
            <div style={{ fontSize: '0.82rem', fontWeight: 600 }}>Constructor de Alerta Personalizada</div>

            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(2, minmax(0, 1fr))', gap: '10px' }}>
              <div>
                <label style={{ display: 'block', fontSize: '0.72rem', color: 'var(--text-muted)', marginBottom: '4px' }}>
                  Fuente
                </label>
                <select
                  value={sourceSystem}
                  onChange={(e) => setSourceSystem(e.target.value)}
                  className="soc-input"
                  style={{ width: '100%' }}
                >
                  <option value="WAZUH">WAZUH</option>
                  <option value="SURICATA">SURICATA</option>
                  <option value="FORTIGATE">FORTIGATE</option>
                  <option value="EDR">EDR</option>
                  <option value="LINUX_AUTH">LINUX_AUTH</option>
                </select>
              </div>
              <div>
                <label style={{ display: 'block', fontSize: '0.72rem', color: 'var(--text-muted)', marginBottom: '4px' }}>
                  Tipo de Evento
                </label>
                <select
                  value={eventType}
                  onChange={(e) => setEventType(e.target.value)}
                  className="soc-input"
                  style={{ width: '100%' }}
                >
                  <option value="SSH_BRUTE_FORCE">SSH_BRUTE_FORCE</option>
                  <option value="PORT_SCAN">PORT_SCAN</option>
                  <option value="WAF_SQLI_ATTEMPT">WAF_SQLI_ATTEMPT</option>
                  <option value="MALWARE_DETECTED">MALWARE_DETECTED</option>
                </select>
              </div>
              <div>
                <label style={{ display: 'block', fontSize: '0.72rem', color: 'var(--text-muted)', marginBottom: '4px' }}>
                  IP Origen (IPv4 / IPv6)
                </label>
                <input
                  value={sourceIp}
                  onChange={(e) => setSourceIp(e.target.value)}
                  required
                  className="soc-input font-mono"
                  style={{ width: '100%' }}
                />
              </div>
              <div>
                <label style={{ display: 'block', fontSize: '0.72rem', color: 'var(--text-muted)', marginBottom: '4px' }}>
                  Severidad
                </label>
                <select
                  value={severity}
                  onChange={(e) => setSeverity(e.target.value as Severity)}
                  className="soc-input"
                  style={{ width: '100%' }}
                >
                  <option value="LOW">LOW</option>
                  <option value="MEDIUM">MEDIUM</option>
                  <option value="HIGH">HIGH</option>
                  <option value="CRITICAL">CRITICAL</option>
                </select>
              </div>
              <div>
                <label style={{ display: 'block', fontSize: '0.72rem', color: 'var(--text-muted)', marginBottom: '4px' }}>
                  Host Destino
                </label>
                <input
                  value={targetHost}
                  onChange={(e) => setTargetHost(e.target.value)}
                  className="soc-input font-mono"
                  style={{ width: '100%' }}
                />
              </div>
              <div>
                <label style={{ display: 'block', fontSize: '0.72rem', color: 'var(--text-muted)', marginBottom: '4px' }}>
                  Hash SHA-256 (Opcional)
                </label>
                <input
                  value={fileHash}
                  onChange={(e) => setFileHash(e.target.value)}
                  placeholder="64 caracteres hex"
                  className="soc-input font-mono"
                  style={{ width: '100%' }}
                />
              </div>
            </div>

            <div>
              <label style={{ display: 'block', fontSize: '0.72rem', color: 'var(--text-muted)', marginBottom: '4px' }}>
                Evidencia de Log
              </label>
              <input
                value={rawLog}
                onChange={(e) => setRawLog(e.target.value)}
                className="soc-input font-mono"
                style={{ width: '100%' }}
              />
            </div>

            <button
              id="submit-custom-alert-btn"
              type="submit"
              disabled={busyKey !== null}
              className="soc-btn soc-btn-primary"
              style={{ alignSelf: 'flex-end' }}
            >
              <Send size={13} />
              {busyKey === 'custom' ? 'Enviando...' : 'Inyectar Alerta'}
            </button>
          </form>
        </div>
      </aside>
    </div>
  )
}
