import { useEffect, useState } from 'react'
import { Check, Copy, Database, Network, Server, ShieldCheck } from 'lucide-react'
import { api } from '../api'
import { EngineStatus } from '../types'

export function IntegrationsView() {
  const [engine, setEngine] = useState<EngineStatus | null>(null)
  const [edlText, setEdlText] = useState<string>('')
  const [copiedKey, setCopiedKey] = useState<string | null>(null)

  useEffect(() => {
    api.getEngineStatus().then(setEngine).catch(() => null)
    api.getEdlFeedText().then(setEdlText).catch(() => setEdlText(''))
  }, [])

  const origin = typeof window !== 'undefined' ? window.location.origin : 'http://localhost:5173'
  const wazuhUrl = `${origin}/api/v1/webhooks/wazuh`
  const suricataUrl = `${origin}/api/v1/webhooks/suricata`
  const edlUrl = `${origin}/api/v1/blacklist/feed.txt`

  const copy = (key: string, value: string) => {
    navigator.clipboard?.writeText(value)
    setCopiedKey(key)
    setTimeout(() => setCopiedKey(null), 1800)
  }

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '18px' }}>
      {/* Live Engine & Connector Telemetry */}
      <div
        style={{
          display: 'grid',
          gridTemplateColumns: 'repeat(auto-fit, minmax(240px, 1fr))',
          gap: '14px',
        }}
      >
        <div className="soc-card" style={{ padding: '16px 18px' }}>
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
            <span style={{ fontSize: '0.78rem', color: 'var(--text-secondary)', fontWeight: 500 }}>
              Motor Threat Intelligence
            </span>
            <Server size={15} style={{ color: 'var(--accent)' }} />
          </div>
          <div className="font-mono" style={{ fontSize: '1.15rem', fontWeight: 700, marginTop: '8px' }}>
            {engine ? engine.threat_intel_mode.toUpperCase() : 'HYBRID'}
          </div>
          <div style={{ fontSize: '0.74rem', color: 'var(--text-muted)', marginTop: '4px' }}>
            AbuseIPDB: {engine?.live_keys_configured.abuseipdb ? 'API Live' : 'Fallback Local'} · VirusTotal:{' '}
            {engine?.live_keys_configured.virustotal ? 'API Live' : 'Fallback Local'}
          </div>
        </div>

        <div className="soc-card" style={{ padding: '16px 18px' }}>
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
            <span style={{ fontSize: '0.78rem', color: 'var(--text-secondary)', fontWeight: 500 }}>
              Caché TTL Anti-Rate-Limit
            </span>
            <Database size={15} style={{ color: 'var(--info)' }} />
          </div>
          <div className="font-mono tabular-nums" style={{ fontSize: '1.15rem', fontWeight: 700, marginTop: '8px' }}>
            {engine ? `${engine.cache_entries} entradas` : 'Activa'}
          </div>
          <div style={{ fontSize: '0.74rem', color: 'var(--text-muted)', marginTop: '4px' }}>
            Ventana TTL: {engine?.cache_ttl_seconds ?? 300}s · Protección OPSEC RFC1918
          </div>
        </div>

        <div className="soc-card" style={{ padding: '16px 18px' }}>
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
            <span style={{ fontSize: '0.78rem', color: 'var(--text-secondary)', fontWeight: 500 }}>
              Activos Protegidos (Anti-Self-DoS)
            </span>
            <ShieldCheck size={15} style={{ color: 'var(--success)' }} />
          </div>
          <div className="font-mono tabular-nums" style={{ fontSize: '1.15rem', fontWeight: 700, marginTop: '8px' }}>
            {engine ? `${engine.protected_ips.length} IPs + Loopback` : '6 IPs + Loopback'}
          </div>
          <div
            className="font-mono"
            style={{
              fontSize: '0.71rem',
              color: 'var(--text-muted)',
              marginTop: '4px',
              overflow: 'hidden',
              textOverflow: 'ellipsis',
              whiteSpace: 'nowrap',
            }}
          >
            {engine?.protected_ips.join(', ') || '127.0.0.1, ::1, 8.8.8.8, 1.1.1.1'}
          </div>
        </div>
      </div>

      {/* Real-World SIEM & Firewall Endpoints */}
      <div
        style={{
          display: 'grid',
          gridTemplateColumns: 'repeat(auto-fit, minmax(340px, 1fr))',
          gap: '16px',
        }}
      >
        <section className="soc-card" style={{ padding: '20px', display: 'flex', flexDirection: 'column', gap: '14px' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
            <Network size={16} style={{ color: 'var(--accent)' }} />
            <h3 style={{ margin: 0, fontSize: '0.95rem', fontWeight: 700 }}>
              Conectores de Ingesta SIEM &amp; IDS Reales
            </h3>
          </div>
          <p style={{ margin: 0, fontSize: '0.8rem', color: 'var(--text-secondary)' }}>
            Conecta directamente servidores <strong>Wazuh Manager</strong>, sensores <strong>Suricata EVE JSON</strong>{' '}
            o el agente ligero Linux SSH incluido en <code className="font-mono">integrations/</code>.
          </p>

          <EndpointRow
            label="Webhook Nativo Wazuh Manager (ossec.conf)"
            url={wazuhUrl}
            copied={copiedKey === 'wazuh'}
            onCopy={() => copy('wazuh', wazuhUrl)}
          />
          <EndpointRow
            label="Webhook Nativo Suricata IDS (eve.json)"
            url={suricataUrl}
            copied={copiedKey === 'suricata'}
            onCopy={() => copy('suricata', suricataUrl)}
          />

          <div className="soc-subsurface" style={{ padding: '12px 14px' }}>
            <div style={{ fontSize: '0.73rem', fontWeight: 600, color: 'var(--text-secondary)', marginBottom: '6px' }}>
              Agente Linux SSH en Tiempo Real (integrations/linux-agent)
            </div>
            <code className="font-mono" style={{ fontSize: '0.72rem', color: 'var(--text-muted)', wordBreak: 'break-all' }}>
              sudo python3 integrations/linux-agent/ssh_auth_agent.py --api-url {origin} --threshold 5
            </code>
          </div>
        </section>

        <section className="soc-card" style={{ padding: '20px', display: 'flex', flexDirection: 'column', gap: '14px' }}>
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
            <h3 style={{ margin: 0, fontSize: '0.95rem', fontWeight: 700 }}>
              External Dynamic List (EDL) para Firewalls
            </h3>
            <span className="soc-pill tone-success">text/plain · En Vivo</span>
          </div>
          <p style={{ margin: 0, fontSize: '0.8rem', color: 'var(--text-secondary)' }}>
            Registra esta URL en <strong>FortiGate</strong> (<em>External Connectors → IP Threat Feed</em>),{' '}
            <strong>Palo Alto EDL</strong>, <strong>pfSense pfBlockerNG</strong> o sincronízala en kernel con{' '}
            <code className="font-mono">integrations/firewall/sync_ipset.sh</code>.
          </p>

          <EndpointRow
            label="URL del Threat Feed EDL Activo"
            url={edlUrl}
            copied={copiedKey === 'edl'}
            onCopy={() => copy('edl', edlUrl)}
          />

          <div>
            <div style={{ fontSize: '0.73rem', fontWeight: 600, color: 'var(--text-secondary)', marginBottom: '6px' }}>
              Vista Previa en Vivo de /api/v1/blacklist/feed.txt
            </div>
            <pre
              className="font-mono"
              style={{
                margin: 0,
                padding: '12px 14px',
                borderRadius: '8px',
                background: 'var(--bg-input)',
                border: '1px solid var(--border-subtle)',
                fontSize: '0.76rem',
                color: 'var(--accent)',
                minHeight: '74px',
              }}
            >
              {edlText.trim() ? edlText : '# Sin IPs activas bloqueadas actualmente'}
            </pre>
          </div>
        </section>
      </div>
    </div>
  )
}

function EndpointRow({
  label,
  url,
  copied,
  onCopy,
}: {
  label: string
  url: string
  copied: boolean
  onCopy: () => void
}) {
  return (
    <div>
      <div style={{ fontSize: '0.72rem', color: 'var(--text-muted)', marginBottom: '4px' }}>{label}</div>
      <div
        style={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          gap: '8px',
          background: 'var(--bg-input)',
          border: '1px solid var(--border-subtle)',
          borderRadius: '8px',
          padding: '7px 10px',
        }}
      >
        <code
          className="font-mono"
          style={{ fontSize: '0.74rem', color: 'var(--text-primary)', overflowX: 'auto', whiteSpace: 'nowrap' }}
        >
          {url}
        </code>
        <button onClick={onCopy} className="soc-btn" style={{ padding: '4px 9px', fontSize: '0.72rem', flexShrink: 0 }}>
          {copied ? <Check size={12} /> : <Copy size={12} />}
          {copied ? 'Copiado' : 'Copiar'}
        </button>
      </div>
    </div>
  )
}
