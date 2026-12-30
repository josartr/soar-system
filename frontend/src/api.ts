import { BlockedIp, Incident, IncidentStatus, PagedIncidents, PlaybookSummary, Severity, SocMetrics } from './types'

const API_BASE = import.meta.env.VITE_API_BASE_URL ?? ''
const ENGINE_BASE = import.meta.env.VITE_ENGINE_BASE_URL ?? ''

async function requestJson<T>(url: string, options?: RequestInit): Promise<T> {
  const res = await fetch(url, {
    headers: { 'Content-Type': 'application/json', ...(options?.headers || {}) },
    ...options,
  })
  if (!res.ok) {
    const text = await res.text()
    throw new Error(`HTTP ${res.status}: ${text || res.statusText}`)
  }
  return res.json()
}

export const api = {
  getMetrics: () => requestJson<SocMetrics>(`${API_BASE}/api/v1/metrics`),

  listIncidents: (params: { status?: string; severity?: string; sourceIp?: string; page?: number; size?: number }) => {
    const q = new URLSearchParams()
    if (params.status) q.set('status', params.status)
    if (params.severity) q.set('severity', params.severity)
    if (params.sourceIp) q.set('sourceIp', params.sourceIp)
    q.set('page', String(params.page ?? 0))
    q.set('size', String(params.size ?? 25))
    return requestJson<PagedIncidents>(`${API_BASE}/api/v1/incidents?${q.toString()}`)
  },

  getIncident: (id: string) => requestJson<Incident>(`${API_BASE}/api/v1/incidents/${id}`),

  updateIncidentStatus: (id: string, status: IncidentStatus, note: string) =>
    requestJson<Incident>(`${API_BASE}/api/v1/incidents/${id}/status`, {
      method: 'PATCH',
      body: JSON.stringify({ status, actor: 'soc-analyst-ui', note }),
    }),

  reprocessIncident: (id: string) =>
    requestJson<Incident>(`${API_BASE}/api/v1/incidents/${id}/reprocess`, {
      method: 'POST',
    }),

  ingestAlert: (payload: {
    sourceSystem: string
    eventType: string
    sourceIp: string
    targetHost?: string
    fileHash?: string
    severity: Severity
    rawLog?: string
  }) =>
    requestJson<Incident>(`${API_BASE}/api/v1/alerts`, {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  listBlacklist: () => requestJson<BlockedIp[]>(`${API_BASE}/api/v1/blacklist`),

  unblockIp: (id: string) =>
    requestJson<BlockedIp>(`${API_BASE}/api/v1/blacklist/${id}`, {
      method: 'DELETE',
    }),

  listPlaybooks: () =>
    requestJson<{ count: number; playbooks: PlaybookSummary[] }>(`${ENGINE_BASE}/api/v1/playbooks`),
}
