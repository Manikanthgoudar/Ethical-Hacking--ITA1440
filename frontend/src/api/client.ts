import type {
  ScanResult,
  ScanSummary,
  HistoryResponse,
  StartScanPayload,
} from '@/types'

const BASE = '/api'

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`${BASE}${path}`, {
    headers: { 'Content-Type': 'application/json', ...init?.headers },
    ...init,
  })
  if (!res.ok) {
    const body = await res.json().catch(() => ({}))
    throw new Error(body.detail ?? `HTTP ${res.status}`)
  }
  return res.json()
}

export const api = {
  health: () => request<{ status: string }>('/health'),

  startScan: (payload: StartScanPayload) =>
    request<{ scan_id: string; domain: string }>('/scans', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  getScan: (id: string) => request<ScanResult>(`/scans/${id}`),

  listScans: (params?: { domain?: string; limit?: number; offset?: number }) => {
    const qs = new URLSearchParams()
    if (params?.domain) qs.set('domain', params.domain)
    if (params?.limit != null) qs.set('limit', String(params.limit))
    if (params?.offset != null) qs.set('offset', String(params.offset))
    const q = qs.toString()
    return request<HistoryResponse>(`/scans${q ? `?${q}` : ''}`)
  },

  deleteScan: (id: string) =>
    fetch(`${BASE}/scans/${id}`, { method: 'DELETE' }),

  reportPdfUrl: (id: string) => `${BASE}/scans/${id}/report.pdf`,
  reportJsonUrl: (id: string) => `${BASE}/scans/${id}/report.json`,

  subscribeToScan: (id: string) => new EventSource(`${BASE}/scans/${id}/events`),
}
