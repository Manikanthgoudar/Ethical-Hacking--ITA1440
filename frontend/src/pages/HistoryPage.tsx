import { useEffect, useState, useMemo } from 'react'
import { useNavigate } from 'react-router-dom'
import { Search, Trash2, ExternalLink, TrendingUp, ChevronLeft, ChevronRight } from 'lucide-react'
import { LineChart, Line, XAxis, YAxis, Tooltip, ResponsiveContainer, CartesianGrid } from 'recharts'
import { api } from '@/api/client'
import type { ScanSummary } from '@/types'
import { formatDate, formatDuration, scoreColor, gradeColor, cn } from '@/lib/utils'
import { Button } from '@/components/ui/Button'
import { SeverityBadge, StatusBadge, ModeBadge } from '@/components/ui/Badge'
import { Skeleton } from '@/components/ui/Skeleton'
import { EmptyState } from '@/components/ui/EmptyState'
import { useAppToast } from '@/App'

const PAGE_SIZE = 20

export function HistoryPage() {
  const navigate = useNavigate()
  const toast = useAppToast()
  const [scans, setScans] = useState<ScanSummary[]>([])
  const [total, setTotal] = useState(0)
  const [page, setPage] = useState(0)
  const [search, setSearch] = useState('')
  const [debouncedSearch, setDebouncedSearch] = useState('')
  const [loading, setLoading] = useState(true)
  const [deleting, setDeleting] = useState<string | null>(null)
  const [selected, setSelected] = useState<string[]>([])
  const [trendDomain, setTrendDomain] = useState<string | null>(null)

  // Debounce search
  useEffect(() => {
    const t = setTimeout(() => setDebouncedSearch(search), 300)
    return () => clearTimeout(t)
  }, [search])

  useEffect(() => { setPage(0) }, [debouncedSearch])

  useEffect(() => {
    setLoading(true)
    api.listScans({ domain: debouncedSearch || undefined, limit: PAGE_SIZE, offset: page * PAGE_SIZE })
      .then((r) => { setScans(r.items); setTotal(r.total) })
      .catch(() => toast({ title: 'Failed to load history', variant: 'destructive' }))
      .finally(() => setLoading(false))
  }, [debouncedSearch, page])

  async function handleDelete(id: string) {
    setDeleting(id)
    await api.deleteScan(id)
    setScans((s) => s.filter((x) => x.id !== id))
    setTotal((t) => t - 1)
    setDeleting(null)
    toast({ title: 'Scan deleted', variant: 'default' })
  }

  const trendData = useMemo(() => {
    if (!trendDomain) return []
    return scans
      .filter((s) => s.domain === trendDomain && s.status === 'done' && s.score != null)
      .sort((a, b) => (a.created_at ?? '').localeCompare(b.created_at ?? ''))
      .map((s) => ({ date: formatDate(s.created_at).split(',')[0], score: s.score }))
  }, [scans, trendDomain])

  const totalPages = Math.ceil(total / PAGE_SIZE)

  return (
    <div className="mx-auto max-w-6xl px-4 py-8 space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-slate-100">Scan History</h1>
          <p className="text-sm text-slate-400 mt-0.5">{total} scan{total !== 1 ? 's' : ''} recorded</p>
        </div>
        <Button onClick={() => navigate('/scan')}>+ New Scan</Button>
      </div>

      {/* Search */}
      <div className="relative">
        <Search className="absolute left-3.5 top-1/2 -translate-y-1/2 h-4 w-4 text-slate-500 pointer-events-none" aria-hidden="true" />
        <input
          type="search"
          placeholder="Filter by domain…"
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          className="input-base pl-10"
          aria-label="Search scan history by domain"
        />
      </div>

      {/* Trend chart */}
      {trendDomain && trendData.length > 1 && (
        <div className="card p-5">
          <div className="flex items-center justify-between mb-4">
            <div className="flex items-center gap-2">
              <TrendingUp className="h-4 w-4 text-cyan" aria-hidden="true" />
              <h3 className="text-sm font-semibold text-slate-300">Score trend for <span className="font-mono text-cyan">{trendDomain}</span></h3>
            </div>
            <button onClick={() => setTrendDomain(null)} className="text-xs text-slate-500 hover:text-slate-200">
              Close
            </button>
          </div>
          <div className="h-40">
            <ResponsiveContainer width="100%" height="100%">
              <LineChart data={trendData}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e2d45" />
                <XAxis dataKey="date" tick={{ fill: '#94a3b8', fontSize: 10 }} />
                <YAxis domain={[0, 100]} tick={{ fill: '#94a3b8', fontSize: 10 }} />
                <Tooltip
                  contentStyle={{ background: '#0f1a2e', border: '1px solid #1e2d45', borderRadius: '8px' }}
                />
                <Line type="monotone" dataKey="score" stroke="#22D3EE" strokeWidth={2} dot={{ r: 3 }} />
              </LineChart>
            </ResponsiveContainer>
          </div>
        </div>
      )}

      {/* Table */}
      {loading ? (
        <div className="space-y-2">
          {Array.from({ length: 5 }).map((_, i) => (
            <Skeleton key={i} className="h-14 w-full" />
          ))}
        </div>
      ) : scans.length === 0 ? (
        <EmptyState
          title="No scans found"
          description={debouncedSearch ? `No scans for "${debouncedSearch}".` : 'Start your first DNS audit.'}
          action={<Button onClick={() => navigate('/scan')}>Start a scan</Button>}
        />
      ) : (
        <div className="card p-0 overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-sm" aria-label="Scan history">
              <thead>
                <tr className="text-xs text-slate-500 uppercase tracking-wide border-b border-[var(--border)] bg-navy-800/40">
                  <th className="px-4 py-3 text-left font-medium">Domain</th>
                  <th className="px-4 py-3 text-left font-medium">Mode</th>
                  <th className="px-4 py-3 text-left font-medium">Date</th>
                  <th className="px-4 py-3 text-left font-medium">Score</th>
                  <th className="px-4 py-3 text-left font-medium">Status</th>
                  <th className="px-4 py-3 text-left font-medium">Duration</th>
                  <th className="px-4 py-3 text-right font-medium">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--border)]">
                {scans.map((s) => (
                  <tr
                    key={s.id}
                    className="hover:bg-navy-700/20 transition-colors cursor-pointer"
                    onClick={() => s.status === 'done' && navigate(`/results/${s.id}`)}
                  >
                    <td className="px-4 py-3">
                      <div className="flex items-center gap-2">
                        <span className="font-mono text-slate-200">{s.domain}</span>
                        <button
                          onClick={(e) => { e.stopPropagation(); setTrendDomain(s.domain) }}
                          className="text-slate-600 hover:text-cyan transition-colors"
                          aria-label={`View score trend for ${s.domain}`}
                        >
                          <TrendingUp className="h-3.5 w-3.5" aria-hidden="true" />
                        </button>
                      </div>
                    </td>
                    <td className="px-4 py-3">
                      <ModeBadge isDemo={s.is_demo} />
                    </td>
                    <td className="px-4 py-3 text-xs text-slate-400 whitespace-nowrap">
                      {formatDate(s.created_at)}
                    </td>
                    <td className="px-4 py-3">
                      {s.score != null ? (
                        <span className="font-mono font-bold" style={{ color: scoreColor(s.score) }}>
                          {s.score} ({s.grade})
                        </span>
                      ) : '—'}
                    </td>
                    <td className="px-4 py-3">
                      <StatusBadge status={s.status} />
                    </td>
                    <td className="px-4 py-3 text-xs text-slate-400">
                      {formatDuration(s.duration_seconds)}
                    </td>
                    <td className="px-4 py-3 text-right">
                      <div className="flex items-center justify-end gap-1">
                        {s.status === 'done' && (
                          <button
                            onClick={(e) => { e.stopPropagation(); navigate(`/results/${s.id}`) }}
                            className="p-1.5 text-slate-500 hover:text-cyan rounded-lg hover:bg-cyan/10 transition-colors"
                            aria-label={`Open results for ${s.domain}`}
                          >
                            <ExternalLink className="h-3.5 w-3.5" aria-hidden="true" />
                          </button>
                        )}
                        <button
                          onClick={(e) => { e.stopPropagation(); handleDelete(s.id) }}
                          disabled={deleting === s.id}
                          className="p-1.5 text-slate-500 hover:text-critical rounded-lg hover:bg-critical/10 transition-colors disabled:opacity-50"
                          aria-label={`Delete scan for ${s.domain}`}
                        >
                          <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {totalPages > 1 && (
            <div className="flex items-center justify-between px-4 py-3 border-t border-[var(--border)]">
              <span className="text-xs text-slate-500">Page {page + 1} of {totalPages}</span>
              <div className="flex gap-2">
                <Button size="sm" variant="ghost" onClick={() => setPage((p) => p - 1)} disabled={page === 0}>
                  <ChevronLeft className="h-3.5 w-3.5" aria-hidden="true" />
                </Button>
                <Button size="sm" variant="ghost" onClick={() => setPage((p) => p + 1)} disabled={page >= totalPages - 1}>
                  <ChevronRight className="h-3.5 w-3.5" aria-hidden="true" />
                </Button>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  )
}
