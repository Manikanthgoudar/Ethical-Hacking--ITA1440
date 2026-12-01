import { useEffect, useState, useMemo } from 'react'
import { useParams, Link, useNavigate } from 'react-router-dom'
import { motion } from 'framer-motion'
import {
  Download, FileJson, RefreshCw, Server, Shield, Globe,
  List, Database, ChevronRight, CheckCircle2, XCircle, AlertTriangle,
} from 'lucide-react'
import { api } from '@/api/client'
import type { ScanResult, Finding } from '@/types'
import { SEVERITY_ORDER, SEVERITY_META, formatDuration, formatDate, scoreColor, cn, copyToClipboard } from '@/lib/utils'
import { Button } from '@/components/ui/Button'
import { SeverityBadge, StatusBadge } from '@/components/ui/Badge'
import { SkeletonCard, Skeleton } from '@/components/ui/Skeleton'
import { EmptyState } from '@/components/ui/EmptyState'
import { ScoreGauge } from '@/components/charts/ScoreGauge'
import { SeverityDonut } from '@/components/charts/SeverityDonut'
import { FindingsPerNSBar } from '@/components/charts/FindingsPerNSBar'
import { ChainOfTrust } from '@/components/results/ChainOfTrust'
import { FindingCard } from '@/components/results/FindingCard'

type TabId = 'overview' | 'nameservers' | 'zone_transfer' | 'dnssec' | 'findings' | 'raw'

const TABS: { id: TabId; label: string; icon: React.ElementType }[] = [
  { id: 'overview', label: 'Overview', icon: Globe },
  { id: 'nameservers', label: 'Nameservers', icon: Server },
  { id: 'zone_transfer', label: 'Zone Transfer', icon: Shield },
  { id: 'dnssec', label: 'DNSSEC', icon: Shield },
  { id: 'findings', label: 'Findings', icon: List },
  { id: 'raw', label: 'Raw Data', icon: Database },
]

export function ResultsPage() {
  const { id } = useParams<{ id: string }>()
  const navigate = useNavigate()
  const [scan, setScan] = useState<ScanResult | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [activeTab, setActiveTab] = useState<TabId>('overview')
  const [severityFilter, setSeverityFilter] = useState<string>('all')
  const [sortAsc, setSortAsc] = useState(false)

  useEffect(() => {
    if (!id) return
    setLoading(true)
    api.getScan(id)
      .then(setScan)
      .catch((e) => setError(e.message))
      .finally(() => setLoading(false))
  }, [id])

  const findings = scan?.findings ?? []
  const filteredFindings = useMemo(() => {
    let f = [...findings]
    if (severityFilter !== 'all') f = f.filter((x) => x.severity === severityFilter)
    if (!sortAsc) {
      const ord = SEVERITY_ORDER as readonly string[]
      f.sort((a, b) => ord.indexOf(a.severity) - ord.indexOf(b.severity))
    } else {
      const ord = [...SEVERITY_ORDER].reverse() as readonly string[]
      f.sort((a, b) => ord.indexOf(a.severity) - ord.indexOf(b.severity))
    }
    return f
  }, [findings, severityFilter, sortAsc])

  const counts = useMemo(() => {
    const c: Record<string, number> = { critical: 0, high: 0, medium: 0, low: 0 }
    for (const f of findings) c[f.severity] = (c[f.severity] ?? 0) + 1
    return c
  }, [findings])

  if (loading) {
    return (
      <div className="mx-auto max-w-6xl px-4 py-8 space-y-4">
        <Skeleton className="h-8 w-64 mb-6" />
        <div className="grid md:grid-cols-3 gap-4">
          <SkeletonCard /><SkeletonCard /><SkeletonCard />
        </div>
        <SkeletonCard />
      </div>
    )
  }

  if (error || !scan) {
    return (
      <div className="mx-auto max-w-6xl px-4 py-8">
        <EmptyState
          title="Scan not found"
          description={error ?? 'This scan does not exist or has been deleted.'}
          action={<Button onClick={() => navigate('/scan')}>Start a new scan</Button>}
        />
      </div>
    )
  }

  return (
    <div className="mx-auto max-w-6xl px-4 py-8 space-y-6">
      {/* Header */}
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <div className="flex items-center gap-2 text-sm text-slate-500 mb-1">
            <Link to="/history" className="hover:text-cyan transition-colors">History</Link>
            <ChevronRight className="h-3 w-3" aria-hidden="true" />
            <span className="font-mono text-slate-300">{scan.domain}</span>
          </div>
          <h1 className="text-2xl font-bold font-mono text-cyan">{scan.domain}</h1>
          <p className="text-sm text-slate-400 mt-1">
            Scanned {formatDate(scan.created_at)} · Duration: {formatDuration(scan.duration_seconds)}
            {' · '}<StatusBadge status={scan.status} />
          </p>
        </div>
        <div className="flex gap-2 flex-wrap">
          <Button
            size="sm"
            variant="secondary"
            onClick={() => navigate(`/scan`)}
            aria-label="Re-scan this domain"
          >
            <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
            Re-scan
          </Button>
          <a href={api.reportPdfUrl(id!)} download>
            <Button size="sm" variant="outline">
              <Download className="h-3.5 w-3.5" aria-hidden="true" />
              PDF
            </Button>
          </a>
          <a href={api.reportJsonUrl(id!)} download>
            <Button size="sm" variant="outline">
              <FileJson className="h-3.5 w-3.5" aria-hidden="true" />
              JSON
            </Button>
          </a>
        </div>
      </div>

      {/* Summary cards */}
      <div className="grid grid-cols-2 md:grid-cols-6 gap-3">
        {/* Score */}
        <div className="card col-span-2 p-5 flex items-center gap-5">
          {scan.score != null && scan.grade ? (
            <ScoreGauge score={scan.score} grade={scan.grade} />
          ) : (
            <div className="text-slate-500">—</div>
          )}
          <div>
            <p className="text-xs text-slate-500 uppercase tracking-wide mb-1">Security Score</p>
            <p className="text-3xl font-bold font-mono" style={{ color: scoreColor(scan.score ?? 0) }}>
              {scan.score ?? '—'}
            </p>
            <p className="text-sm text-slate-400">out of 100</p>
          </div>
        </div>
        {/* Severity counts */}
        {SEVERITY_ORDER.map((sev) => (
          <div key={sev} className="card p-4 flex flex-col justify-between">
            <SeverityBadge severity={sev} />
            <p className="text-2xl font-bold font-mono mt-2" style={{ color: SEVERITY_META[sev].color }}>
              {counts[sev] ?? 0}
            </p>
          </div>
        ))}
      </div>

      {/* Tabs */}
      <div className="card p-0 overflow-hidden">
        <div
          className="flex overflow-x-auto border-b border-[var(--border)]"
          role="tablist"
          aria-label="Scan results tabs"
        >
          {TABS.map(({ id: tabId, label, icon: Icon }) => (
            <button
              key={tabId}
              role="tab"
              aria-selected={activeTab === tabId}
              aria-controls={`tabpanel-${tabId}`}
              onClick={() => setActiveTab(tabId)}
              className={cn(
                'flex items-center gap-1.5 px-4 py-3 text-sm font-medium whitespace-nowrap border-b-2 transition-colors',
                activeTab === tabId
                  ? 'border-cyan text-cyan'
                  : 'border-transparent text-slate-400 hover:text-slate-200',
              )}
            >
              <Icon className="h-3.5 w-3.5" aria-hidden="true" />
              {label}
            </button>
          ))}
        </div>

        <div className="p-5" id={`tabpanel-${activeTab}`} role="tabpanel">
          {activeTab === 'overview' && <OverviewTab scan={scan} counts={counts} findings={findings} />}
          {activeTab === 'nameservers' && <NameserversTab ns={scan.ns_records ?? []} />}
          {activeTab === 'zone_transfer' && <ZoneTransferTab axfr={scan.axfr_results ?? []} />}
          {activeTab === 'dnssec' && <DNSSECTab dnssec={scan.dnssec_results} />}
          {activeTab === 'findings' && (
            <FindingsTab
              findings={filteredFindings}
              allFindings={findings}
              severityFilter={severityFilter}
              onFilterChange={setSeverityFilter}
              sortAsc={sortAsc}
              onToggleSort={() => setSortAsc((s) => !s)}
            />
          )}
          {activeTab === 'raw' && <RawDataTab scan={scan} />}
        </div>
      </div>
    </div>
  )
}

// ---- Tab panels ----

function OverviewTab({ scan, counts, findings }: {
  scan: ScanResult; counts: Record<string, number>; findings: Finding[]
}) {
  return (
    <div className="grid md:grid-cols-2 gap-6">
      <div>
        <h3 className="text-sm font-semibold text-slate-300 mb-3">Findings by Severity</h3>
        <SeverityDonut findings={findings} />
      </div>
      <div>
        <h3 className="text-sm font-semibold text-slate-300 mb-3">Findings per Target</h3>
        <FindingsPerNSBar findings={findings} />
      </div>
    </div>
  )
}

function NameserversTab({ ns }: { ns: ReturnType<() => ScanResult['ns_records']> }) {
  if (!ns || !ns.length) {
    return <EmptyState title="No nameservers" description="NS discovery returned no results." />
  }
  return (
    <div className="overflow-x-auto">
      <table className="w-full text-sm" aria-label="Nameservers">
        <thead>
          <tr className="text-xs text-slate-500 uppercase tracking-wide border-b border-[var(--border)]">
            <th className="pb-2 text-left font-medium">Nameserver</th>
            <th className="pb-2 text-left font-medium">IPv4</th>
            <th className="pb-2 text-left font-medium">IPv6</th>
            <th className="pb-2 text-left font-medium">RTT</th>
            <th className="pb-2 text-left font-medium">Reachable</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-[var(--border)]">
          {ns.map((n, i) => (
            <tr key={i} className="text-slate-300">
              <td className="py-3 font-mono">{n.hostname}</td>
              <td className="py-3 font-mono text-xs">{n.ipv4.join(', ') || '—'}</td>
              <td className="py-3 font-mono text-xs">{n.ipv6.join(', ') || '—'}</td>
              <td className="py-3 text-xs">{n.response_time_ms != null ? `${n.response_time_ms}ms` : '—'}</td>
              <td className="py-3">
                {n.reachable ? (
                  <CheckCircle2 className="h-4 w-4 text-pass" aria-label="Reachable" />
                ) : (
                  <XCircle className="h-4 w-4 text-critical" aria-label="Unreachable" />
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

function ZoneTransferTab({ axfr }: { axfr: ScanResult['axfr_results'] }) {
  if (!axfr || !axfr.length) {
    return <EmptyState title="No AXFR results" description="Zone transfer tests were not performed or returned no data." />
  }
  const [expanded, setExpanded] = useState<string | null>(null)
  return (
    <div className="space-y-3">
      {axfr.map((a, i) => (
        <div
          key={i}
          className={cn(
            'card overflow-hidden',
            a.status === 'vulnerable' && 'border-critical/40',
          )}
        >
          <div className="flex items-center gap-3 p-4 flex-wrap">
            {a.status === 'vulnerable' ? (
              <span className="inline-flex items-center gap-1 rounded-md border border-critical/30 bg-critical/10 text-critical px-2 py-0.5 text-xs font-bold uppercase">
                <AlertTriangle className="h-3 w-3" aria-hidden="true" />
                VULNERABLE
              </span>
            ) : (
              <span className={cn(
                'inline-flex items-center rounded-md border px-2 py-0.5 text-xs font-medium uppercase',
                a.status === 'refused' ? 'border-pass/30 bg-pass/10 text-pass' : 'border-slate-500/30 bg-slate-500/10 text-slate-400',
              )}>
                {a.status}
              </span>
            )}
            <span className="font-mono text-sm text-slate-200">{a.nameserver}</span>
            <span className="font-mono text-xs text-slate-500">({a.ip})</span>
            {a.record_count != null && (
              <span className="ml-auto text-xs text-slate-400">{a.record_count} records</span>
            )}
          </div>
          {a.status === 'vulnerable' && a.record_preview && (
            <div className="border-t border-[var(--border)]">
              <button
                className="w-full text-left px-4 py-2 text-xs text-slate-400 hover:text-slate-200 flex items-center gap-1"
                onClick={() => setExpanded(expanded === `${i}` ? null : `${i}`)}
                aria-expanded={expanded === `${i}`}
              >
                {expanded === `${i}` ? '▲ Hide' : '▼ Show'} record preview (first {a.record_preview.length})
              </button>
              {expanded === `${i}` && (
                <pre className="px-4 pb-4 text-xs font-mono text-slate-300 overflow-auto max-h-72 bg-navy-950">
                  {a.record_preview.join('\n')}
                </pre>
              )}
            </div>
          )}
        </div>
      ))}
    </div>
  )
}

function DNSSECTab({ dnssec }: { dnssec: ScanResult['dnssec_results'] }) {
  if (!dnssec) return <EmptyState title="DNSSEC data unavailable" description="DNSSEC checks were not performed." />

  const Row = ({ label, ok, note }: { label: string; ok: boolean | null; note?: string }) => (
    <div className="flex items-start gap-3 py-2.5 border-b border-[var(--border)] last:border-0">
      {ok === null ? (
        <span className="h-5 w-5 text-slate-500">—</span>
      ) : ok ? (
        <CheckCircle2 className="h-5 w-5 text-pass flex-shrink-0" aria-label="Pass" />
      ) : (
        <XCircle className="h-5 w-5 text-critical flex-shrink-0" aria-label="Fail" />
      )}
      <div>
        <p className="text-sm font-medium text-slate-200">{label}</p>
        {note && <p className="text-xs text-slate-400 mt-0.5">{note}</p>}
      </div>
    </div>
  )

  return (
    <div className="grid md:grid-cols-2 gap-8">
      <div>
        <h3 className="text-sm font-semibold text-slate-300 mb-4">Chain of Trust</h3>
        <ChainOfTrust chain={dnssec.chain_of_trust} />
      </div>
      <div>
        <h3 className="text-sm font-semibold text-slate-300 mb-4">DNSSEC Checks</h3>
        <div className="card p-4">
          <Row label="DNSSEC Enabled" ok={dnssec.enabled} />
          <Row label="DNSKEY Present" ok={dnssec.dnskey_present} />
          <Row label="DS at Parent" ok={dnssec.ds_present_at_parent} note="Delegation Signer at parent zone" />
          <Row label="Signature Valid" ok={dnssec.signature_valid} />
          <Row label="NSEC/NSEC3 Present" ok={dnssec.nsec_nsec3_present} note="Authenticated denial-of-existence" />
          <Row
            label="Expired RRSIGs"
            ok={dnssec.rrsig_expired.length === 0}
            note={dnssec.rrsig_expired.length > 0 ? `${dnssec.rrsig_expired.length} expired signature(s)` : undefined}
          />
          <Row
            label="Algorithm Warnings"
            ok={dnssec.algorithm_issues.length === 0}
            note={dnssec.algorithm_issues.length > 0 ? dnssec.algorithm_issues[0].issue : undefined}
          />
        </div>
        {dnssec.errors.length > 0 && (
          <div className="mt-4">
            <h4 className="text-xs font-semibold text-slate-500 uppercase tracking-wide mb-2">Errors</h4>
            <ul className="space-y-1">
              {dnssec.errors.map((e, i) => (
                <li key={i} className="text-xs text-critical/80 font-mono">{e}</li>
              ))}
            </ul>
          </div>
        )}
        {(dnssec.ksk_info.length > 0 || dnssec.zsk_info.length > 0) && (
          <div className="mt-4">
            <h4 className="text-xs font-semibold text-slate-500 uppercase tracking-wide mb-2">Keys</h4>
            <div className="space-y-2">
              {[...dnssec.ksk_info, ...dnssec.zsk_info].map((k, i) => (
                <div key={i} className="card p-3 text-xs font-mono text-slate-300">
                  <span className={cn('font-bold', k.type === 'KSK' ? 'text-cyan' : 'text-slate-400')}>
                    {k.type}
                  </span>
                  {' · '}tag {k.key_tag} · {k.algorithm}
                  {k.key_size_bits && ` · ${k.key_size_bits} bits`}
                </div>
              ))}
            </div>
          </div>
        )}
      </div>
    </div>
  )
}

function FindingsTab({
  findings, allFindings, severityFilter, onFilterChange, sortAsc, onToggleSort,
}: {
  findings: Finding[]
  allFindings: Finding[]
  severityFilter: string
  onFilterChange: (s: string) => void
  sortAsc: boolean
  onToggleSort: () => void
}) {
  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-3">
        <div className="flex items-center gap-2 flex-wrap" role="group" aria-label="Filter by severity">
          {(['all', ...SEVERITY_ORDER] as const).map((sev) => (
            <button
              key={sev}
              onClick={() => onFilterChange(sev)}
              className={cn(
                'px-3 py-1 rounded-lg text-xs font-medium transition-colors border',
                severityFilter === sev
                  ? 'bg-cyan/10 border-cyan/40 text-cyan'
                  : 'border-[var(--border)] text-slate-400 hover:text-slate-200',
              )}
              aria-pressed={severityFilter === sev}
            >
              {sev === 'all' ? `All (${allFindings.length})` : (
                <>
                  {SEVERITY_META[sev].label}
                  <span className="ml-1 opacity-70">
                    ({allFindings.filter((f) => f.severity === sev).length})
                  </span>
                </>
              )}
            </button>
          ))}
        </div>
        <button
          onClick={onToggleSort}
          className="ml-auto text-xs text-slate-400 hover:text-slate-200 flex items-center gap-1 border border-[var(--border)] px-3 py-1 rounded-lg"
          aria-label={`Sort by severity ${sortAsc ? 'descending' : 'ascending'}`}
        >
          Sort: {sortAsc ? 'Low → Critical' : 'Critical → Low'}
        </button>
      </div>
      {findings.length === 0 ? (
        <EmptyState
          icon={<CheckCircle2 className="h-8 w-8 text-pass" aria-hidden="true" />}
          title="No findings"
          description={severityFilter !== 'all' ? 'No findings match this filter.' : 'No misconfigurations found.'}
        />
      ) : (
        <div className="space-y-2">
          {findings.map((f) => (
            <FindingCard key={f.id} finding={f} />
          ))}
        </div>
      )}
    </div>
  )
}

function RawDataTab({ scan }: { scan: ScanResult }) {
  const [copied, setCopied] = useState(false)
  const json = JSON.stringify(scan, null, 2)
  async function handleCopy() {
    await copyToClipboard(json)
    setCopied(true)
    setTimeout(() => setCopied(false), 2000)
  }
  return (
    <div>
      <div className="flex justify-end mb-2">
        <button
          onClick={handleCopy}
          className="text-xs text-slate-500 hover:text-cyan flex items-center gap-1"
        >
          <span>{copied ? '✓ Copied' : 'Copy JSON'}</span>
        </button>
      </div>
      <pre className="bg-navy-950 rounded-xl p-4 text-xs font-mono text-slate-300 overflow-auto max-h-[60vh] leading-relaxed">
        {json}
      </pre>
    </div>
  )
}
