import { useState, useRef, useCallback } from 'react'
import { useNavigate } from 'react-router-dom'
import { api } from '@/api/client'
import { isDemoDomain } from '@/types'
import { ScanForm } from '@/components/scan/ScanForm'
import { PipelineStepper, DEFAULT_STAGES, type Stage } from '@/components/scan/PipelineStepper'
import { LogPanel, type LogEntry } from '@/components/scan/LogPanel'
import { useAppToast } from '@/App'

export function ScanPage() {
  const navigate = useNavigate()
  const toast = useAppToast()
  const [scanning, setScanning] = useState(false)
  const [stages, setStages] = useState<Stage[]>(DEFAULT_STAGES)
  const [log, setLog] = useState<LogEntry[]>([])
  const [domain, setDomain] = useState<string | null>(null)
  const esRef = useRef<EventSource | null>(null)

  const startScan = useCallback(
    async (domainInput: string, options: { zone_transfer: boolean; dnssec: boolean }) => {
      setScanning(true)
      setStages(DEFAULT_STAGES.map((s) => ({ ...s, status: 'pending' })))
      setLog([])
      setDomain(domainInput)

      try {
        const { scan_id } = await api.startScan({
          domain: domainInput,
          consent: true,
          options,
        })

        // Open SSE stream for progress
        const es = api.subscribeToScan(scan_id)
        esRef.current = es

        es.onmessage = (ev) => {
          try {
            const data = JSON.parse(ev.data)
            switch (data.type) {
              case 'scan_started':
                setLog((l) => [...l, { ts: data.ts, message: `Scan started for ${data.domain}` }])
                break
              case 'stage_update':
                setStages((prev) =>
                  prev.map((s) =>
                    s.id === data.stage
                      ? { ...s, status: data.status, error: data.error }
                      : s,
                  ),
                )
                if (data.status === 'running') {
                  setLog((l) => [...l, { ts: data.ts, message: `▶ ${data.label}…` }])
                } else if (data.status === 'done') {
                  setLog((l) => [...l, { ts: data.ts, message: `✓ ${data.label} complete` }])
                }
                break
              case 'log':
                setLog((l) => [...l, { ts: data.ts, message: data.message, severity: data.severity }])
                break
              case 'scan_complete':
                setLog((l) => [...l, { ts: data.ts, message: `Scan complete — score ${data.score}/100 (${data.grade})` }])
                if (data.partial) {
                  setLog((l) => [...l, {
                    ts: data.ts,
                    message: '⚠ Some stages failed — results are partial. See the results page for details.',
                    severity: 'critical',
                  }])
                }
                if (data.mode === 'demo') {
                  setLog((l) => [...l, { ts: data.ts, message: 'Demo scan — results are fixture data, not a genuine audit.', severity: 'critical' }])
                }
                es.close()
                setTimeout(() => navigate(`/results/${scan_id}`), 1200)
                break
              case 'scan_failed':
                setLog((l) => [...l, { ts: data.ts, message: `✗ FAILED: ${data.error}`, severity: 'critical' }])
                es.close()
                setScanning(false)
                toast({
                  title: 'Scan failed',
                  description: data.error,
                  variant: 'destructive',
                })
                break
            }
          } catch {
            // ignore malformed events
          }
        }

        es.onerror = () => {
          // Stream may end after scan_complete; check result
          es.close()
          setTimeout(async () => {
            try {
              const result = await api.getScan(scan_id)
              if (result.status === 'done') navigate(`/results/${scan_id}`)
              else if (result.status === 'failed') {
                setScanning(false)
                toast({ title: 'Scan failed', description: result.error_message ?? 'Unknown error', variant: 'destructive' })
              }
            } catch {
              setScanning(false)
            }
          }, 1000)
        }
      } catch (err) {
        setScanning(false)
        toast({
          title: 'Could not start scan',
          description: err instanceof Error ? err.message : 'Unknown error',
          variant: 'destructive',
        })
      }
    },
    [navigate, toast],
  )

  return (
    <div className="mx-auto max-w-6xl px-4 py-8">
      <header className="mb-8">
        <h1 className="text-2xl font-bold text-slate-100">Audit Console</h1>
        <p className="mt-1 text-sm text-slate-400">
          Run a non-intrusive DNS security audit: nameserver discovery, zone transfer exposure and DNSSEC validation.
        </p>
      </header>

      {domain && isDemoDomain(domain) && (
        <div className="mb-6 rounded-xl border border-medium/30 bg-medium/10 px-4 py-3" role="note">
          <p className="text-sm text-medium">
            <span className="font-semibold">DEMO MODE —</span> this scan uses predefined fixture data
            and performs no live DNS queries. Results are stored as demo data.
          </p>
        </div>
      )}

      <div className="grid lg:grid-cols-[2fr_1fr] gap-8">
        {/* Form column */}
        <div>
          {!scanning && !domain && <ScanForm onSubmit={startScan} loading={false} />}
          {scanning && (
            <div className="space-y-6">
              <div className="card p-5 border-cyan/30">
                <p className="text-sm text-slate-400 mb-1">Scanning</p>
                <p className="text-xl font-mono font-semibold text-cyan break-all">
                  {domain}
                </p>
              </div>
              <PipelineStepper stages={stages} />
              <LogPanel entries={log} />
            </div>
          )}
          {!scanning && domain && (
            <div className="space-y-6">
              <PipelineStepper stages={stages} />
              <LogPanel entries={log} />
              <button
                className="text-sm text-cyan hover:underline"
                onClick={() => { setDomain(null); setLog([]); setStages(DEFAULT_STAGES) }}
              >
                ← Start a new scan
              </button>
            </div>
          )}
        </div>

        {/* Info sidebar */}
        <aside className="space-y-4">
          <div className="card p-5">
            <h3 className="text-sm font-semibold text-slate-300 mb-3">What gets checked</h3>
            <ul className="text-sm text-slate-400 space-y-2" role="list">
              <li>• NS records and A/AAAA addresses</li>
              <li>• Zone transfer (AXFR) exposure per nameserver</li>
              <li>• DNSKEY / DS / RRSIG validation</li>
              <li>• Chain of trust: Root → TLD → Domain</li>
              <li>• Deprecated algorithms and weak key sizes</li>
              <li>• Nameserver redundancy and subnet diversity</li>
            </ul>
          </div>
          <div className="card p-5">
            <h3 className="text-sm font-semibold text-slate-300 mb-3">Ethics & scope</h3>
            <p className="text-sm text-slate-400 leading-relaxed">
              DNSGuard performs only non-intrusive queries (DNS lookups and one AXFR attempt per
              nameserver). No brute force, exploitation or intrusive testing. Only scan domains
              you own or have written permission to test.
            </p>
          </div>
        </aside>
      </div>
    </div>
  )
}
