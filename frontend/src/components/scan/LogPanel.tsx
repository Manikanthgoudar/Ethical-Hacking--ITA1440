import { useEffect, useRef } from 'react'
import { motion, AnimatePresence } from 'framer-motion'
import { cn } from '@/lib/utils'

export interface LogEntry {
  ts: string
  message: string
  severity?: string
}

interface LogPanelProps {
  entries: LogEntry[]
}

function severityClass(sev?: string) {
  if (sev === 'critical') return 'text-critical'
  if (sev === 'high') return 'text-high'
  if (sev === 'medium') return 'text-medium'
  if (sev === 'info') return 'text-cyan'
  return 'text-slate-400'
}

export function LogPanel({ entries }: LogPanelProps) {
  const bottomRef = useRef<HTMLDivElement>(null)

  useEffect(() => {
    bottomRef.current?.scrollIntoView({ behavior: 'smooth' })
  }, [entries.length])

  return (
    <div
      className="card p-0 overflow-hidden"
      role="log"
      aria-label="Scan event log"
      aria-live="polite"
    >
      <div className="border-b border-[var(--border)] px-4 py-2.5 flex items-center gap-2">
        <span className="h-2 w-2 rounded-full bg-cyan animate-pulse" aria-hidden="true" />
        <span className="text-xs font-mono font-medium text-slate-400 uppercase tracking-wide">
          Live Log
        </span>
      </div>
      <div className="font-mono text-xs overflow-y-auto max-h-64 p-4 space-y-1 bg-navy-950">
        {entries.length === 0 && (
          <p className="text-slate-600 italic">Waiting for scan events…</p>
        )}
        <AnimatePresence initial={false}>
          {entries.map((e, i) => (
            <motion.div
              key={i}
              initial={{ opacity: 0, y: 4 }}
              animate={{ opacity: 1, y: 0 }}
              exit={{ opacity: 0 }}
              transition={{ duration: 0.15 }}
              className={cn('log-line', severityClass(e.severity))}
            >
              <span className="text-slate-600 mr-2">
                {new Date(e.ts).toLocaleTimeString()}
              </span>
              {e.message}
            </motion.div>
          ))}
        </AnimatePresence>
        <div ref={bottomRef} />
      </div>
    </div>
  )
}
