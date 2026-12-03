import { useState } from 'react'
import { motion, AnimatePresence } from 'framer-motion'
import { ChevronDown, ChevronUp, Copy, Check, ExternalLink } from 'lucide-react'
import { SeverityBadge, FindingTypeBadge } from '@/components/ui/Badge'
import { copyToClipboard } from '@/lib/utils'
import type { Finding } from '@/types'

interface FindingCardProps {
  finding: Finding
  defaultOpen?: boolean
}

export function FindingCard({ finding, defaultOpen = false }: FindingCardProps) {
  const [open, setOpen] = useState(defaultOpen)
  const [copied, setCopied] = useState(false)

  async function handleCopy() {
    await copyToClipboard(finding.remediation)
    setCopied(true)
    setTimeout(() => setCopied(false), 2000)
  }

  return (
    <div className="card overflow-hidden">
      <button
        className="w-full flex items-center gap-3 p-4 text-left hover:bg-navy-700/30 transition-colors"
        onClick={() => setOpen((o) => !o)}
        aria-expanded={open}
        aria-controls={`finding-${finding.id}`}
      >
        <SeverityBadge severity={finding.severity} className="flex-shrink-0" />
        <span className="flex-1 text-sm font-medium text-slate-200 min-w-0 truncate">
          {finding.title}
        </span>
        {finding.finding_type && (
          <FindingTypeBadge type={finding.finding_type} className="flex-shrink-0 hidden md:inline-flex" />
        )}
        <span className="text-xs text-slate-500 flex-shrink-0 hidden sm:block">
          {finding.affected}
        </span>
        {open ? (
          <ChevronUp className="h-4 w-4 text-slate-500 flex-shrink-0" aria-hidden="true" />
        ) : (
          <ChevronDown className="h-4 w-4 text-slate-500 flex-shrink-0" aria-hidden="true" />
        )}
      </button>

      <AnimatePresence initial={false}>
        {open && (
          <motion.div
            id={`finding-${finding.id}`}
            initial={{ height: 0, opacity: 0 }}
            animate={{ height: 'auto', opacity: 1 }}
            exit={{ height: 0, opacity: 0 }}
            transition={{ duration: 0.2 }}
            className="overflow-hidden"
          >
            <div className="border-t border-[var(--border)] px-4 py-4 space-y-4">
              <div>
                <p className="text-xs font-semibold uppercase tracking-wide text-slate-500 mb-1">
                  Affected
                </p>
                <p className="text-sm font-mono text-slate-300">{finding.affected}</p>
              </div>
              <div>
                <p className="text-xs font-semibold uppercase tracking-wide text-slate-500 mb-1">
                  Evidence
                </p>
                <p className="text-sm text-slate-300 font-mono bg-navy-950 rounded-lg p-2.5 overflow-auto">
                  {finding.evidence}
                </p>
              </div>
              <div>
                <p className="text-xs font-semibold uppercase tracking-wide text-slate-500 mb-1">
                  Explanation
                </p>
                <p className="text-sm text-slate-400 leading-relaxed">{finding.explanation}</p>
              </div>
              <div>
                <div className="flex items-start justify-between gap-2 mb-1">
                  <p className="text-xs font-semibold uppercase tracking-wide text-slate-500">
                    Remediation
                  </p>
                  <button
                    onClick={handleCopy}
                    className="flex items-center gap-1 text-xs text-slate-500 hover:text-cyan transition-colors"
                    aria-label="Copy remediation to clipboard"
                  >
                    {copied ? (
                      <Check className="h-3 w-3 text-pass" aria-hidden="true" />
                    ) : (
                      <Copy className="h-3 w-3" aria-hidden="true" />
                    )}
                    {copied ? 'Copied' : 'Copy'}
                  </button>
                </div>
                <p className="text-sm text-slate-300 leading-relaxed">{finding.remediation}</p>
              </div>
              {finding.rfc && (
                <div>
                  <p className="text-xs font-semibold uppercase tracking-wide text-slate-500 mb-1">
                    Reference
                  </p>
                  <span className="text-xs text-cyan">{finding.rfc}</span>
                </div>
              )}
            </div>
          </motion.div>
        )}
      </AnimatePresence>
    </div>
  )
}
