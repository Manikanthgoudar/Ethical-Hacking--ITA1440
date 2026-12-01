import { motion } from 'framer-motion'
import { CheckCircle2, AlertTriangle, XCircle, ChevronDown } from 'lucide-react'
import { cn } from '@/lib/utils'
import type { ChainNode } from '@/types'

interface ChainOfTrustProps {
  chain: ChainNode[]
}

const STATUS_ICON = {
  pass: CheckCircle2,
  warn: AlertTriangle,
  fail: XCircle,
}
const STATUS_COLOR = {
  pass: 'text-pass border-pass/40 bg-pass/5',
  warn: 'text-medium border-medium/40 bg-medium/5',
  fail: 'text-critical border-critical/40 bg-critical/5',
}
const ICON_COLOR = {
  pass: 'text-pass',
  warn: 'text-medium',
  fail: 'text-critical',
}

export function ChainOfTrust({ chain }: ChainOfTrustProps) {
  return (
    <div className="flex flex-col items-center gap-1" aria-label="DNSSEC chain of trust">
      {chain.map((node, i) => {
        const Icon = STATUS_ICON[node.status]
        return (
          <motion.div
            key={i}
            initial={{ opacity: 0, y: 10 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ delay: i * 0.1 }}
            className="w-full max-w-md"
          >
            <div
              className={cn(
                'flex items-start gap-3 rounded-xl border p-3',
                STATUS_COLOR[node.status],
              )}
            >
              <Icon
                className={cn('h-5 w-5 mt-0.5 flex-shrink-0', ICON_COLOR[node.status])}
                aria-hidden="true"
              />
              <div>
                <p className="text-sm font-semibold text-slate-100">{node.level}</p>
                <p className="text-xs text-slate-400 mt-0.5">{node.note}</p>
              </div>
            </div>
            {i < chain.length - 1 && (
              <div className="flex justify-center my-1">
                <ChevronDown className="h-4 w-4 text-slate-600" aria-hidden="true" />
              </div>
            )}
          </motion.div>
        )
      })}
    </div>
  )
}
