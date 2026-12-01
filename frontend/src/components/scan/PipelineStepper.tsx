import { motion } from 'framer-motion'
import { CheckCircle2, XCircle, Loader2, Circle } from 'lucide-react'
import { cn } from '@/lib/utils'

export type StageStatus = 'pending' | 'running' | 'done' | 'failed'

export interface Stage {
  id: string
  label: string
  status: StageStatus
  error?: string
}

const DEFAULT_STAGES: Stage[] = [
  { id: 'ns_discovery', label: 'NS Discovery', status: 'pending' },
  { id: 'zone_transfer', label: 'Zone Transfer (AXFR)', status: 'pending' },
  { id: 'dnssec_validation', label: 'DNSSEC Validation', status: 'pending' },
  { id: 'risk_scoring', label: 'Risk Scoring', status: 'pending' },
  { id: 'reporting', label: 'Report Generation', status: 'pending' },
]

interface PipelineStepperProps {
  stages?: Stage[]
}

export function PipelineStepper({ stages = DEFAULT_STAGES }: PipelineStepperProps) {
  return (
    <div className="card p-5">
      <h2 className="text-sm font-semibold text-slate-300 uppercase tracking-wide mb-4">
        Audit Pipeline
      </h2>
      <ol className="space-y-3" aria-label="Audit pipeline progress">
        {stages.map((stage, i) => (
          <motion.li
            key={stage.id}
            initial={{ opacity: 0, x: -10 }}
            animate={{ opacity: 1, x: 0 }}
            transition={{ delay: i * 0.05 }}
            className={cn(
              'flex items-center gap-3 p-3 rounded-lg border transition-colors',
              stage.status === 'running' && 'border-cyan/40 bg-cyan/5',
              stage.status === 'done' && 'border-pass/30 bg-pass/5',
              stage.status === 'failed' && 'border-critical/40 bg-critical/5',
              stage.status === 'pending' && 'border-transparent bg-transparent',
            )}
          >
            <span className="flex-shrink-0">
              {stage.status === 'pending' && (
                <Circle className="h-5 w-5 text-slate-600" aria-hidden="true" />
              )}
              {stage.status === 'running' && (
                <Loader2 className="h-5 w-5 text-cyan animate-spin" aria-label="Running" />
              )}
              {stage.status === 'done' && (
                <CheckCircle2 className="h-5 w-5 text-pass" aria-label="Complete" />
              )}
              {stage.status === 'failed' && (
                <XCircle className="h-5 w-5 text-critical" aria-label="Failed" />
              )}
            </span>
            <div className="flex-1 min-w-0">
              <div className="flex items-center gap-2">
                <span
                  className={cn(
                    'text-sm font-medium',
                    stage.status === 'running' && 'text-cyan',
                    stage.status === 'done' && 'text-pass',
                    stage.status === 'failed' && 'text-critical',
                    stage.status === 'pending' && 'text-slate-500',
                  )}
                >
                  {stage.label}
                </span>
                <span
                  className={cn(
                    'text-xs font-mono px-1.5 py-0.5 rounded',
                    stage.status === 'running' && 'text-cyan bg-cyan/10',
                    stage.status === 'done' && 'text-pass bg-pass/10',
                    stage.status === 'failed' && 'text-critical bg-critical/10',
                    stage.status === 'pending' && 'text-slate-600',
                  )}
                  aria-label={`Status: ${stage.status}`}
                >
                  {stage.status}
                </span>
              </div>
              {stage.status === 'failed' && stage.error && (
                <p className="mt-1 text-xs text-critical/80">{stage.error}</p>
              )}
            </div>
          </motion.li>
        ))}
      </ol>
    </div>
  )
}

export { DEFAULT_STAGES }
