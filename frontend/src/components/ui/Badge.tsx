import { cn } from '@/lib/utils'
import { SEVERITY_META, type Severity } from '@/lib/utils'
import {
  AlertTriangle, AlertOctagon, AlertCircle, Info, CheckCircle2,
} from 'lucide-react'

interface SeverityBadgeProps {
  severity: Severity
  className?: string
}

const SEVERITY_ICON: Record<Severity, React.ElementType> = {
  critical: AlertOctagon,
  high: AlertTriangle,
  medium: AlertCircle,
  low: Info,
}

export function SeverityBadge({ severity, className }: SeverityBadgeProps) {
  const { label, badge } = SEVERITY_META[severity]
  const Icon = SEVERITY_ICON[severity]
  return (
    <span
      className={cn(
        'inline-flex items-center gap-1 rounded-md border px-2 py-0.5 text-xs font-semibold uppercase tracking-wide',
        badge,
        className,
      )}
      aria-label={`Severity: ${label}`}
    >
      <Icon className="h-3 w-3" aria-hidden="true" />
      {label}
    </span>
  )
}

interface StatusBadgeProps {
  status: string
  className?: string
}

const STATUS_MAP: Record<string, { label: string; cls: string }> = {
  done: { label: 'Complete', cls: 'bg-pass/15 text-pass border-pass/30' },
  running: { label: 'Running', cls: 'bg-cyan/15 text-cyan border-cyan/30' },
  pending: { label: 'Pending', cls: 'bg-slate-500/15 text-slate-400 border-slate-500/30' },
  failed: { label: 'Failed', cls: 'bg-critical/15 text-critical border-critical/30' },
}

export function StatusBadge({ status, className }: StatusBadgeProps) {
  const meta = STATUS_MAP[status] ?? { label: status, cls: 'bg-slate-500/15 text-slate-400' }
  return (
    <span
      className={cn(
        'inline-flex items-center rounded-md border px-2 py-0.5 text-xs font-medium',
        meta.cls,
        className,
      )}
    >
      {meta.label}
    </span>
  )
}

// ---- Scan-mode badge (demo vs live) ----

interface ModeBadgeProps {
  isDemo: boolean
  className?: string
}

export function ModeBadge({ isDemo, className }: ModeBadgeProps) {
  return (
    <span
      className={cn(
        'inline-flex items-center gap-1 rounded-md border px-2 py-0.5 text-xs font-semibold uppercase tracking-wide',
        isDemo
          ? 'border-medium/40 bg-medium/15 text-medium'
          : 'border-cyan/30 bg-cyan/10 text-cyan',
        className,
      )}
      aria-label={isDemo ? 'Demo mode — fixture data' : 'Live scan — real DNS queries'}
    >
      {isDemo ? 'Demo Mode' : 'Live Scan'}
    </span>
  )
}

// ---- Finding classification badge ----

interface FindingTypeBadgeProps {
  type: string
  className?: string
}

const FINDING_TYPE_META: Record<string, { label: string; cls: string }> = {
  vulnerability: { label: 'Confirmed vulnerability', cls: 'border-critical/30 bg-critical/10 text-critical' },
  warning: { label: 'Configuration warning', cls: 'border-medium/30 bg-medium/10 text-medium' },
  incomplete: { label: 'Incomplete assessment', cls: 'border-slate-500/30 bg-slate-500/10 text-slate-400' },
  error: { label: 'Error', cls: 'border-critical/30 bg-critical/10 text-critical' },
}

export function FindingTypeBadge({ type, className }: FindingTypeBadgeProps) {
  const meta = FINDING_TYPE_META[type] ?? FINDING_TYPE_META.incomplete
  return (
    <span
      className={cn(
        'inline-flex items-center rounded-md border px-2 py-0.5 text-xs font-medium',
        meta.cls,
        className,
      )}
    >
      {meta.label}
    </span>
  )
}
