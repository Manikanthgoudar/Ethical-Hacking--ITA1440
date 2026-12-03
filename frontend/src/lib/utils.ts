import { clsx, type ClassValue } from 'clsx'
import { twMerge } from 'tailwind-merge'

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs))
}

export function formatDuration(seconds: number | null | undefined): string {
  if (seconds == null) return '—'
  if (seconds < 60) return `${seconds.toFixed(1)}s`
  const m = Math.floor(seconds / 60)
  const s = Math.round(seconds % 60)
  return `${m}m ${s}s`
}

export function formatDate(iso: string | null | undefined): string {
  if (!iso) return '—'
  // Backend timestamps are UTC. Older rows are stored without a timezone
  // suffix; treat those as UTC so local/UTC mixing does not shift times.
  let value = iso
  if (!/[Zz]$|[+-]\d{2}:?\d{2}$/.test(iso)) value += 'Z'
  return new Date(value).toLocaleString(undefined, {
    year: 'numeric', month: 'short', day: 'numeric',
    hour: '2-digit', minute: '2-digit', second: '2-digit',
    timeZoneName: 'short',
  })
}

export const SEVERITY_ORDER = ['critical', 'high', 'medium', 'low'] as const
export type Severity = (typeof SEVERITY_ORDER)[number]

export const SEVERITY_META: Record<Severity, { label: string; color: string; badge: string }> = {
  critical: { label: 'Critical', color: '#EF4444', badge: 'bg-critical/15 text-critical border-critical/30' },
  high: { label: 'High', color: '#F97316', badge: 'bg-high/15 text-high border-high/30' },
  medium: { label: 'Medium', color: '#EAB308', badge: 'bg-medium/15 text-medium border-medium/30' },
  low: { label: 'Low', color: '#3B82F6', badge: 'bg-low/15 text-low border-low/30' },
}

export function scoreColor(score: number): string {
  if (score >= 90) return '#22C55E'
  if (score >= 75) return '#84CC16'
  if (score >= 60) return '#EAB308'
  if (score >= 45) return '#F97316'
  return '#EF4444'
}

export function gradeColor(grade: string): string {
  switch (grade) {
    case 'A': return '#22C55E'
    case 'B': return '#84CC16'
    case 'C': return '#EAB308'
    case 'D': return '#F97316'
    default: return '#EF4444'
  }
}

export async function copyToClipboard(text: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text)
    return true
  } catch {
    return false
  }
}
