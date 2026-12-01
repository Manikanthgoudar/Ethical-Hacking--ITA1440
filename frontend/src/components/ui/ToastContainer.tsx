import { cn } from '@/lib/utils'
import { X, CheckCircle2, AlertTriangle, Info } from 'lucide-react'
import type { Toast } from '@/hooks/useToast'

interface ToastContainerProps {
  toasts: Toast[]
  dismiss: (id: string) => void
}

const ICON_MAP = {
  default: Info,
  success: CheckCircle2,
  destructive: AlertTriangle,
}
const COLOR_MAP = {
  default: 'border-cyan/30 text-cyan',
  success: 'border-pass/30 text-pass',
  destructive: 'border-critical/30 text-critical',
}

export function ToastContainer({ toasts, dismiss }: ToastContainerProps) {
  if (!toasts.length) return null
  return (
    <div
      className="fixed bottom-4 right-4 z-50 flex flex-col gap-2 w-80"
      role="region"
      aria-label="Notifications"
      aria-live="polite"
    >
      {toasts.map((t) => {
        const variant = t.variant ?? 'default'
        const Icon = ICON_MAP[variant]
        const colorCls = COLOR_MAP[variant]
        return (
          <div
            key={t.id}
            className={cn(
              'card flex items-start gap-3 p-4 shadow-lg',
              'animate-in slide-in-from-right-4 fade-in-0',
            )}
            role="status"
          >
            <Icon className={cn('h-4 w-4 mt-0.5 flex-shrink-0', colorCls)} aria-hidden="true" />
            <div className="flex-1 min-w-0">
              <p className="text-sm font-medium text-slate-100">{t.title}</p>
              {t.description && (
                <p className="mt-0.5 text-xs text-slate-400">{t.description}</p>
              )}
            </div>
            <button
              onClick={() => dismiss(t.id)}
              className="text-slate-500 hover:text-slate-200 flex-shrink-0"
              aria-label="Dismiss notification"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          </div>
        )
      })}
    </div>
  )
}
