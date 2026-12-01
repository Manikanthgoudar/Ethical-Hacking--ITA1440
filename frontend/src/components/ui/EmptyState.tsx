import { cn } from '@/lib/utils'
import { type ReactElement } from 'react'
import { FileSearch } from 'lucide-react'

interface EmptyStateProps {
  icon?: ReactElement
  title: string
  description: string
  action?: React.ReactNode
  className?: string
}

export function EmptyState({ icon, title, description, action, className }: EmptyStateProps) {
  return (
    <div
      className={cn(
        'flex flex-col items-center justify-center py-16 text-center',
        className,
      )}
    >
      <div className="rounded-full bg-navy-700 p-4 border border-navy-600">
        {icon ?? <FileSearch className="h-8 w-8 text-slate-500" aria-hidden="true" />}
      </div>
      <h3 className="mt-4 text-base font-semibold text-slate-200">{title}</h3>
      <p className="mt-1 text-sm text-slate-400 max-w-md">{description}</p>
      {action && <div className="mt-6">{action}</div>}
    </div>
  )
}
