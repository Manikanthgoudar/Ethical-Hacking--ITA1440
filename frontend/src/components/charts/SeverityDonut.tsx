import { PieChart, Pie, Cell, ResponsiveContainer, Tooltip } from 'recharts'
import type { Finding } from '@/types'
import { SEVERITY_META, SEVERITY_ORDER, type Severity } from '@/lib/utils'
import { EmptyState } from '@/components/ui/EmptyState'
import { ShieldCheck } from 'lucide-react'

interface SeverityDonutProps {
  findings: Finding[]
}

export function SeverityDonut({ findings }: SeverityDonutProps) {
  const counts: Record<string, number> = {}
  for (const f of findings) counts[f.severity] = (counts[f.severity] ?? 0) + 1

  const data = (Object.keys(counts) as Severity[])
    .sort((a, b) => SEVERITY_ORDER.indexOf(a) - SEVERITY_ORDER.indexOf(b))
    .map((sev) => ({ name: sev, value: counts[sev], color: SEVERITY_META[sev].color }))

  if (!data.length) {
    return (
      <EmptyState
        icon={<ShieldCheck className="h-8 w-8 text-pass" aria-hidden="true" />}
        title="No findings"
        description="No misconfigurations were detected in this scan."
      />
    )
  }

  return (
    <div className="h-56 flex items-center">
      <ResponsiveContainer width="50%" height="100%">
        <PieChart>
          <Pie
            data={data}
            dataKey="value"
            nameKey="name"
            innerRadius={45}
            outerRadius={70}
            paddingAngle={3}
            stroke="none"
            aria-label="Findings by severity"
          >
            {data.map((d) => (
              <Cell key={d.name} fill={d.color} />
            ))}
          </Pie>
          <Tooltip
            contentStyle={{
              background: '#0f1a2e',
              border: '1px solid #1e2d45',
              borderRadius: '8px',
              fontSize: '12px',
            }}
            formatter={(value: number, name: string) => [value, SEVERITY_META[name as Severity]?.label ?? name]}
          />
        </PieChart>
      </ResponsiveContainer>
      <ul className="flex-1 space-y-1.5 text-sm" role="list">
        {data.map((d) => (
          <li key={d.name} className="flex items-center gap-2">
            <span
              className="h-2.5 w-2.5 rounded-full"
              style={{ background: d.color }}
              aria-hidden="true"
            />
            <span className="text-slate-300">{SEVERITY_META[d.name as Severity].label}</span>
            <span className="ml-auto font-mono text-slate-100 font-semibold">{d.value}</span>
          </li>
        ))}
      </ul>
    </div>
  )
}
