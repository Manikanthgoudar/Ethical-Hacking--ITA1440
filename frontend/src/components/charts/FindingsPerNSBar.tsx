import {
  BarChart, Bar, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer, Cell,
} from 'recharts'
import type { Finding } from '@/types'
import { EmptyState } from '@/components/ui/EmptyState'
import { Server } from 'lucide-react'

interface FindingsPerNSBarProps {
  findings: Finding[]
}

export function FindingsPerNSBar({ findings }: FindingsPerNSBarProps) {
  const counts: Record<string, number> = {}
  for (const f of findings) {
    // Group by first token of "affected" (nameserver or domain)
    const key = f.affected.split(',')[0].split(' (')[0].trim()
    counts[key] = (counts[key] ?? 0) + 1
  }

  const data = Object.entries(counts).map(([name, count]) => ({ name, count }))

  if (!data.length) {
    return (
      <EmptyState
        icon={<Server className="h-8 w-8 text-slate-500" aria-hidden="true" />}
        title="No per-server findings"
        description="Findings will appear here once misconfigurations are detected."
      />
    )
  }

  return (
    <div className="h-56">
      <ResponsiveContainer width="100%" height="100%">
        <BarChart data={data} margin={{ top: 10, right: 10, bottom: 30, left: 0 }}>
          <CartesianGrid strokeDasharray="3 3" stroke="#1e2d45" />
          <XAxis
            dataKey="name"
            tick={{ fill: '#94a3b8', fontSize: 10 }}
            interval={0}
            angle={-20}
            textAnchor="end"
            height={50}
          />
          <YAxis allowDecimals={false} tick={{ fill: '#94a3b8', fontSize: 11 }} />
          <Tooltip
            cursor={{ fill: 'rgba(34,211,238,0.05)' }}
            contentStyle={{
              background: '#0f1a2e',
              border: '1px solid #1e2d45',
              borderRadius: '8px',
              fontSize: '12px',
            }}
          />
          <Bar dataKey="count" name="Findings" radius={[4, 4, 0, 0]} aria-label="Findings per nameserver">
            {data.map((_, i) => (
              <Cell key={i} fill="#22D3EE" />
            ))}
          </Bar>
        </BarChart>
      </ResponsiveContainer>
    </div>
  )
}
