import { scoreColor, gradeColor } from '@/lib/utils'
import { RadialBarChart, RadialBar, ResponsiveContainer, Cell } from 'recharts'

interface ScoreGaugeProps {
  score: number
  grade: string
  size?: number
}

export function ScoreGauge({ score, grade, size = 180 }: ScoreGaugeProps) {
  const color = scoreColor(score)
  const data = [{ value: score }]

  return (
    <div className="relative flex flex-col items-center" style={{ width: size, height: size }}>
      <ResponsiveContainer width="100%" height="100%">
        <RadialBarChart
          innerRadius="70%"
          outerRadius="90%"
          data={data}
          startAngle={220}
          endAngle={-40}
          barSize={12}
        >
          <defs>
            <radialGradient id="gauge-bg">
              <stop offset="0%" stopColor="#1e2d45" />
              <stop offset="100%" stopColor="#1e2d45" />
            </radialGradient>
          </defs>
          {/* Background track */}
          <RadialBar
            background={{ fill: '#1e2d45' }}
            dataKey="value"
            isAnimationActive
          >
            <Cell fill={color} />
          </RadialBar>
        </RadialBarChart>
      </ResponsiveContainer>
      {/* Centre text */}
      <div className="absolute inset-0 flex flex-col items-center justify-center">
        <span className="text-3xl font-bold font-mono" style={{ color }}>
          {grade}
        </span>
        <span className="text-xs text-slate-400 mt-0.5">{score}/100</span>
      </div>
    </div>
  )
}
