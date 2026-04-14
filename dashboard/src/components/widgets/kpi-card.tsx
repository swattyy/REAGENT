import { Card, CardContent } from '@/components/ui/card'
import { AreaChart, Area, ResponsiveContainer, YAxis } from 'recharts'
import type { SparkPoint } from '@/lib/chart-data'

type Color = 'blue' | 'amber' | 'emerald' | 'red'

const COLOR_VARS: Record<Color, { stroke: string; fill: string; icon: string; glow: string }> = {
  blue: {
    stroke: 'oklch(0.72 0.15 195)',
    fill: 'oklch(0.72 0.15 195 / 0.35)',
    icon: 'text-cyan-400 bg-cyan-500/10',
    glow: 'group-hover:shadow-[0_0_24px_oklch(0.72_0.15_195/0.12)]',
  },
  amber: {
    stroke: 'oklch(0.75 0.15 85)',
    fill: 'oklch(0.75 0.15 85 / 0.35)',
    icon: 'text-amber-400 bg-amber-500/10',
    glow: 'group-hover:shadow-[0_0_24px_oklch(0.75_0.15_85/0.12)]',
  },
  emerald: {
    stroke: 'oklch(0.7 0.17 160)',
    fill: 'oklch(0.7 0.17 160 / 0.35)',
    icon: 'text-emerald-400 bg-emerald-500/10',
    glow: 'group-hover:shadow-[0_0_24px_oklch(0.7_0.17_160/0.12)]',
  },
  red: {
    stroke: 'oklch(0.63 0.2 25)',
    fill: 'oklch(0.63 0.2 25 / 0.35)',
    icon: 'text-red-400 bg-red-500/10',
    glow: 'group-hover:shadow-[0_0_24px_oklch(0.63_0.2_25/0.12)]',
  },
}

export interface KpiCardProps {
  icon: React.ReactNode
  value: number
  label: string
  color: Color
  series?: SparkPoint[]
  /** Sub-label shown below the main number — e.g. "last 60s" or "+3 vs start" */
  hint?: string
}

export function KpiCard({ icon, value, label, color, series, hint }: KpiCardProps) {
  const s = COLOR_VARS[color]
  const gradientId = `spark-${color}`
  const hasData = series && series.some(p => p.v > 0)

  return (
    <Card className={`group transition-all duration-300 overflow-hidden ${s.glow}`}>
      <CardContent className="p-5 pb-0">
        <div className="flex items-center gap-4">
          <div
            className={`flex h-11 w-11 items-center justify-center rounded-xl ${s.icon} transition-transform duration-300 group-hover:scale-105 shrink-0`}
          >
            {icon}
          </div>
          <div className="min-w-0 flex-1">
            <div className="font-mono text-[28px] font-bold text-foreground tabular-nums leading-none">
              {value}
            </div>
            <div className="text-[10px] font-medium uppercase tracking-[0.14em] text-muted-foreground mt-1 truncate">
              {label}
              {hint && (
                <span className="normal-case tracking-normal text-muted-foreground/70 ml-2">
                  {hint}
                </span>
              )}
            </div>
          </div>
        </div>
      </CardContent>
      {/* Sparkline lives flush to the bottom edge — gives the card a chart‑y feel
          without stealing attention from the big number. */}
      <div className="h-10 -mt-1">
        {hasData ? (
          <ResponsiveContainer width="100%" height="100%">
            <AreaChart data={series} margin={{ top: 2, right: 0, left: 0, bottom: 0 }}>
              <defs>
                <linearGradient id={gradientId} x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor={s.stroke} stopOpacity={0.6} />
                  <stop offset="100%" stopColor={s.stroke} stopOpacity={0} />
                </linearGradient>
              </defs>
              <YAxis hide domain={[0, 'dataMax + 1']} />
              <Area
                type="monotone"
                dataKey="v"
                stroke={s.stroke}
                strokeWidth={1.5}
                fill={`url(#${gradientId})`}
                isAnimationActive={false}
              />
            </AreaChart>
          </ResponsiveContainer>
        ) : (
          <div className="h-full w-full opacity-30 border-t border-dashed border-border/50" />
        )}
      </div>
    </Card>
  )
}
