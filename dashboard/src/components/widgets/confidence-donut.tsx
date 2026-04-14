import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card'
import { Badge } from '@/components/ui/badge'
import { PieChart, Pie, Cell, ResponsiveContainer } from 'recharts'
import { confidenceBreakdown, type InvestigationEvent } from '@/lib/chart-data'

const COLORS: Record<string, string> = {
  CONFIRMED: 'oklch(0.7 0.17 160)',
  INFERRED: 'oklch(0.75 0.15 85)',
  UNCERTAIN: 'oklch(0.63 0.2 25)',
}

const DOT_CLASSES: Record<string, string> = {
  CONFIRMED: 'bg-emerald-400',
  INFERRED: 'bg-amber-400',
  UNCERTAIN: 'bg-red-400',
}

export function ConfidenceDonut({ events }: { events: InvestigationEvent[] }) {
  const data = confidenceBreakdown(events)
  const total = data.reduce((s, d) => s + d.value, 0)

  return (
    <Card className="flex flex-col">
      <CardHeader className="py-2.5 px-4 flex-row items-center justify-between space-y-0">
        <CardTitle className="text-[11px] font-semibold uppercase tracking-[0.12em] text-muted-foreground">
          Confidence Breakdown
        </CardTitle>
        <Badge variant="secondary" className="text-[10px] font-mono">
          {total} findings
        </Badge>
      </CardHeader>
      <CardContent className="px-4 pb-4 flex items-center gap-4">
        <div className="relative h-[120px] w-[120px] shrink-0">
          <ResponsiveContainer width="100%" height="100%">
            <PieChart>
              <Pie
                data={total === 0 ? [{ name: 'empty', value: 1 }] : data}
                innerRadius={38}
                outerRadius={56}
                paddingAngle={total === 0 ? 0 : 3}
                dataKey="value"
                stroke="none"
                isAnimationActive={false}
              >
                {(total === 0 ? [{ name: 'empty' }] : data).map((d, i) => (
                  <Cell
                    key={i}
                    fill={total === 0 ? 'oklch(0.3 0.01 240 / 0.3)' : COLORS[d.name]}
                  />
                ))}
              </Pie>
            </PieChart>
          </ResponsiveContainer>
          {/* Center label — total findings count. Absolutely positioned because
              recharts doesn't have a first-class Label-in-donut-hole primitive
              that looks right against our dark theme. */}
          <div className="absolute inset-0 flex flex-col items-center justify-center pointer-events-none">
            <div className="font-mono text-2xl font-bold text-foreground tabular-nums leading-none">
              {total}
            </div>
            <div className="text-[9px] font-semibold uppercase tracking-[0.14em] text-muted-foreground mt-1">
              Total
            </div>
          </div>
        </div>
        <div className="flex-1 min-w-0 space-y-1.5">
          {data.map(d => {
            const pct = total === 0 ? 0 : Math.round((d.value / total) * 100)
            return (
              <div
                key={d.name}
                className="flex items-center justify-between text-[11px] font-mono"
              >
                <div className="flex items-center gap-2 min-w-0">
                  <span className={`h-2 w-2 rounded-full shrink-0 ${DOT_CLASSES[d.name]}`} />
                  <span className="text-foreground truncate">{d.name}</span>
                </div>
                <span className="text-muted-foreground tabular-nums">
                  {d.value}
                  <span className="text-muted-foreground/50 ml-1.5">{pct}%</span>
                </span>
              </div>
            )
          })}
        </div>
      </CardContent>
    </Card>
  )
}
