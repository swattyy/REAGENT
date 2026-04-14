import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card'
import { Badge } from '@/components/ui/badge'
import { toolUsage, type InvestigationEvent } from '@/lib/chart-data'

export function ToolUsageChart({ events }: { events: InvestigationEvent[] }) {
  const data = toolUsage(events, 6)
  const total = data.reduce((s, d) => s + d.value, 0)
  const max = Math.max(1, ...data.map(d => d.value))

  return (
    <Card className="flex flex-col">
      <CardHeader className="py-2.5 px-4 flex-row items-center justify-between space-y-0">
        <CardTitle className="text-[11px] font-semibold uppercase tracking-[0.12em] text-muted-foreground">
          Tool Usage
        </CardTitle>
        <Badge variant="secondary" className="text-[10px] font-mono">
          {total} calls
        </Badge>
      </CardHeader>
      <CardContent className="px-4 pb-4">
        {data.length === 0 ? (
          <div className="h-[120px] flex items-center justify-center text-[11px] text-muted-foreground/60">
            No tool calls yet
          </div>
        ) : (
          <div className="space-y-2">
            {data.map(d => {
              const pct = (d.value / max) * 100
              return (
                <div key={d.name} className="group/row">
                  <div className="flex items-baseline justify-between mb-1 text-[11px]">
                    <span className="font-mono text-foreground truncate max-w-[70%]">
                      {d.name}
                    </span>
                    <span className="font-mono tabular-nums text-muted-foreground">
                      {d.value}
                    </span>
                  </div>
                  {/* Hand-rolled bar instead of recharts BarChart — avoids
                      a second ResponsiveContainer per row and keeps the
                      track/fill aligned exactly with the label row. */}
                  <div className="h-1.5 rounded-full bg-secondary/40 overflow-hidden">
                    <div
                      className="h-full rounded-full bg-gradient-to-r from-cyan-500/60 to-cyan-400/80 transition-all duration-500"
                      style={{ width: `${pct}%` }}
                    />
                  </div>
                </div>
              )
            })}
          </div>
        )}
      </CardContent>
    </Card>
  )
}
