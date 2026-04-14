/**
 * Pure derivations over the live event stream.
 *
 * Kept separate from the dashboard component so the shape of a chart can be
 * reasoned about (and unit-tested) without pulling in React or recharts.
 */

export interface ToolCallEvent {
  type: 'tool_call'
  tool: string
  args: string
  timestamp: string
  success: boolean
  return_code: number
  duration_ms: number
}

export interface FindingEvent {
  type: 'finding'
  title: string
  confidence: 'CONFIRMED' | 'INFERRED' | 'UNCERTAIN'
  observation?: string
  interpretation?: string
  timestamp: string
}

export type InvestigationEvent = ToolCallEvent | FindingEvent

export type SparkPoint = { t: number; v: number }

/**
 * Bucket `events` into `buckets` equal-width time windows between the first
 * and last event, counting only those where `predicate` holds. Returns an
 * array of {t, v} ready for a recharts AreaChart.
 */
export function sparkSeries(
  events: InvestigationEvent[],
  predicate: (e: InvestigationEvent) => boolean,
  buckets = 16,
): SparkPoint[] {
  if (events.length === 0) {
    return Array.from({ length: buckets }, (_, i) => ({ t: i, v: 0 }))
  }
  const times = events.map(e => new Date(e.timestamp).getTime())
  const start = Math.min(...times)
  const end = Math.max(...times)
  // Guard against all-same timestamps (would give zero-width buckets).
  const span = Math.max(end - start, 1)
  const width = span / buckets

  const counts = Array.from({ length: buckets }, () => 0)
  for (const e of events) {
    if (!predicate(e)) continue
    const idx = Math.min(
      buckets - 1,
      Math.floor((new Date(e.timestamp).getTime() - start) / width),
    )
    counts[idx] += 1
  }
  return counts.map((v, t) => ({ t, v }))
}

export function confidenceBreakdown(events: InvestigationEvent[]) {
  const counts: Record<FindingEvent['confidence'], number> = {
    CONFIRMED: 0,
    INFERRED: 0,
    UNCERTAIN: 0,
  }
  for (const e of events) {
    if (e.type === 'finding') counts[e.confidence] += 1
  }
  // recharts wants an array; ordering matches the severity legend in the UI.
  return (['CONFIRMED', 'INFERRED', 'UNCERTAIN'] as const).map(name => ({
    name,
    value: counts[name],
  }))
}

/**
 * Top-N tools by invocation count. Tools that only ran once are collapsed
 * into "other" so a long tail doesn't dominate the chart visually.
 */
export function toolUsage(events: InvestigationEvent[], topN = 6) {
  const counts = new Map<string, number>()
  for (const e of events) {
    if (e.type !== 'tool_call') continue
    // Normalize tool names: strip parenthetical plugin detail so
    // "volatility (windows.pslist)" and "volatility (windows.netscan)"
    // bucket together.
    const key = e.tool.split(' (')[0].trim() || e.tool
    counts.set(key, (counts.get(key) ?? 0) + 1)
  }
  const sorted = [...counts.entries()].sort((a, b) => b[1] - a[1])
  const top = sorted.slice(0, topN)
  const rest = sorted.slice(topN)
  const result = top.map(([name, value]) => ({ name, value }))
  if (rest.length > 0) {
    result.push({
      name: `other (${rest.length})`,
      value: rest.reduce((s, [, v]) => s + v, 0),
    })
  }
  return result
}
