import { Card } from '@/components/ui/card'
import type { SparkPoint } from '@/lib/chart-data'
import { NumberTicker } from '@/components/magicui/number-ticker'

type Color = 'blue' | 'amber' | 'emerald' | 'red'
type CardAccent = 'cyan' | 'amber' | 'emerald' | 'red'

// Locked REAGENT palette. Tool Calls / Findings → gold; Confirmed → green;
// Errors → threat red. Kept the legacy `color` prop so call sites don't break.
const COLOR_VARS: Record<
  Color,
  { number: string; iconTone: string; rule: string; accent: CardAccent }
> = {
  blue: {
    number: '#d4a017',
    iconTone: 'text-[#d4a017]',
    rule: 'linear-gradient(90deg, #d4a017 0%, rgba(212,160,23,0) 100%)',
    accent: 'amber',
  },
  amber: {
    number: '#d4a017',
    iconTone: 'text-[#d4a017]',
    rule: 'linear-gradient(90deg, #d4a017 0%, rgba(212,160,23,0) 100%)',
    accent: 'amber',
  },
  emerald: {
    number: '#27ae60',
    iconTone: 'text-[#27ae60]',
    rule: 'linear-gradient(90deg, #27ae60 0%, rgba(39,174,96,0) 100%)',
    accent: 'emerald',
  },
  red: {
    number: '#c0392b',
    iconTone: 'text-[#c0392b]',
    rule: 'linear-gradient(90deg, #c0392b 0%, rgba(192,57,43,0) 100%)',
    accent: 'red',
  },
}

export interface KpiCardProps {
  icon: React.ReactNode
  value: number
  label: string
  color: Color
  /** Unused in the war-room layout but kept for API compatibility. */
  series?: SparkPoint[]
  hint?: string
}

export function KpiCard({ icon, value, label, color, hint }: KpiCardProps) {
  const s = COLOR_VARS[color]

  return (
    <Card className="group relative overflow-hidden" accent={s.accent}>
      <div className="relative flex flex-col gap-5 px-6 pt-5 pb-6">
        <div className="flex items-start justify-between">
          <span className="mission-label">
            {label}
            {hint && (
              <span className="normal-case tracking-normal text-[#8a8070]/60 ml-2">
                {hint}
              </span>
            )}
          </span>
          <span className={`shrink-0 ${s.iconTone} opacity-80`}>{icon}</span>
        </div>

        <div
          className="mission-number"
          style={{ color: s.number }}
        >
          <NumberTicker value={value} />
        </div>
      </div>

      {/* Subtle accent rule at the bottom edge — scoreboard register */}
      <span
        aria-hidden
        className="pointer-events-none absolute inset-x-0 bottom-0 h-px"
        style={{ background: s.rule }}
      />
    </Card>
  )
}
