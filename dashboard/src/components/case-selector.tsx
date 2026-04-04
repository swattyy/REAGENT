import { getCaseIndex } from '@/lib/cases'
import { Badge } from '@/components/ui/badge'
import { ChevronDown } from 'lucide-react'
import { useState, useRef, useEffect } from 'react'

interface CaseSelectorProps {
  activeCase: string
  onCaseChange: (id: string) => void
}

export function CaseSelector({ activeCase, onCaseChange }: CaseSelectorProps) {
  const cases = getCaseIndex()
  const [open, setOpen] = useState(false)
  const ref = useRef<HTMLDivElement>(null)
  const active = cases.find(c => c.id === activeCase)

  useEffect(() => {
    function handleClick(e: MouseEvent) {
      if (ref.current && !ref.current.contains(e.target as Node)) setOpen(false)
    }
    document.addEventListener('mousedown', handleClick)
    return () => document.removeEventListener('mousedown', handleClick)
  }, [])

  return (
    <div ref={ref} className="relative">
      <button
        onClick={() => setOpen(!open)}
        className="flex items-center gap-2 rounded-lg border border-border bg-card px-3 py-2 text-sm font-medium text-foreground hover:bg-secondary/50 transition-colors cursor-pointer"
      >
        <Badge variant="outline" className="text-[10px] font-mono">CASE</Badge>
        <span className="truncate max-w-[240px]">{active?.name || activeCase}</span>
        <ChevronDown className={`h-3.5 w-3.5 text-muted-foreground transition-transform ${open ? 'rotate-180' : ''}`} />
      </button>
      {open && (
        <div className="absolute left-0 top-full mt-1 z-50 w-80 rounded-lg border border-border bg-card shadow-xl">
          {cases.map(c => (
            <button
              key={c.id}
              onClick={() => { onCaseChange(c.id); setOpen(false) }}
              className={`w-full text-left px-4 py-3 text-sm hover:bg-secondary/50 transition-colors first:rounded-t-lg last:rounded-b-lg cursor-pointer ${
                c.id === activeCase ? 'bg-primary/10 text-primary font-semibold' : 'text-foreground'
              }`}
            >
              {c.name}
            </button>
          ))}
        </div>
      )}
    </div>
  )
}
