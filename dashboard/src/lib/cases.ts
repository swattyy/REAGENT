export interface CaseData {
  id: string
  name: string
  host: string
  ip: string
  os: string
  evidence: string
  date: string
  stats: { value: string; label: string }[]
  summary: string
  attackChain: { label: string; color: string }[]
  timeline: { date: string; title: string; detail: string; techs: string[]; critical: boolean }[]
  findings: { confidence: 'CONFIRMED' | 'INFERRED' | 'UNCERTAIN'; title: string; observation: string; interpretation: string; tools: string }[]
  iocs: { type: string; value: string; context: string; color: string }[]
  mitreTechniques: { id: string; name: string; tactic: string }[]
  yaraRules: { name: string; desc: string }[]
  auditLog: { time: string; rc: number; cmd: string; dur: string; error?: boolean; selfCorrect?: boolean }[]
  liveEvents: LiveEvent[]
}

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

export type LiveEvent = ToolCallEvent | FindingEvent

const CASE_INDEX = [
  { id: 'ctu13-scenario1', name: 'CTU-13 Scenario 1: Neris Botnet' },
  { id: 'srl-2018', name: 'SRL-2018: Metasploit Intrusion' },
  { id: 'nromanoff-win7', name: 'nromanoff: Coreflood / Spinlock RAT' },
]

export function getCaseIndex() {
  return CASE_INDEX
}

const caseCache = new Map<string, CaseData>()

export async function loadCase(id: string): Promise<CaseData> {
  if (caseCache.has(id)) return caseCache.get(id)!
  const resp = await fetch(`/cases/${id}.json`)
  if (!resp.ok) throw new Error(`Case ${id} not found`)
  const data = await resp.json()
  caseCache.set(id, data)
  return data
}
