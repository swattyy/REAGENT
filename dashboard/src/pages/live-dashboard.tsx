import { useState, useEffect, useRef, useCallback, useMemo } from 'react'
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card'
import { Badge } from '@/components/ui/badge'
import { ScrollArea } from '@/components/ui/scroll-area'
import { Wrench, Search, ShieldCheck, XCircle, WifiOff } from 'lucide-react'
import {
  sparkSeries,
  type InvestigationEvent,
  type FindingEvent,
} from '@/lib/chart-data'
import { KpiCard } from '@/components/widgets/kpi-card'
import { ConfidenceDonut } from '@/components/widgets/confidence-donut'
import { ToolUsageChart } from '@/components/widgets/tool-usage-chart'

const MITRE_TECHNIQUES = [
  // Execution
  { id: 'T1047', name: 'WMI', tactic: 'Execution', keywords: ['wmi', 'wmiprvse'] },
  { id: 'T1059.001', name: 'PowerShell', tactic: 'Execution', keywords: ['powershell', 'encodedcommand'] },
  // Defense Evasion
  { id: 'T1055', name: 'Process Injection', tactic: 'Defense Evasion', keywords: ['rundll32', 'inject', 'malfind', 'hollowing'] },
  { id: 'T1140', name: 'Deobfuscate', tactic: 'Defense Evasion', keywords: ['decode', 'base64', 'encoded', 'xor'] },
  { id: 'T1036', name: 'Masquerading', tactic: 'Defense Evasion', keywords: ['masquerad', 'fake svchost', 'impersonat'] },
  // Credential Access
  { id: 'T1078', name: 'Valid Accounts', tactic: 'Credential Access', keywords: ['password', 'credential', 'logon'] },
  { id: 'T1003', name: 'Credential Dumping', tactic: 'Credential Access', keywords: ['lsass', 'mimikatz', 'hashdump', 'credential dump'] },
  // Discovery
  { id: 'T1087', name: 'Account Discovery', tactic: 'Discovery', keywords: ['get-netuser', 'net user', 'account'] },
  { id: 'T1018', name: 'Remote System Disc.', tactic: 'Discovery', keywords: ['get-netcomputer', 'netscan', 'arp'] },
  // Lateral Movement
  { id: 'T1021', name: 'Remote Services', tactic: 'Lateral Movement', keywords: ['winrm', 'psexec', 'lateral', 'rdp', 'smb'] },
  // C2
  { id: 'T1071.001', name: 'Web Protocols', tactic: 'C2', keywords: ['http', 'c2', 'beacon', 'callback', '8080'] },
  { id: 'T1071.004', name: 'DNS C2', tactic: 'C2', keywords: ['dns tunnel', 'dns c2', 'txt record', 'dns exfil'] },
  { id: 'T1568.002', name: 'DGA', tactic: 'C2', keywords: ['dga', 'domain generation', 'algorith'] },
  { id: 'T1571', name: 'Non-Standard Port', tactic: 'C2', keywords: ['non-standard', 'unusual port', ':4444', ':8443'] },
  // Collection / Exfiltration
  { id: 'T1041', name: 'Exfil Over C2', tactic: 'Exfiltration', keywords: ['exfil', 'data transfer', 'upload'] },
  { id: 'T1485', name: 'Data Destruction', tactic: 'Impact', keywords: ['del ', 'delete', 'destruction', 'wipe'] },
  // Persistence
  { id: 'T1543', name: 'System Services', tactic: 'Persistence', keywords: ['service', 'svcscan', 'svchost', 'daemon'] },
  { id: 'T1547', name: 'Boot/Logon Autostart', tactic: 'Persistence', keywords: ['autorun', 'registry run', 'startup', 'scheduled task'] },
]

const CHAIN_STEPS = [
  { id: 'access', label: 'Initial Access', keywords: ['initial', 'phish', 'exploit', 'dropper', 'download'] },
  { id: 'exec', label: 'Execution', keywords: ['powershell', 'wmi', 'cmd', 'script', 'execute', 'spawn'] },
  { id: 'persist', label: 'Persistence', keywords: ['persist', 'service', 'autorun', 'scheduled', 'registry'] },
  { id: 'c2', label: 'C2', keywords: ['c2', 'beacon', 'callback', 'irc', 'http', 'dns', 'connect'] },
  { id: 'recon', label: 'Discovery', keywords: ['recon', 'discover', 'enumerat', 'scan', 'net user'] },
  { id: 'lateral', label: 'Lateral Mvmt', keywords: ['lateral', 'psexec', 'winrm', 'pivot', 'remote'] },
  { id: 'exfil', label: 'Exfiltration', keywords: ['exfil', 'steal', 'transfer', 'upload', 'relay'] },
]

// SRL-2018 completed investigation — pre-seeded so hosted dashboard shows real results
const T = (offset: number) => new Date(Date.now() - (18 * 60 - offset) * 1000).toISOString()
const SEED_EVENTS: InvestigationEvent[] = [
  { type: 'tool_call', tool: 'volatility_run', args: 'plugin=imageinfo image=base-file-memory.img', timestamp: T(0), success: true, return_code: 0, duration_ms: 3200 },
  { type: 'tool_call', tool: 'volatility_run', args: 'plugin=pslist image=base-file-memory.img', timestamp: T(20), success: true, return_code: 0, duration_ms: 4100 },
  { type: 'tool_call', tool: 'volatility_run', args: 'plugin=pstree image=base-file-memory.img', timestamp: T(45), success: true, return_code: 0, duration_ms: 3800 },
  { type: 'finding', title: 'Suspicious WmiPrvSE child process', confidence: 'CONFIRMED', observation: 'WmiPrvSE.exe (PID 2924) spawned PowerShell.exe (PID 4072) — atypical parent/child relationship', interpretation: 'WMI used for code execution (T1047)', timestamp: T(60) },
  { type: 'tool_call', tool: 'volatility_run', args: 'plugin=cmdline image=base-file-memory.img', timestamp: T(75), success: true, return_code: 0, duration_ms: 5200 },
  { type: 'finding', title: 'PowerShell encoded command stager', confidence: 'CONFIRMED', observation: 'PS PID 4072 ran 6 EncodedCommand payloads. Decoded: IEX (New-Object Net.WebClient).DownloadString from squirreldirectory.com', interpretation: 'T1059.001 — Base64-encoded download cradle executing Meterpreter stager', timestamp: T(95) },
  { type: 'tool_call', tool: 'volatility_run', args: 'plugin=netscan image=base-file-memory.img', timestamp: T(115), success: true, return_code: 0, duration_ms: 6700 },
  { type: 'finding', title: 'Active C2 connection: 172.16.4.10:8080', confidence: 'CONFIRMED', observation: 'ESTABLISHED TCP connection from base-file.shieldbase.lan to 172.16.4.10:8080 via rundll32.exe', interpretation: 'T1071.001 — Meterpreter C2 over HTTP on non-standard port', timestamp: T(135) },
  { type: 'tool_call', tool: 'search_evidence_strings', args: 'pattern=squirreldirectory image=base-file-memory.img', timestamp: T(155), success: true, return_code: 0, duration_ms: 44800 },
  { type: 'finding', title: 'C2 domain confirmed: squirreldirectory.com', confidence: 'CONFIRMED', observation: 'HTTP GET /a and Host: squirreldirectory.com found in memory strings. Matches decoded PowerShell payload.', interpretation: 'T1071.001 — Primary C2 domain identified in memory', timestamp: T(210) },
  { type: 'tool_call', tool: 'volatility_run', args: 'plugin=malfind image=base-file-memory.img', timestamp: T(230), success: true, return_code: 0, duration_ms: 12300 },
  { type: 'finding', title: 'Meterpreter injected into rundll32.exe x25', confidence: 'CONFIRMED', observation: '25 rundll32.exe processes with RWX memory regions containing MZ/PE headers — classic Meterpreter reflective injection pattern', interpretation: 'T1055 — Process injection for defense evasion and persistence', timestamp: T(255) },
  { type: 'tool_call', tool: 'search_evidence_strings', args: 'pattern=spsql image=base-file-memory.img', timestamp: T(270), success: true, return_code: 0, duration_ms: 43200 },
  { type: 'finding', title: 'Plaintext credentials: spsql / sq1@dm1n!', confidence: 'CONFIRMED', observation: '/user:shieldbase\\spsql /password:sq1@dm1n! found in WMI command arguments in memory', interpretation: 'T1078 — Valid account with plaintext password used for lateral movement', timestamp: T(325) },
  { type: 'tool_call', tool: 'volatility_run', args: 'plugin=cmdscan image=base-file-memory.img', timestamp: T(345), success: true, return_code: 0, duration_ms: 5900 },
  { type: 'finding', title: 'WMI lateral movement to 7+ hosts', confidence: 'CONFIRMED', observation: 'wmic /node: commands targeting dc01, mail, sql01, app01, web01, backup, admin hosts with spsql credentials', interpretation: 'T1047 + T1021.006 — WMI + WinRM lateral movement across shieldbase.lan', timestamp: T(375) },
  { type: 'tool_call', tool: 'volatility_run', args: 'plugin=dlllist --pid=4072 image=base-file-memory.img', timestamp: T(395), success: true, return_code: 0, duration_ms: 4400 },
  { type: 'tool_call', tool: 'search_evidence_strings', args: 'pattern=PowerView image=base-file-memory.img', timestamp: T(415), success: true, return_code: 0, duration_ms: 41100 },
  { type: 'finding', title: 'PowerView recon: Get-NetUser, Invoke-UserHunter', confidence: 'CONFIRMED', observation: 'PowerView cmdlets found in PS PID 4072 memory: Get-NetUser, Get-NetComputer, Invoke-UserHunter', interpretation: 'T1087 + T1018 + T1033 — Domain recon before lateral movement', timestamp: T(465) },
  { type: 'tool_call', tool: 'yara_scan', args: 'rules=case_srl2018.yar image=base-file-memory.img', timestamp: T(480), success: true, return_code: 0, duration_ms: 28400 },
  { type: 'finding', title: 'YARA: 9/9 custom rules matched', confidence: 'CONFIRMED', observation: 'All 9 case-specific YARA rules fired: Meterpreter stager, C2 domain, encoded cmds, spsql creds, PowerView, WMI exec, rundll32 injection, WinRM lateral, data destruction', interpretation: 'Full attack chain corroborated by independent YARA signatures', timestamp: T(520) },
  { type: 'tool_call', tool: 'search_evidence_strings', args: 'pattern=del /f image=base-file-memory.img', timestamp: T(540), success: true, return_code: 0, duration_ms: 42700 },
  { type: 'finding', title: 'Data destruction commands in memory', confidence: 'INFERRED', observation: 'del /f /s /q commands targeting log directories and VSS deletion (vssadmin delete shadows) found in PS history', interpretation: 'T1485 — Evidence of anti-forensic data destruction stage', timestamp: T(590) },
  { type: 'tool_call', tool: 'volatility_run', args: 'plugin=filescan image=base-file-memory.img', timestamp: T(610), success: true, return_code: 0, duration_ms: 9800 },
  { type: 'tool_call', tool: 'hash_evidence', args: 'image=base-file-memory.img', timestamp: T(640), success: true, return_code: 0, duration_ms: 1200 },
  { type: 'finding', title: 'Investigation complete — 7 confirmed findings', confidence: 'CONFIRMED', observation: 'Full attack chain reconstructed from memory forensics. All findings evidence-backed with tool traceability.', interpretation: 'APT intrusion: Initial access via WMI → PS stager → Meterpreter C2 → Domain recon → Lateral movement → Data destruction', timestamp: T(660) },
]

export function LiveDashboard() {
  const [events, setEvents] = useState<InvestigationEvent[]>(SEED_EVENTS)
  const [connected, setConnected] = useState(false)
  const [startTime, setStartTime] = useState<number | null>(null)
  const [elapsed, setElapsed] = useState('18:42')
  const [activeMitre, setActiveMitre] = useState<Set<string>>(new Set([
    'T1047', 'T1059.001', 'T1055', 'T1140', 'T1078', 'T1087', 'T1018', 'T1021', 'T1071.001', 'T1485'
  ]))
  const [activeChain, setActiveChain] = useState<Set<string>>(new Set([
    'access', 'exec', 'c2', 'recon', 'lateral'
  ]))
  const feedRef = useRef<HTMLDivElement>(null)
  const wsRef = useRef<WebSocket | null>(null)

  // Counts (expensive-ish since we re-filter on every render — memoize so the
  // KPI row doesn't re-walk the events array once per card).
  const counts = useMemo(() => ({
    tools: events.filter(e => e.type === 'tool_call').length,
    findings: events.filter(e => e.type === 'finding').length,
    confirmed: events.filter(e => e.type === 'finding' && e.confidence === 'CONFIRMED').length,
    errors: events.filter(e => e.type === 'tool_call' && !e.success).length,
  }), [events])

  // Sparkline series for each KPI card. 16 buckets is enough to show shape
  // without looking jagged on short runs.
  const sparks = useMemo(() => ({
    tools: sparkSeries(events, e => e.type === 'tool_call'),
    findings: sparkSeries(events, e => e.type === 'finding'),
    confirmed: sparkSeries(events, e => e.type === 'finding' && e.confidence === 'CONFIRMED'),
    errors: sparkSeries(events, e => e.type === 'tool_call' && !e.success),
  }), [events])

  const checkMitre = useCallback((text: string) => {
    const t = text.toLowerCase()
    setActiveMitre(prev => {
      const next = new Set(prev)
      for (const tech of MITRE_TECHNIQUES) {
        if (tech.keywords.some(k => t.includes(k))) next.add(tech.id)
      }
      return next
    })
  }, [])

  const checkChain = useCallback((text: string) => {
    const t = text.toLowerCase()
    setActiveChain(prev => {
      const next = new Set(prev)
      for (const step of CHAIN_STEPS) {
        if (step.keywords.some(k => t.includes(k))) next.add(step.id)
      }
      return next
    })
  }, [])

  const liveStartedRef = useRef(false)

  useEffect(() => {
    function connect() {
      const ws = new WebSocket('ws://localhost:8801')
      wsRef.current = ws
      ws.onopen = () => setConnected(true)
      ws.onclose = () => { setConnected(false); setTimeout(connect, 2000) }
      ws.onerror = () => setTimeout(connect, 3000)
      ws.onmessage = (e) => {
        const event = JSON.parse(e.data) as InvestigationEvent
        if (!liveStartedRef.current) {
          liveStartedRef.current = true
          setEvents([event])
          setActiveMitre(new Set())
          setActiveChain(new Set())
        } else {
          setEvents(prev => [...prev, event])
        }
        setStartTime(prev => prev ?? Date.now())
        const text = event.type === 'tool_call' ? `${event.tool} ${event.args}` : `${event.title} ${event.observation || ''}`
        checkMitre(text)
        checkChain(text)
      }
    }
    connect()
    return () => { wsRef.current?.close() }
  }, [checkMitre, checkChain])

  useEffect(() => {
    if (!startTime) return
    const timer = setInterval(() => {
      const s = Math.floor((Date.now() - startTime) / 1000)
      setElapsed(`${String(Math.floor(s / 60)).padStart(2, '0')}:${String(s % 60).padStart(2, '0')}`)
    }, 1000)
    return () => clearInterval(timer)
  }, [startTime])

  useEffect(() => {
    feedRef.current?.scrollTo({ top: feedRef.current.scrollHeight, behavior: 'smooth' })
  }, [events])

  return (
    <div className="flex flex-col gap-4 p-5 min-w-0 min-h-[calc(100vh-48px)]">
      {/* Row 1 — KPI cards with sparklines */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4 shrink-0">
        <KpiCard
          icon={<Wrench className="h-4.5 w-4.5" />}
          value={counts.tools}
          label="Tool Calls"
          color="blue"
          series={sparks.tools}
        />
        <KpiCard
          icon={<Search className="h-4.5 w-4.5" />}
          value={counts.findings}
          label="Findings"
          color="amber"
          series={sparks.findings}
        />
        <KpiCard
          icon={<ShieldCheck className="h-4.5 w-4.5" />}
          value={counts.confirmed}
          label="Confirmed"
          color="emerald"
          series={sparks.confirmed}
        />
        <KpiCard
          icon={<XCircle className="h-4.5 w-4.5" />}
          value={counts.errors}
          label="Errors"
          color="red"
          series={sparks.errors}
        />
      </div>

      {/* Row 2 — Status bar */}
      <div className="flex items-center justify-between shrink-0">
        <Badge
          variant="outline"
          className={`gap-1.5 text-xs font-medium ${
            connected
              ? 'text-emerald-400 border-emerald-500/40 bg-emerald-500/10 shadow-sm shadow-emerald-500/10'
              : 'text-muted-foreground border-border bg-secondary/50'
          }`}
        >
          {connected ? (
            <>
              <span className="relative flex h-2 w-2">
                <span className="absolute inline-flex h-full w-full rounded-full bg-emerald-400 opacity-75 pulse-live" />
                <span className="relative inline-flex h-2 w-2 rounded-full bg-emerald-500" />
              </span>
              Live — Receiving Events
            </>
          ) : (
            <>
              <WifiOff className="h-3 w-3" />
              Demo — SRL-2018 Investigation
            </>
          )}
        </Badge>
        <span className="font-mono text-base font-medium tracking-[0.2em] text-muted-foreground tabular-nums">
          {elapsed}
        </span>
      </div>

      {/* Row 3 — Summary widgets (confidence / tools / attack chain) */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4 shrink-0">
        <ConfidenceDonut events={events} />
        <ToolUsageChart events={events} />
        <AttackChainCard activeChain={activeChain} />
      </div>

      {/* Row 4 — Main activity area (feed + findings) */}
      <div className="grid grid-cols-1 lg:grid-cols-[1fr_360px] gap-4 flex-1 min-h-[420px]">
        <Card className="flex flex-col min-h-0">
          <CardHeader className="flex-row items-center justify-between space-y-0 py-3 px-4 shrink-0">
            <CardTitle className="text-[11px] font-semibold uppercase tracking-[0.12em] text-muted-foreground">
              Investigation Activity
            </CardTitle>
            <Badge variant="secondary" className="text-[10px] font-mono">
              {counts.tools} events
            </Badge>
          </CardHeader>
          <div className="flex-1 overflow-hidden">
            <ScrollArea className="h-full">
              <div ref={feedRef} className="px-4 pb-4 space-y-0.5">
                {events.map((event, i) => (
                  <FeedItem key={i} event={event} />
                ))}
              </div>
            </ScrollArea>
          </div>
        </Card>

        <Card className="flex flex-col min-h-0">
          <CardHeader className="flex-row items-center justify-between space-y-0 py-3 px-4 shrink-0">
            <CardTitle className="text-[11px] font-semibold uppercase tracking-[0.12em] text-muted-foreground">
              Findings
            </CardTitle>
            <Badge variant="secondary" className="text-[10px] font-mono">
              {counts.findings}
            </Badge>
          </CardHeader>
          <div className="flex-1 overflow-hidden">
            <ScrollArea className="h-full">
              <div className="px-4 pb-4 space-y-2">
                {events
                  .filter(e => e.type === 'finding')
                  .reverse()
                  .map((event, i) => (
                    <FindingCard key={i} event={event as FindingEvent} />
                  ))}
              </div>
            </ScrollArea>
          </div>
        </Card>
      </div>

      {/* Row 5 — MITRE ATT&CK coverage (full width, at the bottom for reference) */}
      <Card className="shrink-0">
        <CardHeader className="py-2.5 px-4">
          <div className="flex items-center justify-between">
            <CardTitle className="text-[11px] font-semibold uppercase tracking-[0.12em] text-muted-foreground">
              MITRE ATT&CK Coverage
            </CardTitle>
            <Badge variant="secondary" className="text-[10px] font-mono">
              {activeMitre.size} / {MITRE_TECHNIQUES.length}
            </Badge>
          </div>
        </CardHeader>
        <CardContent className="px-4 pb-3">
          <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-x-6 gap-y-2.5">
            {Object.entries(
              MITRE_TECHNIQUES.reduce<Record<string, typeof MITRE_TECHNIQUES>>((acc, tech) => {
                (acc[tech.tactic] ??= []).push(tech)
                return acc
              }, {}),
            ).map(([tactic, techs]) => (
              <div key={tactic}>
                <div className="text-[9px] font-semibold uppercase tracking-[0.16em] text-muted-foreground/60 mb-1">
                  {tactic}
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {techs.map(tech => (
                    <Badge
                      key={tech.id}
                      variant={activeMitre.has(tech.id) ? 'destructive' : 'outline'}
                      className={`font-mono text-[10px] transition-all duration-500 ${
                        activeMitre.has(tech.id)
                          ? 'shadow-sm shadow-red-500/20 glow-red'
                          : 'opacity-30'
                      }`}
                    >
                      {tech.id} {tech.name}
                    </Badge>
                  ))}
                </div>
              </div>
            ))}
          </div>
        </CardContent>
      </Card>
    </div>
  )
}

function AttackChainCard({ activeChain }: { activeChain: Set<string> }) {
  return (
    <Card className="flex flex-col">
      <CardHeader className="py-2.5 px-4">
        <CardTitle className="text-[11px] font-semibold uppercase tracking-[0.12em] text-muted-foreground">
          Attack Chain
        </CardTitle>
      </CardHeader>
      <CardContent className="px-4 pb-3 flex-1 flex items-center">
        <div className="flex items-start gap-0 overflow-x-auto w-full pb-1">
          {CHAIN_STEPS.map((step, i) => {
            const active = activeChain.has(step.id)
            const nextActive =
              i < CHAIN_STEPS.length - 1 && activeChain.has(CHAIN_STEPS[i + 1].id)
            return (
              <div key={step.id} className="flex items-start shrink-0">
                <div className="flex flex-col items-center gap-1.5">
                  <div
                    className={`flex h-8 w-8 items-center justify-center rounded-full border-2 text-[10px] font-bold transition-all duration-500 ${
                      active
                        ? 'border-red-500/60 bg-red-500/15 text-red-400 shadow-[0_0_20px_oklch(0.63_0.2_25/0.2)]'
                        : 'border-border/40 bg-secondary/10 text-muted-foreground/30'
                    }`}
                  >
                    {i + 1}
                  </div>
                  <span
                    className={`text-[8.5px] font-semibold uppercase tracking-[0.08em] leading-tight text-center max-w-[52px] transition-colors duration-500 ${
                      active ? 'text-red-400/80' : 'text-muted-foreground/30'
                    }`}
                  >
                    {step.label}
                  </span>
                </div>
                {i < CHAIN_STEPS.length - 1 && (
                  <div
                    className={`w-4 h-0.5 mx-1 mt-[16px] rounded-full transition-all duration-500 ${
                      active && nextActive
                        ? 'bg-red-500/40 shadow-[0_0_8px_oklch(0.63_0.2_25/0.15)]'
                        : 'bg-border/20'
                    }`}
                  />
                )}
              </div>
            )
          })}
        </div>
      </CardContent>
    </Card>
  )
}

function FeedItem({ event }: { event: InvestigationEvent }) {
  const ts = new Date(event.timestamp).toLocaleTimeString([], {
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  })

  if (event.type === 'finding') {
    return (
      <div className="flex items-start gap-3 rounded-md border border-amber-500/20 bg-amber-500/5 p-3 animate-in slide-in-from-bottom-2">
        <span className="font-mono text-[11px] text-muted-foreground pt-0.5 shrink-0">{ts}</span>
        <div className="min-w-0 flex-1">
          <div className="text-sm font-semibold text-amber-400">{event.title}</div>
          <div className="text-xs text-muted-foreground truncate">{event.interpretation}</div>
        </div>
        <Badge variant="outline" className="text-amber-400 border-amber-400/30 bg-amber-500/5 text-[10px] shrink-0">
          FINDING
        </Badge>
      </div>
    )
  }

  return (
    <div className="flex items-start gap-3 rounded-md p-2.5 hover:bg-secondary/40 animate-in slide-in-from-bottom-2 transition-colors">
      <span className="font-mono text-[11px] text-muted-foreground pt-0.5 shrink-0">{ts}</span>
      <div className="min-w-0 flex-1">
        <div className="flex items-center gap-2">
          <div className={`h-1.5 w-1.5 rounded-full shrink-0 ${event.success ? 'bg-emerald-400' : 'bg-red-400 pulse-live'}`} />
          <span className="text-sm font-semibold text-foreground">{event.tool}</span>
        </div>
        <div className="font-mono text-xs text-muted-foreground truncate">{event.args}</div>
      </div>
      {event.duration_ms > 0 && (
        <span className="font-mono text-[11px] text-muted-foreground whitespace-nowrap shrink-0 tabular-nums">
          {(event.duration_ms / 1000).toFixed(1)}s
        </span>
      )}
    </div>
  )
}

function FindingCard({ event }: { event: FindingEvent }) {
  const colorMap = {
    CONFIRMED: 'border-emerald-500/20 bg-emerald-500/5 hover:shadow-[0_0_20px_oklch(0.7_0.17_160/0.1)]',
    INFERRED: 'border-amber-500/20 bg-amber-500/5 hover:shadow-[0_0_20px_oklch(0.75_0.15_85/0.1)]',
    UNCERTAIN: 'border-red-500/20 bg-red-500/5 hover:shadow-[0_0_20px_oklch(0.63_0.2_25/0.1)]',
  }
  const badgeMap = {
    CONFIRMED: 'text-emerald-400 border-emerald-500/30 bg-emerald-500/5',
    INFERRED: 'text-amber-400 border-amber-500/30 bg-amber-500/5',
    UNCERTAIN: 'text-red-400 border-red-500/30 bg-red-500/5',
  }

  return (
    <div
      className={`rounded-xl border p-3.5 transition-all duration-300 hover:scale-[1.01] ${colorMap[event.confidence]} animate-in slide-in-from-bottom-2`}
    >
      <Badge
        variant="outline"
        className={`mb-2 text-[10px] font-bold tracking-wider ${badgeMap[event.confidence]}`}
      >
        {event.confidence}
      </Badge>
      <div className="text-sm font-semibold text-foreground leading-snug mb-1.5">
        {event.title}
      </div>
      {event.observation && (
        <div className="text-[11px] text-muted-foreground leading-relaxed mb-1">
          {event.observation}
        </div>
      )}
      {event.interpretation && (
        <div className="text-[11px] text-muted-foreground/70 leading-relaxed font-mono">
          {event.interpretation}
        </div>
      )}
    </div>
  )
}
