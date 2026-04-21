import { useState, useEffect } from 'react'
import { useSearchParams } from 'react-router-dom'
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card'
import { Badge } from '@/components/ui/badge'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import {
  CheckCircle, AlertTriangle, Shield, Search, Terminal,
  FileSearch, Crosshair, Target, Users, Server, Clock,
  ChevronRight,
} from 'lucide-react'
import { CaseSelector } from '@/components/case-selector'
import { loadCase, type CaseData } from '@/lib/cases'
import { motion } from 'framer-motion'
import { NumberTicker } from '@/components/magicui/number-ticker'

const iocTypeColors: Record<string, string> = {
  DOMAIN: 'bg-red-500/10 text-red-400 border-red-500/20',
  'IP:PORT': 'bg-amber-500/10 text-amber-400 border-amber-500/20',
  IP: 'bg-amber-500/10 text-amber-400 border-amber-500/20',
  ACCOUNT: 'bg-purple-500/10 text-purple-400 border-purple-500/20',
  PROCESS: 'bg-cyan-500/10 text-cyan-400 border-cyan-500/20',
  SHA256: 'bg-emerald-500/10 text-emerald-400 border-emerald-500/20',
  HOSTNAME: 'bg-red-500/10 text-red-400 border-red-500/20',
  FILE: 'bg-cyan-500/10 text-cyan-400 border-cyan-500/20',
  MALWARE: 'bg-red-500/10 text-red-400 border-red-500/20',
  CERT: 'bg-amber-500/10 text-amber-400 border-amber-500/20',
}

type StatTone = { number: string; rule: string; icon: React.ReactNode }

const GOLD: Omit<StatTone, 'icon'> = {
  number: '#d4a017',
  rule: 'linear-gradient(90deg, #d4a017 0%, rgba(212,160,23,0) 100%)',
}
const CONFIRMED: Omit<StatTone, 'icon'> = {
  number: '#27ae60',
  rule: 'linear-gradient(90deg, #27ae60 0%, rgba(39,174,96,0) 100%)',
}
const THREAT: Omit<StatTone, 'icon'> = {
  number: '#c0392b',
  rule: 'linear-gradient(90deg, #c0392b 0%, rgba(192,57,43,0) 100%)',
}

const statIcons: Record<string, StatTone> = {
  'Findings':              { ...GOLD,      icon: <FileSearch className="h-4 w-4" /> },
  'YARA Matches':          { ...CONFIRMED, icon: <Crosshair  className="h-4 w-4" /> },
  'YARA Rules Matched':    { ...CONFIRMED, icon: <Crosshair  className="h-4 w-4" /> },
  'ATT&CK Techniques':     { ...THREAT,    icon: <Shield     className="h-4 w-4" /> },
  'Hosts Targeted':        { ...THREAT,    icon: <Server     className="h-4 w-4" /> },
  'Accounts Compromised':  { ...THREAT,    icon: <Users      className="h-4 w-4" /> },
  'Malware Families':      { ...THREAT,    icon: <Target     className="h-4 w-4" /> },
  'Investigation Time':    { ...GOLD,      icon: <Clock      className="h-4 w-4" /> },
}

function getStatStyle(label: string): StatTone {
  return statIcons[label] || { ...GOLD, icon: <Search className="h-4 w-4" /> }
}

// Case stat values are strings: "7", "9/9", "~20m", "14". Animate the first
// numeric run only; preserve any prefix/suffix (e.g. the "/9", "~", "m").
function StatValueTicker({ value }: { value: string }) {
  const match = value.match(/^(\D*?)(\d+)(.*)$/)
  if (!match) return <>{value}</>
  const [, prefix, num, suffix] = match
  return (
    <>
      {prefix}
      <NumberTicker value={Number(num)} />
      {suffix}
    </>
  )
}

export function ReportDashboard() {
  const [searchParams, setSearchParams] = useSearchParams()
  const activeTab = searchParams.get('tab') || 'overview'
  const [caseId, setCaseId] = useState(searchParams.get('case') || 'srl-2018')
  const [data, setData] = useState<CaseData | null>(null)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    loadCase(caseId).then(setData).catch(e => setError(e.message))
  }, [caseId])

  function switchCase(id: string) {
    setCaseId(id)
    setSearchParams({ tab: activeTab, case: id })
  }

  if (error) return <div className="p-8 text-red-400 font-mono text-sm">Error loading case: {error}</div>
  if (!data) return (
    <div className="p-8 space-y-4">
      <div className="h-10 w-64 bg-secondary/50 rounded-lg animate-pulse" />
      <div className="grid grid-cols-3 gap-3">
        {[...Array(6)].map((_, i) => <div key={i} className="h-20 bg-secondary/30 rounded-xl animate-pulse" />)}
      </div>
    </div>
  )

  return (
    <div className="h-[calc(100vh-48px)] overflow-y-auto overflow-x-hidden">
      <div className="p-6 space-y-5">
        {/* Case selector + host info */}
        <div className="flex items-center justify-between gap-4">
          <CaseSelector activeCase={caseId} onCaseChange={switchCase} />
          <div className="text-right shrink-0">
            <div className="text-xs text-foreground font-mono font-medium">{data.host}</div>
            <div className="text-[10px] text-muted-foreground font-mono">{data.ip} &middot; {data.os}</div>
          </div>
        </div>

        {/* Stats — mission scoreboard */}
        <div className="grid grid-cols-2 lg:grid-cols-3 gap-4">
          {data.stats.map(s => {
            const style = getStatStyle(s.label)
            return (
              <Card key={s.label} className="group relative overflow-hidden">
                <div className="relative flex flex-col gap-5 px-6 pt-5 pb-6">
                  <div className="flex items-start justify-between">
                    <span className="mission-label">{s.label}</span>
                    <span className="shrink-0 opacity-80" style={{ color: style.number }}>{style.icon}</span>
                  </div>
                  <div className="mission-number" style={{ color: style.number }}>
                    <StatValueTicker value={s.value} />
                  </div>
                </div>
                <span
                  aria-hidden
                  className="pointer-events-none absolute inset-x-0 bottom-0 h-px"
                  style={{ background: style.rule }}
                />
              </Card>
            )
          })}
        </div>

        <Tabs value={activeTab} onValueChange={(v) => setSearchParams({ tab: v, case: caseId })}>
          <div className="border-b border-border">
            <TabsList className="bg-transparent border-0 h-auto p-0 gap-0">
              {[
                { value: 'overview', label: 'Overview' },
                { value: 'timeline', label: 'Timeline' },
                { value: 'findings', label: 'Findings' },
                { value: 'iocs', label: 'IOCs' },
                { value: 'mitre', label: 'MITRE' },
                { value: 'network', label: 'Network' },
                { value: 'proctree', label: 'Processes' },
                { value: 'yara', label: 'YARA' },
                { value: 'audit', label: 'Audit Log' },
              ].map(tab => (
                <TabsTrigger
                  key={tab.value}
                  value={tab.value}
                  className="relative rounded-none border-b-2 border-transparent px-3 py-2.5 text-xs font-medium text-muted-foreground transition-colors hover:text-foreground data-active:border-b-primary data-active:text-foreground data-active:bg-transparent data-active:shadow-none"
                >
                  {tab.label}
                </TabsTrigger>
              ))}
            </TabsList>
          </div>

          {/* Overview */}
          <TabsContent value="overview" className="space-y-4 mt-4">
            <Card>
              <CardHeader>
                <CardTitle className="section-header flex items-center gap-2">
                  <Search className="h-3.5 w-3.5" />Executive Summary
                </CardTitle>
              </CardHeader>
              <CardContent className="text-sm leading-relaxed text-muted-foreground">{data.summary}</CardContent>
            </Card>
            <Card>
              <CardHeader>
                <CardTitle className="section-header flex items-center gap-2">
                  <Shield className="h-3.5 w-3.5" />Attack Chain
                </CardTitle>
              </CardHeader>
              <CardContent>
                <div className="flex items-center gap-1.5 flex-wrap font-mono text-xs">
                  {data.attackChain.map((step, i) => (
                    <span key={i} className="flex items-center gap-1.5">
                      {i > 0 && <ChevronRight className="h-3 w-3 text-border shrink-0" />}
                      <Badge variant="outline" className={step.color}>{step.label}</Badge>
                    </span>
                  ))}
                </div>
              </CardContent>
            </Card>
          </TabsContent>

          {/* Timeline */}
          <TabsContent value="timeline" className="mt-4">
            <div className="relative pl-6 space-y-4">
              <div className="absolute left-[11px] top-2 bottom-2 w-px bg-border" />
              {data.timeline.map((phase, i) => (
                <div key={i} className="relative">
                  <div className={`absolute -left-6 top-5 h-3 w-3 rounded-full border-2 bg-background ${phase.critical ? 'border-red-500' : phase.techs[0] === 'IR RESPONSE' ? 'border-emerald-500' : 'border-primary'}`} />
                  <Card className={phase.critical ? 'border-red-500/20' : ''}>
                    <CardContent className="p-4">
                      <div className="font-mono text-[11px] text-muted-foreground mb-1">{phase.date}</div>
                      <div className="font-semibold text-foreground mb-2">{phase.title}</div>
                      <div className="text-sm text-muted-foreground leading-relaxed mb-3">{phase.detail}</div>
                      <div className="flex gap-1.5 flex-wrap">
                        {phase.techs.map(t => (
                          <Badge key={t} variant="outline" className={t === 'IR RESPONSE' ? 'text-emerald-400 border-emerald-500/30 bg-emerald-500/5' : 'text-red-400 border-red-500/30 bg-red-500/5'}>{t}</Badge>
                        ))}
                      </div>
                    </CardContent>
                  </Card>
                </div>
              ))}
            </div>
          </TabsContent>

          {/* Findings */}
          <TabsContent value="findings" className="mt-4 space-y-3">
            {data.findings.map((f, i) => (
              <Card key={i} className={f.confidence === 'CONFIRMED' ? 'border-emerald-500/20' : 'border-amber-500/20'}>
                <CardContent className="p-5">
                  <Badge variant="outline" className={`mb-3 text-[10px] font-bold tracking-wider ${f.confidence === 'CONFIRMED' ? 'text-emerald-400 border-emerald-500/30 bg-emerald-500/5' : 'text-amber-400 border-amber-500/30 bg-amber-500/5'}`}>
                    {f.confidence === 'CONFIRMED' ? <CheckCircle className="h-3 w-3 mr-1" /> : <AlertTriangle className="h-3 w-3 mr-1" />}
                    {f.confidence}
                  </Badge>
                  <div className="font-semibold text-foreground text-base mb-3">{f.title}</div>
                  <div className="space-y-3">
                    <div>
                      <span className="text-[10px] font-bold uppercase tracking-[0.1em] text-muted-foreground">Observation</span>
                      <p className="text-sm text-muted-foreground leading-relaxed mt-1">{f.observation}</p>
                    </div>
                    <div>
                      <span className="text-[10px] font-bold uppercase tracking-[0.1em] text-muted-foreground">Interpretation</span>
                      <p className="text-sm text-muted-foreground leading-relaxed mt-1">{f.interpretation}</p>
                    </div>
                  </div>
                  <div className="mt-3 pt-3 border-t border-border font-mono text-xs text-muted-foreground">Tools: {f.tools}</div>
                </CardContent>
              </Card>
            ))}
          </TabsContent>

          {/* IOCs */}
          <TabsContent value="iocs" className="mt-4">
            <Card>
              <CardContent className="p-0">
                <Table>
                  <TableHeader>
                    <TableRow className="hover:bg-transparent">
                      <TableHead className="text-[10px] font-bold uppercase tracking-[0.1em] w-28">Type</TableHead>
                      <TableHead className="text-[10px] font-bold uppercase tracking-[0.1em]">Value</TableHead>
                      <TableHead className="text-[10px] font-bold uppercase tracking-[0.1em]">Context</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {data.iocs.map((ioc, i) => (
                      <TableRow key={i}>
                        <TableCell><Badge variant="outline" className={`text-[10px] font-bold ${iocTypeColors[ioc.type] || ''}`}>{ioc.type}</Badge></TableCell>
                        <TableCell className={`font-mono text-sm ${ioc.color}`}>{ioc.value}</TableCell>
                        <TableCell className="text-sm text-muted-foreground">{ioc.context}</TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </CardContent>
            </Card>
          </TabsContent>

          {/* MITRE */}
          <TabsContent value="mitre" className="mt-4">
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3">
              {data.mitreTechniques.map(tech => (
                <div
                  key={tech.id}
                  className="mitre-card relative rounded-md bg-[#141614] border border-[#1e2020] px-5 py-4"
                  style={{ borderLeft: '2px solid #c0392b' }}
                >
                  <div className="mission-label mb-3" style={{ fontSize: '9px' }}>
                    {tech.tactic}
                  </div>
                  <div className="technical-mono text-[22px] font-black tracking-[0.04em] text-[#d4a017] leading-none mb-2">
                    {tech.id}
                  </div>
                  <div className="font-semibold text-[#e8e0d0] text-sm leading-snug">
                    {tech.name}
                  </div>
                </div>
              ))}
            </div>
          </TabsContent>

          {/* Network Map */}
          <TabsContent value="network" className="mt-4">
            <Card>
              <CardHeader>
                <CardTitle className="section-header">Network Map — Lateral Movement Topology</CardTitle>
              </CardHeader>
              <CardContent>
                {caseId === 'srl-2018' ? <SRL2018NetworkMap /> : <NromanoffNetworkMap />}
                <div className="flex gap-6 mt-4 text-xs text-muted-foreground">
                  <span className="flex items-center gap-2"><span className="h-2 w-2 rounded-full bg-red-500" /> Compromised</span>
                  <span className="flex items-center gap-2"><span className="h-2 w-2 rounded-full bg-amber-500" /> C2 / Malware</span>
                  <span className="flex items-center gap-2"><span className="h-2 w-2 rounded-full bg-emerald-500" /> IR Team</span>
                  <span className="flex items-center gap-2"><span className="h-2 w-2 rounded-full border border-border" /> Target</span>
                </div>
              </CardContent>
            </Card>
          </TabsContent>

          {/* Process Tree */}
          <TabsContent value="proctree" className="mt-4">
            <Card>
              <CardHeader>
                <CardTitle className="section-header">Attack Process Chain</CardTitle>
              </CardHeader>
              <CardContent>
                {caseId === 'srl-2018' ? <SRL2018ProcTree /> : <NromanoffProcTree />}
              </CardContent>
            </Card>
          </TabsContent>

          {/* YARA */}
          <TabsContent value="yara" className="mt-4">
            {data.yaraRules.length === 0 ? (
              <Card><CardContent className="p-8 text-center text-muted-foreground text-sm">No custom YARA rules for this case yet.</CardContent></Card>
            ) : (
              <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
                {data.yaraRules.map(rule => (
                  <Card key={rule.name}>
                    <CardContent className="flex items-center justify-between p-4 gap-3">
                      <div className="min-w-0">
                        <div className="font-semibold text-foreground text-sm">{rule.name}</div>
                        <div className="text-xs text-muted-foreground mt-0.5 truncate">{rule.desc}</div>
                      </div>
                      <Badge className="bg-emerald-500/10 text-emerald-400 border-emerald-500/30 font-mono text-[10px] shrink-0" variant="outline">
                        <CheckCircle className="h-3 w-3 mr-1" />MATCH
                      </Badge>
                    </CardContent>
                  </Card>
                ))}
              </div>
            )}
          </TabsContent>

          {/* Audit Log */}
          <TabsContent value="audit" className="mt-4">
            <Card>
              <CardHeader>
                <CardTitle className="section-header flex items-center gap-2">
                  <Terminal className="h-3.5 w-3.5" />Tool Execution Audit Trail
                </CardTitle>
              </CardHeader>
              <CardContent className="p-0">
                <Table>
                  <TableHeader>
                    <TableRow className="hover:bg-transparent">
                      <TableHead className="text-[10px] font-bold uppercase tracking-[0.1em] w-24">Time</TableHead>
                      <TableHead className="text-[10px] font-bold uppercase tracking-[0.1em] w-12">RC</TableHead>
                      <TableHead className="text-[10px] font-bold uppercase tracking-[0.1em]">Command</TableHead>
                      <TableHead className="text-[10px] font-bold uppercase tracking-[0.1em] w-20 text-right">Duration</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {data.auditLog.map((entry, i) => (
                      <TableRow key={i} className={entry.selfCorrect ? 'bg-amber-500/5 border-l-2 border-l-amber-500' : entry.error ? 'bg-red-500/5' : ''}>
                        <TableCell className="font-mono text-xs text-muted-foreground">{entry.time}</TableCell>
                        <TableCell className={`font-mono text-xs font-bold ${entry.selfCorrect ? 'text-amber-400' : entry.error ? 'text-red-400' : 'text-emerald-400'}`}>
                          {entry.selfCorrect ? 'SC' : entry.rc}
                        </TableCell>
                        <TableCell className={`font-mono text-xs ${entry.selfCorrect ? 'text-amber-400' : 'text-muted-foreground'}`}>{entry.cmd}</TableCell>
                        <TableCell className="font-mono text-xs text-muted-foreground text-right">{entry.dur}</TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </CardContent>
            </Card>
          </TabsContent>
        </Tabs>
      </div>
    </div>
  )
}

function ProcNode({ name, pid, depth, evil, highlight, ir, note }: {
  name: string; pid: string; depth: number; evil?: boolean; highlight?: boolean; ir?: boolean; note?: string
}) {
  return (
    <div className="flex items-start" style={{ paddingLeft: depth * 28 }}>
      <div className="flex items-center gap-1 text-muted-foreground mr-2 mt-3">
        {depth > 0 && (
          <svg width="16" height="16" viewBox="0 0 16 16" className="text-border shrink-0">
            <path d="M0 0 L0 10 L12 10" fill="none" stroke="currentColor" strokeWidth="1.5" />
          </svg>
        )}
      </div>
      <div className={`inline-flex items-center gap-3 my-1 px-3 py-2 rounded-md border transition-colors ${
        highlight ? 'border-red-500 bg-red-500/10 shadow-md shadow-red-500/10' :
        evil ? 'border-red-500/30 bg-red-500/5' :
        ir ? 'border-emerald-500/30 bg-emerald-500/5' :
        'border-border bg-card'
      }`}>
        <span className={`font-semibold text-sm ${evil ? 'text-red-400' : ir ? 'text-emerald-400' : 'text-foreground'}`}>{name}</span>
        <span className="font-mono text-xs text-muted-foreground">{pid}</span>
        {note && <span className={`text-xs italic ${evil ? 'text-red-400/60' : ir ? 'text-emerald-400/60' : 'text-muted-foreground'}`}>{note}</span>}
      </div>
    </div>
  )
}

function SRL2018ProcTree() {
  return (
    <div className="space-y-0">
      <ProcNode name="System" pid="PID 4" depth={0} />
      <ProcNode name="services.exe" pid="PID 536" depth={1} />
      <ProcNode name="svchost.exe" pid="PID 600" depth={2} />
      <ProcNode name="WmiPrvSE.exe" pid="PID 1196" depth={3} evil note="WMI lateral movement entry point" />
      <ProcNode name="powershell.exe" pid="PID 4072" depth={4} evil note="64-bit — IEX download cradle" />
      <ProcNode name="conhost.exe" pid="PID 4356" depth={5} evil />
      <ProcNode name="powershell.exe" pid="PID 3164" depth={5} evil highlight note="32-bit (WoW64) — METERPRETER SESSION" />
      <ProcNode name="conhost.exe" pid="PID 424" depth={6} evil />
      <ProcNode name="rundll32.exe" pid="25+ instances" depth={6} evil note="Post-exploitation modules (2018-08-30 — 2018-09-06)" />
      <div className="h-4" />
      <ProcNode name="subject_srv.exe" pid="PID 6160" depth={1} ir note="F-Response (IR tool, legitimate)" />
    </div>
  )
}

function NetworkNode({ x, y, name, ip, cls, textCls, delay = 0 }: { x: number; y: number; name: string; ip: string; cls: string; textCls: string; delay?: number }) {
  return (
    <motion.g
      transform={`translate(${x}, ${y})`}
      initial={{ opacity: 0 }}
      animate={{ opacity: 1 }}
      transition={{ delay, duration: 0.3, ease: 'easeOut' }}
    >
      <circle cx="0" cy="0" r="5" className={cls} />
      <text x="0" y="18" textAnchor="middle" className={`text-[11px] font-semibold fill-current ${textCls}`}>{name}</text>
      <text x="0" y="30" textAnchor="middle" className="text-[9px] fill-current text-muted-foreground font-mono">{ip}</text>
    </motion.g>
  )
}

// Timing: center node fades in at t=0. Each line draws from t = 0.1 + i*0.12
// over 0.6s. Each non-center node fades in as its line finishes.
const LINE_STAGGER = 0.12
const LINE_DURATION = 0.6
const LINE_BASE_DELAY = 0.1
const lineDelay = (i: number) => LINE_BASE_DELAY + i * LINE_STAGGER
const nodeDelay = (i: number) => lineDelay(i) + LINE_DURATION

function SRL2018NetworkMap() {
  const cx = 420, cy = 220
  const nodes = [
    { x: cx, y: cy, name: 'base-file', ip: '172.16.4.5', cls: 'fill-red-500/20 stroke-red-500 stroke-2', textCls: 'text-red-400' },
    { x: 150, y: 60, name: 'C2 SERVER', ip: '172.16.4.10:8080', cls: 'fill-amber-500/20 stroke-amber-500 stroke-[1.5]', textCls: 'text-amber-400' },
    { x: 80, y: 160, name: 'squirreldirectory.com', ip: 'External C2', cls: 'fill-amber-500/20 stroke-amber-500 stroke-[1.5]', textCls: 'text-amber-400' },
    { x: 700, y: 60, name: 'BASE-DC', ip: 'Domain Controller', cls: 'fill-card stroke-border stroke-[1.5]', textCls: 'text-foreground' },
    { x: 750, y: 160, name: 'BASE-mail', ip: 'Mail Server', cls: 'fill-card stroke-border stroke-[1.5]', textCls: 'text-foreground' },
    { x: 700, y: 280, name: 'BASE-RD-05', ip: 'RD Server', cls: 'fill-card stroke-border stroke-[1.5]', textCls: 'text-foreground' },
    { x: 600, y: 380, name: 'base-wkstn-01', ip: 'Workstation', cls: 'fill-card stroke-border stroke-[1.5]', textCls: 'text-foreground' },
    { x: 750, y: 380, name: 'dmz-ftp', ip: 'DMZ FTP', cls: 'fill-card stroke-border stroke-[1.5]', textCls: 'text-foreground' },
    { x: 300, y: 400, name: '172.16.4.6', ip: 'Unknown Host', cls: 'fill-card stroke-border stroke-[1.5]', textCls: 'text-muted-foreground' },
    { x: 200, y: 350, name: '172.16.7.15', ip: 'Unknown Host', cls: 'fill-card stroke-border stroke-[1.5]', textCls: 'text-muted-foreground' },
    { x: cx, y: 60, name: 'BASE-HUNT', ip: '172.16.5.25 (IR)', cls: 'fill-emerald-500/20 stroke-emerald-500 stroke-[1.5]', textCls: 'text-emerald-400' },
  ]
  const lines = [
    { x2: 150, y2: 60, cls: 'stroke-red-500/40' },
    { x2: 80, y2: 160, cls: 'stroke-amber-500/40' },
    { x2: 700, y2: 60, cls: 'stroke-amber-500/25' },
    { x2: 750, y2: 160, cls: 'stroke-amber-500/25' },
    { x2: 700, y2: 280, cls: 'stroke-amber-500/25' },
    { x2: 600, y2: 380, cls: 'stroke-amber-500/25' },
    { x2: 300, y2: 400, cls: 'stroke-amber-500/25' },
    { x2: 200, y2: 350, cls: 'stroke-amber-500/25' },
    { x2: 750, y2: 380, cls: 'stroke-amber-500/25' },
    { x2: cx, y2: 60, cls: 'stroke-emerald-500/25' },
  ]
  return (
    <div className="rounded-lg border border-border bg-card/30 overflow-hidden">
      <svg viewBox="0 0 850 450" className="w-full h-auto" style={{ minHeight: 350 }}>
        {lines.map((l, i) => (
          <motion.line
            key={i}
            x1={cx} y1={cy} x2={l.x2} y2={l.y2}
            className={l.cls}
            strokeWidth={1.5}
            initial={{ pathLength: 0, opacity: 0 }}
            animate={{ pathLength: 1, opacity: 1 }}
            transition={{ delay: lineDelay(i), duration: LINE_DURATION, ease: 'easeOut' }}
          />
        ))}
        {nodes.map((n, i) => (
          <NetworkNode key={n.name} {...n} delay={i === 0 ? 0 : nodeDelay(i - 1)} />
        ))}
      </svg>
    </div>
  )
}

function NromanoffNetworkMap() {
  const cx = 350, cy = 200
  const lines = [
    { x2: 420, y2: 60, cls: 'stroke-red-500/40' },
    { x2: 650, y2: 200, cls: 'stroke-amber-500/25' },
    { x2: 650, y2: 320, cls: 'stroke-amber-500/25' },
    { x2: 200, y2: 350, cls: 'stroke-amber-500/20' },
    { x2: 200, y2: 60, cls: 'stroke-emerald-500/25' },
  ]
  const nodes = [
    { x: cx, y: cy, name: 'nromanoff', ip: '10.3.58.5 (Win7)', cls: 'fill-red-500/20 stroke-red-500 stroke-2', textCls: 'text-red-400' },
    { x: 420, y: 60, name: 'C2 SERVER', ip: '199.73.28.114:443', cls: 'fill-amber-500/20 stroke-amber-500 stroke-[1.5]', textCls: 'text-amber-400' },
    { x: 650, y: 200, name: '10.3.58.4', ip: 'SMB/PsExec target', cls: 'fill-card stroke-border stroke-[1.5]', textCls: 'text-foreground' },
    { x: 650, y: 320, name: '10.3.58.9', ip: 'SMB/RPC target', cls: 'fill-card stroke-border stroke-[1.5]', textCls: 'text-foreground' },
    { x: 200, y: 350, name: '10.3.58.255', ip: 'Broadcast (HTTP)', cls: 'fill-card stroke-border stroke-[1.5]', textCls: 'text-muted-foreground' },
    { x: 200, y: 60, name: 'IR Workstation', ip: '10.3.16.5 (F-Response)', cls: 'fill-emerald-500/20 stroke-emerald-500 stroke-[1.5]', textCls: 'text-emerald-400' },
  ]
  return (
    <div className="rounded-lg border border-border bg-card/30 overflow-hidden">
      <svg viewBox="0 0 850 400" className="w-full h-auto" style={{ minHeight: 300 }}>
        {lines.map((l, i) => (
          <motion.line
            key={i}
            x1={cx} y1={cy} x2={l.x2} y2={l.y2}
            className={l.cls}
            strokeWidth={1.5}
            initial={{ pathLength: 0, opacity: 0 }}
            animate={{ pathLength: 1, opacity: 1 }}
            transition={{ delay: lineDelay(i), duration: LINE_DURATION, ease: 'easeOut' }}
          />
        ))}
        {nodes.map((n, i) => (
          <NetworkNode key={n.name} {...n} delay={i === 0 ? 0 : nodeDelay(i - 1)} />
        ))}
      </svg>
    </div>
  )
}

function NromanoffProcTree() {
  return (
    <div className="space-y-0">
      <ProcNode name="System" pid="PID 4" depth={0} />
      <ProcNode name="services.exe" pid="PID 564" depth={1} />
      <ProcNode name="PSEXESVC.EXE" pid="PID 2100" depth={2} evil note="PsExec remote execution service" />
      <ProcNode name="svchost.exe" pid="PID 3612" depth={3} evil note="Spawned by PsExec" />
      <ProcNode name="spinlock.exe" pid="PID 2956" depth={3} evil highlight note="PyInstaller backdoor — C2 199.73.28.114:443" />
      <ProcNode name="spinlock.exe" pid="PID 1328" depth={4} evil note="Child process — active C2 connection" />
      <div className="h-2" />
      <ProcNode name="explorer.exe" pid="PID 296" depth={1} />
      <ProcNode name="a.exe" pid="PID 3264" depth={2} evil note="Dropper (unknown origin)" />
      <ProcNode name="cmd.exe" pid="PID 3472" depth={3} evil />
      <ProcNode name="spinlock.exe" pid="PID 3796" depth={4} evil note="Backdoor instance" />
      <ProcNode name="spinlock.exe" pid="PID 1208" depth={5} evil />
      <ProcNode name="cmd.exe" pid="PID 208" depth={6} evil note="Interactive shell" />
      <div className="h-2" />
      <ProcNode name="svchost.exe" pid="PID 6404" depth={1} evil highlight note="FAKE — c:\\windows\\system32\\dllhost\\svchost.exe (localhost:5678)" />
      <div className="h-2" />
      <ProcNode name="a.exe" pid="PID 5008" depth={1} evil note="Second dropper instance" />
      <ProcNode name="cmd.exe" pid="PID 5192" depth={2} evil />
      <div className="h-4" />
      <ProcNode name="f-response-ent" pid="PID 7776" depth={1} ir note="F-Response Enterprise (IR tool)" />
    </div>
  )
}
