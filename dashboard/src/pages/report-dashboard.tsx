import { useState, useEffect } from 'react'
import { useSearchParams } from 'react-router-dom'
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card'
import { Badge } from '@/components/ui/badge'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { CheckCircle, AlertTriangle, Shield, Search, Terminal } from 'lucide-react'
import { CaseSelector } from '@/components/case-selector'
import { loadCase, type CaseData } from '@/lib/cases'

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

  if (error) return <div className="p-8 text-red-400">Error loading case: {error}</div>
  if (!data) return <div className="p-8 text-muted-foreground">Loading case data...</div>

  return (
    <div className="h-[calc(100vh-48px)] overflow-y-auto overflow-x-hidden">
      <div className="p-6 space-y-6">
        {/* Case selector + host info */}
        <div className="flex items-center justify-between">
          <CaseSelector activeCase={caseId} onCaseChange={switchCase} />
          <div className="text-right">
            <div className="text-xs text-muted-foreground font-mono">{data.host} ({data.ip})</div>
            <div className="text-[10px] text-muted-foreground">{data.os} &middot; {data.evidence}</div>
          </div>
        </div>

        {/* Stats */}
        <div className="grid grid-cols-3 gap-3">
          {data.stats.map(s => (
            <Card key={s.label}>
              <CardContent className="flex items-center gap-3 p-4">
                <div className="font-mono text-3xl font-bold text-foreground">{s.value}</div>
                <div className="text-[10px] font-semibold uppercase tracking-widest text-muted-foreground leading-tight">{s.label}</div>
              </CardContent>
            </Card>
          ))}
        </div>

        <Tabs value={activeTab} onValueChange={(v) => setSearchParams({ tab: v, case: caseId })}>
          <TabsList className="bg-secondary/50 border border-border">
            <TabsTrigger value="overview">Overview</TabsTrigger>
            <TabsTrigger value="timeline">Timeline</TabsTrigger>
            <TabsTrigger value="findings">Findings</TabsTrigger>
            <TabsTrigger value="iocs">IOCs</TabsTrigger>
            <TabsTrigger value="mitre">MITRE</TabsTrigger>
            <TabsTrigger value="proctree">Processes</TabsTrigger>
            <TabsTrigger value="yara">YARA</TabsTrigger>
            <TabsTrigger value="audit">Audit Log</TabsTrigger>
          </TabsList>

          {/* Overview */}
          <TabsContent value="overview" className="space-y-4 mt-4">
            <Card>
              <CardHeader><CardTitle className="text-xs font-semibold uppercase tracking-widest text-muted-foreground flex items-center gap-2"><Search className="h-3.5 w-3.5" />Executive Summary</CardTitle></CardHeader>
              <CardContent className="text-sm leading-relaxed text-muted-foreground">{data.summary}</CardContent>
            </Card>
            <Card>
              <CardHeader><CardTitle className="text-xs font-semibold uppercase tracking-widest text-muted-foreground flex items-center gap-2"><Shield className="h-3.5 w-3.5" />Attack Chain</CardTitle></CardHeader>
              <CardContent>
                <div className="flex items-center gap-2 flex-wrap font-mono text-xs">
                  {data.attackChain.map((step, i) => (
                    <span key={i} className="flex items-center gap-2">
                      {i > 0 && <span className="text-muted-foreground">&rarr;</span>}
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
                      <div className="font-mono text-xs text-muted-foreground mb-1">{phase.date}</div>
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
                  <div className="space-y-2">
                    <div><span className="text-[10px] font-bold uppercase tracking-wider text-muted-foreground">Observation</span><p className="text-sm text-muted-foreground leading-relaxed mt-1">{f.observation}</p></div>
                    <div><span className="text-[10px] font-bold uppercase tracking-wider text-muted-foreground">Interpretation</span><p className="text-sm text-muted-foreground leading-relaxed mt-1">{f.interpretation}</p></div>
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
                      <TableHead className="text-[10px] font-bold uppercase tracking-wider w-28">Type</TableHead>
                      <TableHead className="text-[10px] font-bold uppercase tracking-wider">Value</TableHead>
                      <TableHead className="text-[10px] font-bold uppercase tracking-wider">Context</TableHead>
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
            <div className="grid grid-cols-2 lg:grid-cols-3 gap-3">
              {data.mitreTechniques.map(tech => (
                <Card key={tech.id} className="border-red-500/20 relative overflow-hidden">
                  <div className="absolute top-0 left-0 right-0 h-0.5 bg-red-500/60" />
                  <CardContent className="p-4">
                    <div className="font-mono text-sm font-bold text-red-400 mb-1">{tech.id}</div>
                    <div className="font-semibold text-foreground text-sm mb-1">{tech.name}</div>
                    <div className="text-[10px] font-semibold uppercase tracking-wider text-muted-foreground">{tech.tactic}</div>
                  </CardContent>
                </Card>
              ))}
            </div>
          </TabsContent>

          {/* Process Tree */}
          <TabsContent value="proctree" className="mt-4">
            <Card>
              <CardHeader>
                <CardTitle className="text-xs font-semibold uppercase tracking-widest text-muted-foreground">Attack Process Chain</CardTitle>
              </CardHeader>
              <CardContent>
                {caseId === 'srl-2018' ? <SRL2018ProcTree /> : <NromanoffProcTree />}
              </CardContent>
            </Card>
          </TabsContent>

          {/* YARA */}
          <TabsContent value="yara" className="mt-4">
            {data.yaraRules.length === 0 ? (
              <Card><CardContent className="p-8 text-center text-muted-foreground">No custom YARA rules for this case yet.</CardContent></Card>
            ) : (
              <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
                {data.yaraRules.map(rule => (
                  <Card key={rule.name}>
                    <CardContent className="flex items-center justify-between p-4">
                      <div>
                        <div className="font-semibold text-foreground text-sm">{rule.name}</div>
                        <div className="text-xs text-muted-foreground mt-0.5">{rule.desc}</div>
                      </div>
                      <Badge className="bg-emerald-500/10 text-emerald-400 border-emerald-500/30 font-mono text-[10px]" variant="outline">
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
                <CardTitle className="text-xs font-semibold uppercase tracking-widest text-muted-foreground flex items-center gap-2">
                  <Terminal className="h-3.5 w-3.5" />Tool Execution Audit Trail
                </CardTitle>
              </CardHeader>
              <CardContent className="p-0">
                <Table>
                  <TableHeader>
                    <TableRow className="hover:bg-transparent">
                      <TableHead className="text-[10px] font-bold uppercase tracking-wider w-24">Time</TableHead>
                      <TableHead className="text-[10px] font-bold uppercase tracking-wider w-12">RC</TableHead>
                      <TableHead className="text-[10px] font-bold uppercase tracking-wider">Command</TableHead>
                      <TableHead className="text-[10px] font-bold uppercase tracking-wider w-20 text-right">Duration</TableHead>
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
        {depth > 0 && <span className="text-border">&#9492;&#9472;</span>}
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
