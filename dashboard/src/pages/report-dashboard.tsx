import { useSearchParams } from 'react-router-dom'
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card'
import { Badge } from '@/components/ui/badge'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { CheckCircle, AlertTriangle, Shield, Search, Terminal } from 'lucide-react'

const stats = [
  { value: '7', label: 'Findings' },
  { value: '9/9', label: 'YARA Matches' },
  { value: '14', label: 'ATT&CK Techniques' },
  { value: '9', label: 'Hosts Targeted' },
  { value: '3', label: 'Accounts Compromised' },
  { value: '~20m', label: 'Investigation Time' },
]

const timeline = [
  { date: '2018-08-28 22:08:25 UTC', title: 'Phase 1: Initial Access via WMI', detail: 'WmiPrvSE.exe (PID 1196) spawns powershell.exe (PID 4072). PowerShell downloads stager from squirreldirectory.com/a using encoded IEX download cradle with -nop -w hidden flags.', techs: ['T1047 WMI', 'T1059.001 PowerShell'], critical: false },
  { date: '2018-08-28 22:08:26 UTC', title: 'Phase 2: Meterpreter Deployment', detail: '32-bit powershell.exe (PID 3164) spawned via start-job -RunAs32 pattern. Metasploit handlers on localhost ports 61799, 23792, 45586, 54345, 37890, 51937. C2 established to 172.16.4.10:8080.', techs: ['T1055 Process Injection', 'T1071.001 HTTP C2'], critical: true },
  { date: '2018-08-30 — 2018-09-06', title: 'Phase 3: Post-Exploitation & Reconnaissance', detail: '25+ rundll32.exe processes spawned from PID 3164 for module injection. PowerView loaded: Invoke-UserHunter -Stealth, Get-NetComputer, Get-NetUser, Get-NetDomainController. Volume Shadow Copy enumeration on BASE-DC.', techs: ['T1087 Account Discovery', 'T1018 Remote System Discovery'], critical: true },
  { date: '2018-09-05 — 2018-09-06', title: 'Phase 4: Lateral Movement', detail: 'Compromised spsql account (plaintext password: sq1@dm1n!) used for WMI remote execution to BASE-mail, BASE-DC, BASE-RD-05, base-wkstn-01, dmz-ftp, 172.16.4.6, 172.16.7.15. PowerShell stager pushed to BASE-mail.', techs: ['T1021.006 WinRM', 'T1021.002 SMB Shares'], critical: true },
  { date: '2018-09-05 14:43 — 14:52', title: 'Phase 5: Data Staging & Destruction', detail: 'WinRAR (Rar.exe PID 2524) executed for 10 minutes — possible data staging. Research document deleted: "Design and evaluation of CO2 capture plants.docx"', techs: ['T1560.001 Archive', 'T1485 Data Destruction'], critical: true },
  { date: '2018-09-06 19:25:36 UTC', title: 'Phase 6: Incident Response', detail: 'F-Response (subject_srv.exe) deployed from BASE-HUNT (172.16.5.25). Mnemosyne.sys driver loaded for memory acquisition. IR accounts cbarton-a and rsydow-a accessing system.', techs: ['IR RESPONSE'], critical: false },
]

const findings = [
  { confidence: 'CONFIRMED' as const, title: 'C2 Domain: squirreldirectory.com', observation: 'PowerShell encoded command decodes to IEX download from http://squirreldirectory.com/a. HTTP GET request and Host header found in memory strings.', interpretation: 'External C2 domain used for initial payload staging.', tools: 'search_evidence_strings, decode_base64' },
  { confidence: 'CONFIRMED' as const, title: 'Metasploit PowerShell Stager', observation: 'start-job { param($a) IEX $a } -RunAs32 pattern found. 6 encoded commands decode to localhost HTTP downloads. 32-bit PowerShell (PID 3164) spawned from 64-bit parent.', interpretation: 'Classic Metasploit web_delivery module pattern. RunAs32 creates 32-bit process for x86 Meterpreter.', tools: 'volatility_run (psscan), search_evidence_strings, decode_base64' },
  { confidence: 'CONFIRMED' as const, title: 'Compromised Service Account: spsql', observation: 'WMI commands contain /user:shieldbase\\spsql /password:sq1@dm1n! targeting multiple hosts. EventID 4648 explicit credential logon events.', interpretation: 'Attacker obtained plaintext credentials for the SQL service account for lateral movement.', tools: 'search_evidence_strings (unicode), Windows Event Logs' },
  { confidence: 'CONFIRMED' as const, title: 'WMI Lateral Movement to 7+ Hosts', observation: 'wmic /node: commands targeting BASE-DC, BASE-mail, 172.16.4.6, 172.16.7.15, BASE-RD-05, base-wkstn-01. Dir listing of admin shares.', interpretation: 'Systematic lateral movement using compromised spsql credentials across the domain.', tools: 'search_evidence_strings, volatility_run (netscan)' },
  { confidence: 'CONFIRMED' as const, title: 'PowerView Domain Reconnaissance', observation: 'PowerView.UserSession type annotations, Invoke-UserHunter -Stealth, Get-NetComputer, Get-NetUser, Get-NetGroupMember functions found.', interpretation: 'Comprehensive domain enumeration to plan lateral movement.', tools: 'search_evidence_strings (unicode)' },
  { confidence: 'INFERRED' as const, title: 'Data Staging with WinRAR', observation: 'Rar.exe (PID 2524) executed for ~10 minutes (14:43-14:52 on 2018-09-05). WinRAR SFX module strings present.', interpretation: '10-minute execution window suggests data archiving for exfiltration.', tools: 'volatility_run (psscan), search_evidence_strings' },
  { confidence: 'CONFIRMED' as const, title: 'Evidence Destruction', observation: 'EventID 4688: cmd.exe /C del "Design and evaluation of CO2 capture plants .docx" under SYSTEM context.', interpretation: 'Attacker deleted a research document — targeted data destruction or anti-forensics.', tools: 'search_evidence_strings (unicode, EventID)' },
]

const iocs = [
  { type: 'DOMAIN', value: 'squirreldirectory.com', context: 'C2 stager download domain', color: 'text-red-400' },
  { type: 'IP:PORT', value: '172.16.4.10:8080', context: 'HTTP C2 / proxy endpoint', color: 'text-amber-400' },
  { type: 'ACCOUNT', value: 'shieldbase\\spsql', context: 'Compromised service account (password: sq1@dm1n!)', color: 'text-purple-400' },
  { type: 'PROCESS', value: 'powershell.exe (PID 4072)', context: 'Initial WMI-spawned shell', color: 'text-cyan-400' },
  { type: 'PROCESS', value: 'powershell.exe (PID 3164)', context: '32-bit Meterpreter session (WoW64)', color: 'text-cyan-400' },
  { type: 'PROCESS', value: 'rundll32.exe (25+ instances)', context: 'Post-exploitation module injection', color: 'text-cyan-400' },
  { type: 'IP', value: '172.16.4.5', context: 'Compromised host (base-file)', color: 'text-amber-400' },
  { type: 'IP', value: '172.16.5.25', context: 'IR workstation (BASE-HUNT)', color: 'text-amber-400' },
  { type: 'SHA256', value: '4c192e5dc751...b5ce22fd', context: 'Evidence file hash', color: 'text-emerald-400' },
  { type: 'HOSTNAME', value: 'BASE-DC', context: 'Domain controller (shadow copy targeted)', color: 'text-red-400' },
  { type: 'HOSTNAME', value: 'BASE-mail', context: 'Mail server (stager pushed)', color: 'text-red-400' },
  { type: 'HOSTNAME', value: 'dmz-ftp', context: 'DMZ FTP server', color: 'text-red-400' },
]

const mitreTechniques = [
  { id: 'T1047', name: 'Windows Management Instrumentation', tactic: 'Execution' },
  { id: 'T1059.001', name: 'PowerShell', tactic: 'Execution' },
  { id: 'T1078', name: 'Valid Accounts', tactic: 'Persistence' },
  { id: 'T1055', name: 'Process Injection', tactic: 'Defense Evasion' },
  { id: 'T1140', name: 'Deobfuscate/Decode', tactic: 'Defense Evasion' },
  { id: 'T1087', name: 'Account Discovery', tactic: 'Discovery' },
  { id: 'T1018', name: 'Remote System Discovery', tactic: 'Discovery' },
  { id: 'T1033', name: 'System Owner/User Discovery', tactic: 'Discovery' },
  { id: 'T1021.006', name: 'Windows Remote Management', tactic: 'Lateral Movement' },
  { id: 'T1021.002', name: 'SMB/Windows Admin Shares', tactic: 'Lateral Movement' },
  { id: 'T1560.001', name: 'Archive via Utility', tactic: 'Collection' },
  { id: 'T1485', name: 'Data Destruction', tactic: 'Impact' },
  { id: 'T1071.001', name: 'Web Protocols (HTTP C2)', tactic: 'Command and Control' },
  { id: 'T1571', name: 'Non-Standard Port', tactic: 'Command and Control' },
]

const yaraRules = [
  { name: 'Metasploit_PowerShell_Stager', desc: 'start-job RunAs32 pattern' },
  { name: 'PowerShell_Download_Cradle', desc: 'IEX downloadstring bypass' },
  { name: 'Squirreldirectory_C2', desc: 'C2 domain indicator' },
  { name: 'PowerView_Recon', desc: 'Domain recon functions' },
  { name: 'WMI_Lateral_Movement', desc: 'wmic /node: with credentials' },
  { name: 'Meterpreter_Sysnative', desc: '32-to-64 bit migration path' },
  { name: 'Plaintext_Credentials_Shieldbase', desc: 'spsql account credentials' },
  { name: 'ShadowCopy_Enumeration', desc: 'Remote VSC targeting' },
  { name: 'WinRM_Remote_Execution', desc: 'wsmprovhost + encoded cmd' },
]

const auditLog = [
  { time: '22:08:01', rc: 0, cmd: 'sha256sum /evidence/base-file-memory.img', dur: '16.3s' },
  { time: '22:08:18', rc: 0, cmd: 'vol -f /evidence/base-file-memory.img windows.psscan', dur: '14.9s' },
  { time: '22:08:33', rc: 0, cmd: 'vol -f /evidence/base-file-memory.img windows.netscan', dur: '14.4s' },
  { time: '22:08:48', rc: 0, cmd: 'vol -f /evidence/base-file-memory.img windows.malfind', dur: '0.5s' },
  { time: '22:09:02', rc: 0, cmd: 'vol -f /evidence/base-file-memory.img windows.modscan', dur: '8.6s' },
  { time: '22:09:11', rc: 0, cmd: "strings -a ... | grep -iF 'squirreldirectory'", dur: '42.1s' },
  { time: '22:09:54', rc: 0, cmd: "strings -a -el ... | grep -iF 'EncodedCommand'", dur: '58.3s' },
  { time: '22:10:52', rc: 0, cmd: "strings -a -el ... | grep -iF 'powershell -nop'", dur: '51.2s' },
  { time: '22:11:44', rc: 0, cmd: "strings -a ... | grep -iF '/password:'", dur: '44.8s' },
  { time: '22:12:29', rc: 0, cmd: "strings -a -el ... | grep -iF 'wmic /node:'", dur: '53.6s' },
  { time: '22:13:23', rc: 0, cmd: "strings -a -el ... | grep -iF 'EventID'", dur: '62.4s' },
  { time: '22:14:26', rc: 0, cmd: "strings -a -el ... | grep -iF 'Invoke-UserHunter'", dur: '48.9s' },
  { time: '22:15:15', rc: 0, cmd: 'yara /tmp/case_srl2018.yar /evidence/base-file-memory.img', dur: '13.1s' },
  { time: '22:15:41', rc: 1, cmd: 'vol -f ... windows.pslist', dur: '1.2s', error: true },
  { time: '22:15:42', rc: -1, cmd: 'SELF-CORRECT: pslist empty → switching to psscan (pool scanning)', dur: '—', selfCorrect: true },
  { time: '22:15:43', rc: 0, cmd: 'vol -f /evidence/base-file-memory.img windows.psscan', dur: '14.8s' },
]

const iocTypeColors: Record<string, string> = {
  DOMAIN: 'bg-red-500/10 text-red-400 border-red-500/20',
  'IP:PORT': 'bg-amber-500/10 text-amber-400 border-amber-500/20',
  IP: 'bg-amber-500/10 text-amber-400 border-amber-500/20',
  ACCOUNT: 'bg-purple-500/10 text-purple-400 border-purple-500/20',
  PROCESS: 'bg-cyan-500/10 text-cyan-400 border-cyan-500/20',
  SHA256: 'bg-emerald-500/10 text-emerald-400 border-emerald-500/20',
  HOSTNAME: 'bg-red-500/10 text-red-400 border-red-500/20',
}

export function ReportDashboard() {
  const [searchParams, setSearchParams] = useSearchParams()
  const activeTab = searchParams.get('tab') || 'overview'

  return (
    <div className="h-[calc(100vh-48px)] overflow-y-auto overflow-x-hidden">
      <div className="p-6 space-y-6">
        {/* Stats */}
        <div className="grid grid-cols-3 gap-3">
          {stats.map(s => (
            <Card key={s.label}>
              <CardContent className="flex items-center gap-3 p-4">
                <div className="font-mono text-3xl font-bold text-foreground">{s.value}</div>
                <div className="text-[10px] font-semibold uppercase tracking-widest text-muted-foreground leading-tight">{s.label}</div>
              </CardContent>
            </Card>
          ))}
        </div>

        <Tabs value={activeTab} onValueChange={(v) => setSearchParams({ tab: v })}>
          <TabsList className="bg-secondary/50 border border-border">
            <TabsTrigger value="overview">Overview</TabsTrigger>
            <TabsTrigger value="timeline">Timeline</TabsTrigger>
            <TabsTrigger value="findings">Findings</TabsTrigger>
            <TabsTrigger value="iocs">IOCs</TabsTrigger>
            <TabsTrigger value="mitre">MITRE</TabsTrigger>
            <TabsTrigger value="network">Network</TabsTrigger>
            <TabsTrigger value="proctree">Processes</TabsTrigger>
            <TabsTrigger value="yara">YARA</TabsTrigger>
            <TabsTrigger value="audit">Audit Log</TabsTrigger>
          </TabsList>

          {/* Overview */}
          <TabsContent value="overview" className="space-y-4 mt-4">
            <Card>
              <CardHeader><CardTitle className="text-xs font-semibold uppercase tracking-widest text-muted-foreground flex items-center gap-2"><Search className="h-3.5 w-3.5" />Executive Summary</CardTitle></CardHeader>
              <CardContent className="text-sm leading-relaxed">
                Analysis of a 2GB Windows Server 2012 R2 memory dump from <span className="text-cyan-400 font-medium">base-file.shieldbase.lan</span> (172.16.4.5) reveals a <span className="font-semibold text-red-400">multi-stage Metasploit intrusion</span> with extensive lateral movement across the shieldbase.lan Active Directory domain. The attacker compromised the <span className="text-amber-400 font-medium">spsql</span> service account via WMI, deployed PowerView for domain reconnaissance, pushed PowerShell stagers to <span className="text-red-400 font-medium">7+ hosts</span> including the Domain Controller and mail server, and deleted evidence. C2 communications to <span className="text-red-400 font-medium">squirreldirectory.com</span> and <span className="text-red-400 font-medium">172.16.4.10:8080</span> were active at the time of memory capture.
              </CardContent>
            </Card>
            <Card>
              <CardHeader><CardTitle className="text-xs font-semibold uppercase tracking-widest text-muted-foreground flex items-center gap-2"><Shield className="h-3.5 w-3.5" />Attack Chain</CardTitle></CardHeader>
              <CardContent>
                <div className="flex items-center gap-2 flex-wrap font-mono text-xs">
                  {[
                    { label: 'WMI Execution', color: 'bg-emerald-500/10 text-emerald-400 border-emerald-500/30' },
                    { label: 'PowerShell Stager', color: 'bg-amber-500/10 text-amber-400 border-amber-500/30' },
                    { label: 'Meterpreter C2', color: 'bg-red-500/10 text-red-400 border-red-500/30' },
                    { label: 'PowerView Recon', color: 'bg-red-500/10 text-red-400 border-red-500/30' },
                    { label: 'Lateral Movement (7+)', color: 'bg-red-500/10 text-red-400 border-red-500/30' },
                    { label: 'Data Destruction', color: 'bg-purple-500/10 text-purple-400 border-purple-500/30' },
                  ].map((step, i) => (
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
              {timeline.map((phase, i) => (
                <div key={i} className="relative">
                  <div className={`absolute -left-6 top-5 h-3 w-3 rounded-full border-2 bg-background ${phase.critical ? 'border-red-500' : phase.techs[0] === 'IR RESPONSE' ? 'border-emerald-500' : 'border-primary'}`} />
                  <Card className={phase.critical ? 'border-red-500/20' : ''}>
                    <CardContent className="p-4">
                      <div className="font-mono text-xs text-muted-foreground mb-1">{phase.date}</div>
                      <div className="font-semibold text-foreground mb-2">{phase.title}</div>
                      <div className="text-sm text-muted-foreground leading-relaxed mb-3">{phase.detail}</div>
                      <div className="flex gap-1.5 flex-wrap">
                        {phase.techs.map(t => (
                          <Badge key={t} variant="outline" className={t === 'IR RESPONSE' ? 'text-emerald-400 border-emerald-500/30 bg-emerald-500/5' : 'text-red-400 border-red-500/30 bg-red-500/5'}>
                            {t}
                          </Badge>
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
            {findings.map((f, i) => (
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
                    {iocs.map((ioc, i) => (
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
              {mitreTechniques.map(tech => (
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

          {/* Network Map */}
          <TabsContent value="network" className="mt-4">
            <Card>
              <CardHeader>
                <CardTitle className="text-xs font-semibold uppercase tracking-widest text-muted-foreground">Network Map — Lateral Movement Topology</CardTitle>
              </CardHeader>
              <CardContent>
                <div className="relative h-[500px] rounded-lg border border-border bg-card/50 overflow-hidden">
                  <svg className="absolute inset-0 w-full h-full">
                    {/* Lines from base-file to targets */}
                    {[
                      { x2: 150, y2: 60, cls: 'stroke-red-500/40' },
                      { x2: 80, y2: 160, cls: 'stroke-amber-500/40' },
                      { x2: 700, y2: 60, cls: 'stroke-amber-500/30' },
                      { x2: 750, y2: 160, cls: 'stroke-amber-500/30' },
                      { x2: 700, y2: 280, cls: 'stroke-amber-500/30' },
                      { x2: 600, y2: 380, cls: 'stroke-amber-500/30' },
                      { x2: 300, y2: 400, cls: 'stroke-amber-500/30' },
                      { x2: 200, y2: 350, cls: 'stroke-amber-500/30' },
                      { x2: 750, y2: 380, cls: 'stroke-amber-500/30' },
                      { x2: 420, y2: 60, cls: 'stroke-emerald-500/30' },
                    ].map((line, i) => (
                      <line key={i} x1="420" y1="220" x2={line.x2} y2={line.y2} className={line.cls} strokeWidth="1.5" strokeDasharray={line.cls.includes('emerald') ? '4 3' : 'none'} />
                    ))}
                  </svg>
                  {/* Nodes */}
                  {[
                    { x: 420, y: 220, name: 'base-file', ip: '172.16.4.5', cls: 'border-red-500 bg-red-500/10 shadow-red-500/20 shadow-lg', textCls: 'text-red-400' },
                    { x: 150, y: 60, name: 'C2 SERVER', ip: '172.16.4.10:8080', cls: 'border-amber-500 bg-amber-500/10', textCls: 'text-amber-400' },
                    { x: 80, y: 160, name: 'squirreldirectory.com', ip: 'External C2', cls: 'border-amber-500 bg-amber-500/10', textCls: 'text-amber-400' },
                    { x: 700, y: 60, name: 'BASE-DC', ip: 'Domain Controller', cls: 'border-border bg-card', textCls: 'text-foreground' },
                    { x: 750, y: 160, name: 'BASE-mail', ip: 'Mail Server', cls: 'border-border bg-card', textCls: 'text-foreground' },
                    { x: 700, y: 280, name: 'BASE-RD-05', ip: 'RD Server', cls: 'border-border bg-card', textCls: 'text-foreground' },
                    { x: 600, y: 380, name: 'base-wkstn-01', ip: 'Workstation', cls: 'border-border bg-card', textCls: 'text-foreground' },
                    { x: 750, y: 380, name: 'dmz-ftp', ip: 'DMZ FTP', cls: 'border-border bg-card', textCls: 'text-foreground' },
                    { x: 300, y: 400, name: '172.16.4.6', ip: 'Unknown Host', cls: 'border-border bg-card', textCls: 'text-muted-foreground' },
                    { x: 200, y: 350, name: '172.16.7.15', ip: 'Unknown Host', cls: 'border-border bg-card', textCls: 'text-muted-foreground' },
                    { x: 420, y: 60, name: 'BASE-HUNT', ip: '172.16.5.25 (IR)', cls: 'border-emerald-500 bg-emerald-500/10', textCls: 'text-emerald-400' },
                  ].map((node) => (
                    <div key={node.name} className="absolute text-center" style={{ left: node.x - 50, top: node.y - 18 }}>
                      <div className={`mx-auto mb-1 h-3 w-3 rounded-full border-2 ${node.cls}`} />
                      <div className={`text-[11px] font-semibold whitespace-nowrap ${node.textCls}`}>{node.name}</div>
                      <div className="text-[9px] text-muted-foreground font-mono whitespace-nowrap">{node.ip}</div>
                    </div>
                  ))}
                </div>
                <div className="flex gap-6 mt-4 text-xs text-muted-foreground">
                  <span className="flex items-center gap-2"><span className="h-2 w-2 rounded-full bg-red-500" /> Compromised</span>
                  <span className="flex items-center gap-2"><span className="h-2 w-2 rounded-full bg-amber-500" /> C2 Infrastructure</span>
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
                <CardTitle className="text-xs font-semibold uppercase tracking-widest text-muted-foreground">Attack Process Chain</CardTitle>
              </CardHeader>
              <CardContent>
                <div className="space-y-0">
                  {/* System */}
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
              </CardContent>
            </Card>
          </TabsContent>

          {/* YARA */}
          <TabsContent value="yara" className="mt-4">
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
              {yaraRules.map(rule => (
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
                    {auditLog.map((entry, i) => (
                      <TableRow key={i} className={entry.selfCorrect ? 'bg-amber-500/5 border-l-2 border-l-amber-500' : entry.error ? 'bg-red-500/5' : ''}>
                        <TableCell className="font-mono text-xs text-muted-foreground">{entry.time}</TableCell>
                        <TableCell className={`font-mono text-xs font-bold ${entry.selfCorrect ? 'text-amber-400' : entry.error ? 'text-red-400' : 'text-emerald-400'}`}>
                          {entry.selfCorrect ? 'SC' : entry.rc}
                        </TableCell>
                        <TableCell className={`font-mono text-xs ${entry.selfCorrect ? 'text-amber-400' : 'text-muted-foreground'}`}>
                          {entry.cmd}
                        </TableCell>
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
        {depth > 0 && <span className="text-border">└─</span>}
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
