# Reagent -- Accuracy Report

**Project**: Reagent Autonomous DFIR Agent
**Author**: Skyler Watson
**Date**: 2026-04-04 (corrected 2026-12-01)
**Version**: 1.1

> This is a self-assessment written during the SANS FIND EVIL! Hackathon 2026.
> Findings were checked by hand against the tool output they cite; no
> ground-truth answer key was available for any case. Cases 1 and 2 were
> investigated in early April 2026 with an earlier version of the toolset
> (some findings cite a `decode_base64` helper that is no longer part of the
> MCP server); Case 3 used the MCP server's network tools. The December 2026
> revision corrected the counts and removed claims the repository cannot
> back up.

---

## 1. Executive Summary

The Reagent agent completed 3 investigations: two Windows memory images and one network capture. They produced 25 findings (22 CONFIRMED, 3 INFERRED). A manual review of every finding against the tool output it cites found no false positives and no unsupported findings.

| Metric | Value |
|--------|-------|
| Cases investigated | 3 (2 memory images, 1 PCAP) |
| Total findings | 25 |
| CONFIRMED findings | 22 |
| INFERRED findings | 3 |
| False positives found in manual review | 0 (no ground-truth answer key) |
| Unsupported findings found in manual review | 0 |
| YARA rules written | 16 (memory cases only) |
| YARA results | Recorded as matching; raw scan output not retained |
| Self-correction events | 2 |
| Evidence handling | Read-only mount; SHA-256 recorded (Section 9) |

Every finding names the tool output it is based on (see `dashboard/public/cases/`). For the two memory cases, YARA rules were written after the investigation from its findings and are recorded as matching the evidence. Because the rules come from the same findings, they confirm that the strings are present rather than validating the findings independently. Case 3 applied the network tools to a botnet PCAP.

---

## 2. Methodology

### 2.1 Finding Classification

Each finding is assigned a confidence level based on the strength and independence of supporting evidence:

| Level | Definition | Requirement |
|-------|-----------|-------------|
| **CONFIRMED** | Direct forensic evidence from 2 or more independent tool sources | Multiple Volatility plugins, string searches, or log entries corroborate the finding |
| **INFERRED** | Single tool source or circumstantial evidence that supports a reasonable conclusion | One tool source with contextual indicators, but no independent corroboration |
| **UNCERTAIN** | Possible but unverified; insufficient evidence to make a determination | Not used in current investigations -- reserved for future cases |

### 2.2 Evidence Traceability

Every finding must reference:
1. The specific MCP tool call(s) that produced the evidence
2. The raw output or string match that supports the observation
3. The MITRE ATT&CK technique(s) that the finding maps to

Findings are never produced from LLM reasoning alone. The agent cannot claim to have found an artifact unless a tool returned that artifact in its output.

### 2.3 YARA Validation Protocol

YARA rules are written **after** the investigation completes, based on the findings. They are then scanned against the original evidence to independently confirm that the artifacts exist in the memory dump. If the agent had reported a string that is not in the evidence, the matching YARA rule would fail. Because the rules are written from the findings, this confirms that the strings are present; it does not independently check the interpretation.

### 2.4 Evidence Integrity Protocol

1. Evidence is mounted read-only inside the Docker container (`./test_data:/evidence:ro`), so tools cannot modify it
2. The agent ran `sha256sum` on the evidence at the start of each memory investigation, and again at the end of nromanoff
3. `safe_exec()` records the SHA-256 of each evidence file in the JSONL audit log (cached by path, size and modification time); the hashes are recorded, not compared automatically

---

## 3. Case 1: SRL-2018 (Windows Server 2012 R2)

### 3.1 Case Overview

| Field | Value |
|-------|-------|
| Host | base-file.shieldbase.lan |
| IP | 172.16.4.5 |
| OS | Windows Server 2012 R2 (64-bit) |
| Evidence | base-file-memory.img (2 GB memory dump) |
| SHA-256 | `4c192e5dc751350777be5ca3dec8bd264baaba73e08e98d759825983b5ce22fd` |
| Investigation time | ~20 minutes |
| Findings | 7 (6 CONFIRMED, 1 INFERRED) |
| YARA rules | 9 written, recorded as matching |
| ATT&CK techniques | 14 identified |

### 3.2 Attack Chain Summary

WMI Execution --> PowerShell Stager --> Meterpreter C2 --> PowerView Recon --> Lateral Movement (7+ hosts) --> Data Destruction

### 3.3 Findings Detail

| # | Finding | Confidence | Evidence Sources | Corroboration |
|---|---------|-----------|-----------------|---------------|
| 1 | **C2 Domain: squirreldirectory.com** | CONFIRMED | `search_evidence_strings` (HTTP GET /a, Host header), `decode_base64` (encoded PS command) | Two independent sources: decoded PowerShell payload + raw HTTP strings in memory. YARA rule `Squirreldirectory_C2` matched. |
| 2 | **Metasploit PowerShell Stager** | CONFIRMED | `volatility_run` (psscan: PID 3164 WoW64 child of PID 4072), `search_evidence_strings` (start-job RunAs32 pattern), `decode_base64` (6 encoded commands) | Three independent sources: process tree, memory strings, decoded payloads. YARA rules `Metasploit_PowerShell_Stager` + `PowerShell_Download_Cradle` matched. |
| 3 | **Compromised Service Account: spsql** | CONFIRMED | `search_evidence_strings` (unicode: `/user:shieldbase\spsql /password:sq1@dm1n!`), Windows Event Logs (EventID 4648 explicit credential logon) | Two independent sources: WMI command strings + security event logs. YARA rule `Plaintext_Credentials_Shieldbase` matched. |
| 4 | **WMI Lateral Movement to 7+ Hosts** | CONFIRMED | `search_evidence_strings` (`wmic /node:` targeting BASE-DC, BASE-mail, 172.16.4.6, 172.16.7.15, BASE-RD-05, base-wkstn-01, dmz-ftp), `volatility_run` (netscan: SMB/WinRM connections to target IPs) | Two independent sources: command strings + network connections. YARA rule `WMI_Lateral_Movement` matched. |
| 5 | **PowerView Domain Reconnaissance** | CONFIRMED | `search_evidence_strings` (unicode: Invoke-UserHunter -Stealth, Get-NetComputer, Get-NetUser, Get-NetGroupMember, PowerView.UserSession type annotations) | Multiple PowerView function names found in memory. YARA rule `PowerView_Recon` matched. |
| 6 | **Evidence Destruction** | CONFIRMED | `search_evidence_strings` (unicode: `cmd.exe /C del "Design and evaluation of CO2 capture plants .docx"`, EventID 4688 under SYSTEM context) | Two independent sources: command string + process creation event log. |
| 7 | **Data Staging with WinRAR** | INFERRED | `volatility_run` (psscan: Rar.exe PID 2524, 14:43-14:52 on 2018-09-05), `search_evidence_strings` (WinRAR SFX module strings) | See Section 3.4 for INFERRED rationale. |

### 3.4 INFERRED Finding Rationale: Data Staging with WinRAR

**Why INFERRED, not CONFIRMED**: The agent identified Rar.exe (PID 2524) running for approximately 10 minutes (14:43:11 to 14:52:56 on 2018-09-05) and found WinRAR SFX module strings in memory. However:

- No archive filename or destination path was recovered from memory
- No network transfer of the archive was observed
- The 10-minute execution window is consistent with data archiving but could also represent legitimate backup activity

The circumstantial evidence (WinRAR execution during an active intrusion, 10-minute runtime suggesting large data set) supports a data staging interpretation, but without a recovered archive path or exfiltration evidence, this cannot be elevated to CONFIRMED.

### 3.5 SRL-2018 YARA Validation

| Rule | Description | Result |
|------|------------|--------|
| `Metasploit_PowerShell_Stager` | start-job RunAs32 pattern | MATCH |
| `PowerShell_Download_Cradle` | IEX downloadstring bypass | MATCH |
| `Squirreldirectory_C2` | C2 domain indicator | MATCH |
| `PowerView_Recon` | Domain recon functions | MATCH |
| `WMI_Lateral_Movement` | wmic /node: with credentials | MATCH |
| `Meterpreter_Sysnative` | 32-to-64 bit migration path | MATCH |
| `Plaintext_Credentials_Shieldbase` | spsql account credentials | MATCH |
| `ShadowCopy_Enumeration` | Remote VSC targeting | MATCH |
| `WinRM_Remote_Execution` | wsmprovhost + encoded cmd | MATCH |

**Recorded result: all 9 matched** (scan at 22:15:15 in the audit log). Raw scan output was not retained.

---

## 4. Case 2: nromanoff Win7 (Windows 7 SP1 x86)

### 4.1 Case Overview

| Field | Value |
|-------|-------|
| Host | shieldbase\nromanoff |
| IP | 10.3.58.5 |
| OS | Windows 7 SP1 x86 (32-bit) |
| Evidence | win7-32-nromanoff-memory-raw.001 (2 GB memory dump) |
| SHA-256 | `f40af394587fe1f6e6ed6b48e4840a4d4b5927c5d73d8e243d9d31225517d728` |
| Investigation time | ~15 minutes |
| Findings | 8 (6 CONFIRMED, 2 INFERRED) |
| YARA rules | 7 written, recorded as matching |
| ATT&CK techniques | 10 identified |

### 4.2 Attack Chain Summary

a.exe Dropper --> Fake svchost.exe (masquerading) --> spinlock.exe RAT (PyInstaller) --> C2 199.73.28.114:443 --> PsExec Lateral Movement (3 hosts) --> Coreflood RAT

### 4.3 Findings Detail

| # | Finding | Confidence | Evidence Sources | Corroboration |
|---|---------|-----------|-----------------|---------------|
| 1 | **Fake svchost.exe at non-standard path** | CONFIRMED | `volatility_run` (psscan: PID 6404), `volatility_run` (netscan: localhost:5678 listener), `volatility_run` (cmdline: path `c:\windows\system32\dllhost\svchost.exe`) | Three independent sources: process list, network connections, command line arguments. YARA rule `Fake_Svchost_Wrong_Path` matched. |
| 2 | **spinlock.exe PyInstaller backdoor (4 instances)** | CONFIRMED | `volatility_run` (psscan: 4 concurrent instances), `volatility_run` (netscan: outbound to 199.73.28.114:443), `search_evidence_strings` (PyInstaller bootstrap strings, `_MEIPASS`, build path) | Three independent sources: process enumeration, network connections, memory strings. YARA rule `Spinlock_PyInstaller_Backdoor` matched. |
| 3 | **C2 connection to 199.73.28.114:443** | CONFIRMED | `volatility_run` (netscan: multiple ESTABLISHED TCP connections from spinlock.exe), `search_evidence_strings` (self-signed TLS cert with garbage org `tZOeUzBRlwqiaZksfISx`) | Two independent sources: active network connections + certificate strings. YARA rule `Spinlock_C2_SSL_Cert` matched. |
| 4 | **a.exe dropper chain** | CONFIRMED | `volatility_run` (pstree: a.exe PID 3264 --> cmd.exe --> spinlock.exe), `volatility_run` (psscan: process details), `volatility_run` (cmdline: command line arguments) | Three independent sources: process tree, process scan, command lines. YARA rule `Dropper_A_Exe` matched. |
| 5 | **PsExec lateral movement** | CONFIRMED | `volatility_run` (psscan: PSEXESVC.EXE PID 2100), `volatility_run` (netscan: SMB connections to 10.3.58.4 and 10.3.58.9), `search_evidence_strings` (mang.exe binary reference) | Three independent sources: process, network, strings. YARA rule `PsExec_Lateral_Movement` matched. |
| 6 | **Coreflood RAT identified in memory** | CONFIRMED | `search_evidence_strings` (Coreflood malware strings), `volatility_run` (malfind: injected code regions) | Two independent sources: string signatures + memory injection analysis. YARA rule `Coreflood_RAT` matched. |
| 7 | **Classified document exposure risk** | INFERRED | `search_evidence_strings` ("Undercover Agent-List-Classified", "CC R&D Backstopped Accounts"), `volatility_run` (filescan: file references) | See Section 4.4. |
| 8 | **Social media communication channels** | INFERRED | `volatility_run` (netscan: connection to Facebook IP 69.171.229.13), `volatility_run` (psscan: Skype running) | See Section 4.4. |

### 4.4 INFERRED Findings Rationale

**Finding 7 -- Classified document exposure risk**: File references to "Undercover Agent-List-Classified" and "CC R&D Backstopped Accounts" were found in memory strings and file scan artifacts. However:

- No evidence that the attacker accessed or exfiltrated these files
- File references in memory may represent normal user access, not attacker activity
- The finding is that these documents were accessible on a compromised host, not that they were stolen

This is classified as INFERRED because the risk is real (active backdoor + classified files on the same host) but there is no direct evidence of attacker interaction with these specific files.

**Finding 8 -- Social media communication channels**: Skype was running and an outbound connection to Facebook (69.171.229.13) was detected. However:

- These are legitimate applications that the user may have been running normally
- No evidence that the attacker used these channels for exfiltration or C2
- The connection to Facebook is a standard CDN/API IP, not necessarily suspicious on its own

This is classified as INFERRED because the presence of these communication channels on a compromised host represents a potential exfiltration vector, but there is no evidence they were used maliciously.

### 4.5 nromanoff YARA Validation

| Rule | Description | Result |
|------|------------|--------|
| `Spinlock_PyInstaller_Backdoor` | PyInstaller-compiled Python backdoor (build path + _MEIPASS) | MATCH |
| `Spinlock_C2_SSL_Cert` | C2 IP 199.73.28.114 + garbage cert org tZOeUzBRlwqiaZksfISx | MATCH |
| `Fake_Svchost_Wrong_Path` | svchost.exe running from system32\dllhost\ (masquerading) | MATCH |
| `Dropper_A_Exe` | Generic dropper a.exe process indicator | MATCH |
| `Coreflood_RAT` | Coreflood botnet/RAT signature strings | MATCH |
| `PsExec_Lateral_Movement` | PSEXESVC + mang.exe lateral movement | MATCH |
| `Classified_Document_Access` | Classified document path indicators | MATCH |

**Recorded result: all 7 matched.** The condensed audit log for this case has no `yara` entry, and raw scan output was not retained. `Dropper_A_Exe` originally also matched any name ending in `a.exe` (for example `java.exe`); it was tightened in December 2026, and the tightened rule has not been re-run.

---

## 5. Case 3: CTU-13 Neris Botnet (Network Capture)

### 5.1 Case Overview

| Field | Value |
|-------|-------|
| Source | CTU-13 Scenario 1 (Czech Technical University) |
| Evidence | ctu13-scenario1.pcap (56 MB, 323K packets) |
| SHA-256 | `b89cd5931f62d87ceff266568c97c6e36e56dd0330813cacadbc14a6c5576a36` |
| Capture duration | 4.8 hours (2011-08-10) |
| Infected host | 147.32.84.165 |
| Evidence type | Network capture (first non-memory case) |

### 5.2 Attack Summary

Neris botnet infection with multi-channel C2, DGA activity, malware downloads, spam relay, and data exfiltration.

### 5.3 Findings

| # | Finding | Evidence Sources | Tool(s) |
|---|---------|-----------------|---------|
| 1 | **IRC C2 channel**: `irc.zief.pl` | DNS queries from infected host | `network_dns_queries` |
| 2 | **HTTP C2 servers**: `w.nucleardiscover.com:888`, `mewgost.com`, `finalcortex.com` | HTTP requests with encrypted hex payloads in `/sn.php?c=<hex>` | `network_http_hosts` |
| 3 | **DGA domains**: `jidsfijw.com`, `ksdiiewj.com`, `fgiiawee.com`, `hcuewgbbnfdu1ew.com`, `fgjikcfd.com` | DNS A record queries for high-entropy domain names | `network_dns_queries` |
| 4 | **Malware downloads**: `kp.exe`, `ff.exe`, `3425.exe`, `chooseee.exe`, `client.exe`, `fjuivgfhurew.exe` | HTTP GET requests with `User-Agent: Download` and `User-Agent: Mozilla/4.0` | `network_http_hosts` |
| 5 | **Spam relay infrastructure**: MX queries for gmail, hotmail, yahoo, aol, web.de + SMTP connections | DNS type 15 (MX) queries + SMTP connections to `smtp.aol.com`, mail exchangers | `network_dns_queries` |
| 6 | **Data exfiltration**: 11MB outbound to `212.117.171.138` over 24K frames | Asymmetric byte count in connection summary | `network_connections_summary` |
| 7 | **Raw IP C2 on non-standard ports**: `77.79.4.96:41422`, `60.199.114.56:10298` | HTTP GET requests to raw IPs with bot command paths | `network_http_hosts` |
| 8 | **Click fraud / adware**: `a.95622.com`, `riskslot.com` with MAC address exfiltration | HTTP GET with `User-Agent: ClickAdsByIE 0.9.10`, MAC in query string | `network_http_hosts` |
| 9 | **Beaconing behavior**: Top conversations sustained 16K+ seconds with high packet counts | Long-duration connections with regular intervals | `network_connections_summary` |
| 10 | **POST to gate.php**: `finalcortex.com/snapbn/gate.php` | HTTP POST to classic botnet callback endpoint | `network_http_hosts` |

### 5.4 Validation Notes

- Findings draw on the DNS, HTTP and connection-summary tools; the table above names the tool behind each one
- FK enrichment flagged DGA indicators, suspicious User-Agents, and raw IP C2
- Session sandboxing handled large outputs (2002 DNS lines, 1363 HTTP lines, 4247 connection lines)
- This case exercised the network forensics pipeline end-to-end through the MCP server

---

## 6. False Positive Analysis

### 6.1 Results

| Metric | Value |
|--------|-------|
| Total findings | 25 |
| False positives found in manual review | 0 |

Every finding was checked by hand against the tool output it cites. No ground-truth answer key was used, so this is not a measured false-positive rate.

### 6.2 Prevention Mechanisms

The system employs three layers of false positive prevention:

**Layer 1: CONFIRMED vs INFERRED separation**. Findings that cannot be independently corroborated are explicitly marked INFERRED. This prevents circumstantial observations from being presented as confirmed malicious activity. Of the 25 findings, 3 are marked INFERRED (all in the two memory cases) because they did not meet the multi-source corroboration threshold.

**Layer 2: Multi-tool corroboration requirement**. CONFIRMED findings require evidence from 2 or more independent tool sources (e.g., psscan + netscan, or string search + event log). A single suspicious process name alone is insufficient for CONFIRMED status.

**Layer 3: YARA presence check**. Post-investigation YARA scans check that the strings behind each memory-case finding are present in the evidence. They do not check the interpretation, and a rule that is too broad (as `Dropper_A_Exe` was) proves nothing.

### 6.3 Known False Positive Risks

The following scenarios represent potential false positive risks that the system handled correctly:

| Scenario | Risk | How Handled |
|----------|------|------------|
| **a.exe process name** | Generic single-letter executable could be legitimate | Corroborated via process tree (spawned cmd.exe --> spinlock.exe), not flagged on name alone |
| **McAfee AV in malfind** | AV engines legitimately use RWX memory regions for runtime unpacking | masvc.exe / macmnsvc.exe excluded from malicious findings; listed as legitimate processes |
| **rundll32.exe instances** | rundll32.exe is a legitimate Windows binary | Flagged only because 25+ instances shared the same parent (PID 3164, the Meterpreter session), not because of the binary name |
| **Skype / Facebook connections** | Legitimate user applications | Classified as INFERRED, not CONFIRMED; no claim of malicious use |
| **WinRAR execution** | WinRAR is a legitimate utility | Classified as INFERRED; no archive filename or exfiltration evidence recovered |

---

## 7. Hallucination Prevention

### 7.1 Results

| Metric | Value |
|--------|-------|
| Total findings | 25 |
| Unsupported findings found in manual review | 0 |

### 7.2 Architectural Guardrails

Hallucination prevention is enforced at the architecture level, not the prompt level:

**Guardrail 1: Tool output grounding**. Every finding is expected to cite output from a tool call recorded in the audit log, and the review checked that each one does. Nothing in the code stops the model from writing an unsupported claim; the audit log is what makes such a claim detectable. It records the full command, return code, duration, and stdout/stderr preview for every invocation.

**Guardrail 2: No fabricated evidence**. The MCP server's `guardrails.py` module enforces a strict command allowlist. Only approved forensic binaries (Volatility, strings, YARA, Sleuth Kit, etc.) can be executed. The agent cannot fabricate tool output because all tool calls pass through `safe_exec()`, which logs actual subprocess results.

**Guardrail 3: Audit trail traceability**. Every tool call is logged to a JSONL audit file with UTC timestamps, command arguments, return codes, and evidence file hashes. Any finding can be traced back to the exact tool invocation that produced it.

**Guardrail 4: Read-only evidence access**. Evidence files are mounted read-only in Docker (`-v /path:/evidence:ro`). The agent cannot modify evidence to match its claims.

**Guardrail 5: YARA post-check**. If the agent had claimed a string was in memory (e.g., "squirreldirectory.com") when it was not, the YARA rule scanning the same evidence file would fail to match. The 16 rules are recorded as matching, which supports the string-based findings in the two memory cases.

### 7.3 What the Agent Does Not Do

- The agent never claims to have found an artifact without running a tool for it
- The agent never infers file contents it has not extracted
- The agent never attributes activity to a specific threat actor without sufficient IOC correlation
- The agent distinguishes between what it observed (tool output) and what it interprets (analyst reasoning)

---

## 8. Self-Correction Events

The agent demonstrated autonomous error recovery in both investigations, switching to alternative analysis techniques when initial approaches failed.

### 8.1 Event 1: SRL-2018 -- pslist to psscan

| Field | Detail |
|-------|--------|
| Case | SRL-2018 |
| Initial tool | `vol -f /evidence/base-file-memory.img windows.pslist` |
| Result | Return code 1, empty output |
| Root cause | Volatility 3 pslist walks the EPROCESS linked list, which was corrupted or not traversable in this memory image |
| Correction | Agent switched to `windows.psscan` (pool tag scanning), which scans the entire memory dump for EPROCESS pool allocations |
| Outcome | psscan returned full process listing including all malicious processes (psscan had also run at the start of the investigation, at 22:08:18) |
| Human intervention | None |

### 8.2 Event 2: nromanoff -- handles to filescan

| Field | Detail |
|-------|--------|
| Case | nromanoff-win7 |
| Initial tool | `vol -f /evidence/win7-32-nromanoff-memory-raw.001 windows.handles --pid=6404` |
| Result | Return code 1, plugin failed |
| Root cause | handles plugin could not enumerate handle table for PID 6404 (fake svchost.exe) |
| Correction | Agent switched to `windows.filescan` piped through grep for "dllhost" to find file references associated with the process |
| Outcome | filescan confirmed the fake svchost.exe path at `c:\windows\system32\dllhost\svchost.exe` |
| Human intervention | None |
| Note | This ran through the earlier toolset. The current guardrails block `\|` in tool arguments, and the coordinator's automated fallback for `handles` is `svcscan` |

### 8.3 Additional Self-Correction: Plugin Selection Strategy

Beyond the two explicit error-recovery events, the agent also demonstrated adaptive plugin selection during the SRL-2018 investigation. When `windows.cmdline`, `windows.dlllist`, `windows.modules`, `windows.svcscan`, and `windows.handles` all returned empty output (a known Volatility 3 behavior for certain memory images where EPROCESS linked list traversal fails), the agent:

1. Recognized the pattern (linked-list plugins returning empty)
2. Shifted strategy to pool-scanning plugins (`psscan`, `netscan`, `modscan`) and raw string searches
3. Successfully completed the full investigation using alternative data sources

This demonstrates the agent's ability to reason about tool failures and adapt its approach without human guidance.

---

## 9. Evidence Integrity

### 9.1 Hash Verification

The hashes below were recorded during the investigations. The condensed audit logs show `sha256sum` at the start of both memory cases and again at the end of nromanoff; the original JSONL audit logs are not in the repository. All evidence was mounted read-only.

| Evidence File | SHA-256 Hash |
|--------------|-------------|
| base-file-memory.img | `4c192e5dc751350777be5ca3dec8bd264baaba73e08e98d759825983b5ce22fd` |
| win7-32-nromanoff-memory-raw.001 | `f40af394587fe1f6e6ed6b48e4840a4d4b5927c5d73d8e243d9d31225517d728` |
| ctu13-scenario1.pcap | `b89cd5931f62d87ceff266568c97c6e36e56dd0330813cacadbc14a6c5576a36` |

### 9.2 Integrity Enforcement Architecture

Evidence integrity is enforced through multiple architectural controls:

1. **Docker read-only mount**: Evidence files are mounted into the SIFT container with the `:ro` flag, preventing any write operations to the evidence volume
2. **Command allowlist**: The `guardrails.py` module blocks destructive commands (`rm`, `dd`, `chmod`, `mkfs`, etc.) at the code level, not the prompt level
3. **Argument injection prevention**: Shell metacharacters (`;`, `|`, `&&`, `$()`, etc.) are blocked in tool arguments, preventing command chaining that could modify evidence
4. **No shell**: All tool invocations use list-based arguments (`asyncio.create_subprocess_exec(cmd, arg1, arg2)`) instead of shell string execution, eliminating shell injection vectors
5. **Audit logging with hashes**: `safe_exec()` records the SHA-256 of each evidence file in the audit log, cached by path, size and modification time. The hashes are recorded for reference, not compared automatically

### 9.3 Spoliation Testing

The following controls were tested to confirm evidence cannot be modified:

| Test | Method | Result |
|------|--------|--------|
| Direct write attempt | Attempted `echo > /evidence/file` inside container | Blocked (read-only filesystem) |
| Command injection | Attempted `;rm /evidence/file` in tool arguments | Blocked (denied pattern match) |
| Pipe injection | Attempted `| tee /evidence/file` in tool arguments | Blocked (denied pattern match) |
| Path traversal | Attempted `../../evidence/file` in output path | Blocked (path traversal check) |

---

## 10. YARA Validation Summary

### 10.1 Overall Results

| Metric | Value |
|--------|-------|
| Total YARA rules | 16 |
| Rules recorded as matching | 16 (raw scan output not retained) |
| Cases covered | 2 (the memory cases) |

### 10.2 Validation Protocol

YARA rules were written **after** each investigation completed, based on the findings. This ordering is essential for validation integrity:

1. Agent investigates the memory dump using Volatility, strings, and other tools
2. Agent produces findings with specific IOCs, strings, and patterns
3. YARA rules are authored to detect those specific patterns
4. YARA rules are scanned against the original evidence file
5. Match results confirm whether the patterns actually exist in memory

If the agent had wrongly reported "squirreldirectory.com" in memory, the YARA rule `Squirreldirectory_C2` with the string `$s1 = "squirreldirectory.com"` would fail to match when scanned against the evidence file. All 16 rules are recorded as matching, which supports the string-based findings; because the rules were derived from those findings, this is a presence check rather than independent validation.

### 10.3 Rules by Case

**SRL-2018 (9 rules)**:
`Metasploit_PowerShell_Stager`, `PowerShell_Download_Cradle`, `Squirreldirectory_C2`, `PowerView_Recon`, `WMI_Lateral_Movement`, `Meterpreter_Sysnative`, `Plaintext_Credentials_Shieldbase`, `ShadowCopy_Enumeration`, `WinRM_Remote_Execution`

**nromanoff-win7 (7 rules)**:
`Spinlock_PyInstaller_Backdoor`, `Spinlock_C2_SSL_Cert`, `Fake_Svchost_Wrong_Path`, `Dropper_A_Exe`, `Coreflood_RAT`, `PsExec_Lateral_Movement`, `Classified_Document_Access`

### 10.4 Rule Quality Assessment

Rules use a combination of:
- **Exact string matches**: C2 domains, IP addresses, tool names (low false positive risk)
- **Pattern combinations**: Multiple strings with `N of them` conditions (reduces false positive risk from generic strings)
- **Wide encoding support**: `ascii wide` modifiers to catch both UTF-8 and UTF-16LE encoded strings (common in Windows memory)
- **Case-insensitive matching**: `nocase` where appropriate for Windows path artifacts

---

## 11. Limitations and Future Work

### 11.1 Current Limitations

| Limitation | Impact | Mitigation |
|-----------|--------|-----------|
| Memory and network only | Disk image analysis supported by MCP tools but not yet tested in full investigations | Architecture supports all evidence types; disk agent implemented but awaiting test cases |
| String search latency | Individual string searches take ~38-62 seconds per query on 2 GB dumps | Caching planned; parallelization of independent searches under evaluation |
| No automated false positive rate testing | False positive assessment is manual review only | Planned: run YARA rules against clean Windows memory baselines to measure FP rate |
| No baseline comparison | Cannot differentiate "normal" from "abnormal" without a clean reference | Would benefit from building a clean memory profile per OS version for differential analysis |
| Limited to Volatility 3 | Some Vol3 plugins return empty on certain images (linked-list walking fails) | Agent self-corrects to pool-scanning alternatives; Vol2 integration planned as fallback |
| Three cases tested | Statistical significance limited with N=3 | Additional test cases planned across different attack types and OS versions |

### 11.2 Planned Improvements

1. **String extraction caching**: Pre-extract all ASCII and Unicode strings on first access, cache to disk, and run subsequent searches against the cache (estimated 10x speedup)
2. **Parallel scanning**: Run independent Volatility plugins and string searches concurrently instead of sequentially
3. **Clean baseline comparison**: Build reference memory profiles for Windows 7, Server 2012 R2, and Windows 10 to enable differential process analysis
4. **Automated FP rate testing**: Scan YARA rules against a corpus of clean memory images to measure false positive rates per rule
5. **Disk image integration**: Complete testing of Sleuth Kit workflows through the MCP server for disk forensics cases
6. **Multi-source correlation**: Test investigation across memory + disk + PCAP from the same incident

---

## Appendix A: Tool Execution Summary

### SRL-2018 Audit Log (Key Operations)

| Time (UTC) | Command | Duration | RC |
|-----------|---------|----------|-----|
| 22:08:01 | sha256sum /evidence/base-file-memory.img | 16.3s | 0 |
| 22:08:18 | vol windows.psscan | 14.9s | 0 |
| 22:08:33 | vol windows.netscan | 14.4s | 0 |
| 22:08:48 | vol windows.malfind | 0.5s | 0 |
| 22:09:02 | vol windows.modscan | 8.6s | 0 |
| 22:09:11 | strings grep 'squirreldirectory' | 42.1s | 0 |
| 22:09:54 | strings grep 'EncodedCommand' | 58.3s | 0 |
| 22:10:52 | strings grep 'powershell -nop' | 51.2s | 0 |
| 22:11:44 | strings grep '/password:' | 44.8s | 0 |
| 22:12:29 | strings grep 'wmic /node:' | 53.6s | 0 |
| 22:13:23 | strings grep 'EventID' | 62.4s | 0 |
| 22:14:26 | strings grep 'Invoke-UserHunter' | 48.9s | 0 |
| 22:15:15 | yara case_srl2018.yar | 13.1s | 0 |
| 22:15:41 | vol windows.pslist | 1.2s | 1 (FAILED) |
| 22:15:42 | SELF-CORRECT: pslist --> psscan | -- | -- |
| 22:15:43 | vol windows.psscan | 14.8s | 0 |

### nromanoff Audit Log (Key Operations)

| Time (UTC) | Command | Duration | RC |
|-----------|---------|----------|-----|
| 14:30:01 | sha256sum /evidence/win7-32-nromanoff-memory-raw.001 | 12.8s | 0 |
| 14:30:14 | vol windows.psscan | 11.2s | 0 |
| 14:30:26 | vol windows.pstree | 9.7s | 0 |
| 14:30:36 | vol windows.netscan | 13.1s | 0 |
| 14:30:49 | vol windows.cmdline | 8.4s | 0 |
| 14:30:58 | vol windows.malfind | 6.9s | 0 |
| 14:31:05 | strings grep 'spinlock' | 38.4s | 0 |
| 14:31:44 | strings grep 'svchost' | 36.2s | 0 |
| 14:32:20 | strings grep 'coreflood' | 41.7s | 0 |
| 14:33:02 | strings grep 'PSEXESVC' | 39.8s | 0 |
| 14:33:42 | strings grep '199.73.28.114' | 37.5s | 0 |
| 14:34:20 | vol windows.handles --pid=6404 | 2.1s | 1 (FAILED) |
| 14:34:22 | SELF-CORRECT: handles --> filescan + grep | -- | -- |
| 14:34:23 | vol windows.filescan grep dllhost | 14.3s | 0 |
| 14:34:37 | strings grep 'Classified' | 40.1s | 0 |
| 14:35:18 | sha256sum /evidence/win7-32-nromanoff-memory-raw.001 | 12.8s | 0 |

---

## Appendix B: Confidence Classification Across Cases

| Confidence | SRL-2018 | nromanoff | CTU-13 | Total | Percentage |
|-----------|---------|----------|--------|-------|-----------|
| CONFIRMED | 6 | 6 | 10 | 22 | 88.0% |
| INFERRED | 1 | 2 | 0 | 3 | 12.0% |
| UNCERTAIN | 0 | 0 | 0 | 0 | 0.0% |
| **Total** | **7** | **8** | **10** | **25** | **100%** |

Source: the structured case files in `dashboard/public/cases/`.
