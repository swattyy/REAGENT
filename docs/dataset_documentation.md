# Dataset Documentation

## Overview

Reagent was tested against three public datasets: two Windows memory dumps from the SANS FIND EVIL! Hackathon 2026 evidence repository (both from compromised systems in the `shieldbase` Active Directory domain) and one botnet network capture from the CTU-13 dataset.

## Evidence Sources

| Property | Case 1: SRL-2018 | Case 2: nromanoff | Case 3: CTU-13 Scenario 1 |
|----------|------------------|-------------------|---------------------------|
| **File** | `base-file-memory.img` | `win7-32-nromanoff-memory-raw.001` | `ctu13-scenario1.pcap` (renamed) |
| **Source** | [SANS Egnyte](https://sansorg.egnyte.com/fl/HhH7crTYT4JK) (HACKATHON-2026 folder) | Same repository | [CTU-13 dataset](https://www.stratosphereips.org/datasets-ctu13), Scenario 1 (Neris) |
| **Archive** | `base-file-memory.7z` (304 MB) | `win7-32-nromanoff-10.3.58.5.zip` (14.8 GB) | n/a |
| **Size** | 2,147,483,648 bytes (2 GB) | 2,147,483,648 bytes (2 GB) | ~56 MB, 323K packets, 4.8-hour capture |
| **Format** | Raw memory dump | Raw memory dump | PCAP |
| **OS** | Windows Server 2012 R2 x64 | Windows 7 SP1 x86 | Windows XP SP2 (infected host) |
| **Hostname** | base-file.shieldbase.lan | shieldbase\nromanoff | n/a |
| **IP Address** | 172.16.4.5 | 10.3.58.5 | 147.32.84.165 |
| **SHA-256** | `4c192e5dc751350777be5ca3dec8bd264baaba73e08e98d759825983b5ce22fd` | `f40af394587fe1f6e6ed6b48e4840a4d4b5927c5d73d8e243d9d31225517d728` | `b89cd5931f62d87ceff266568c97c6e36e56dd0330813cacadbc14a6c5576a36` |
| **Attack Type** | Metasploit / Meterpreter C2 | Coreflood RAT / Spinlock backdoor | Neris botnet (IRC/HTTP C2, spam, DGA) |

## Reproducibility

### Prerequisites
- Docker Desktop installed
- ~10 GB free disk space (for the evidence files + container)

### Steps to Reproduce

1. **Clone the repository:**
   ```bash
   git clone https://github.com/swattyy/REAGENT.git
   cd REAGENT
   ```

2. **Download evidence files:**
   - Visit https://sansorg.egnyte.com/fl/HhH7crTYT4JK
   - Download from the HACKATHON-2026 folder:
     - `base-file-memory.7z` → extract to `test_data/`
     - `win7-32-nromanoff-10.3.58.5.zip` → extract memory dump to `test_data/win7-32-nromanoff-memory/`
   - For Case 3, download the Scenario 1 capture from the CTU-13 page and save it as `test_data/ctu13-scenario1.pcap`

3. **Build the Docker image:**
   ```bash
   bash setup.sh
   ```

4. **Verify evidence is mounted:**
   ```bash
   docker compose run --rm --entrypoint ls sift /evidence/
   ```

5. **Run investigation:**
   Open the repo in Claude Code and instruct:
   ```
   Investigate /evidence/base-file-memory.img
   ```
   Or run the playbook coordinator directly (no LLM):
   ```bash
   bash investigate.sh SRL-2018 /evidence/base-file-memory.img
   ```

### Expected Results

The agent should autonomously:
- Identify the OS profile and running processes
- Detect malicious process trees and network connections
- Find encoded PowerShell commands and other IOCs in memory strings
- Produce a structured report with CONFIRMED/INFERRED findings

The YARA rules written during the original memory investigations are in `yara_rules/` (mounted at `/app/yara_rules/` in the container) and can be re-run with the `yara_scan` tool. Claude Code runs are not deterministic, so findings can vary between runs; the recorded findings are in `docs/accuracy_report.md` and `dashboard/public/cases/`.

## Evidence Integrity

Evidence files are mounted into the Docker container as **read-only** via the `docker-compose.yml` volume configuration:

```yaml
volumes:
  - ./test_data:/evidence:ro
```

The SHA-256 of each evidence file is recorded in the JSONL audit log the first time a tool reads it. The MCP server's guardrails enforce:
- Read-only file access (the evidence mount is `:ro`)
- Evidence path validation (evidence paths must sit under `/evidence/`, `/mnt/evidence/` or `/tmp/evidence/`)
- Command allowlist (only approved forensic binaries can execute)

## Data Classification

The two memory dumps were provided by the SANS Institute for the FIND EVIL! Hackathon 2026. They contain lab-generated attack scenarios and no real personally identifiable information; the `nromanoff` username and classified document paths are part of the training scenario. The CTU-13 capture is a public research dataset from the Stratosphere Laboratory at the Czech Technical University.

## Additional Evidence Types (Supported, Not Part of the Recorded Cases)

The MCP server supports these, but none of the three recorded cases used them:
- **Disk images** (.E01, .dd) — via Sleuth Kit (fls, icat, mmls)
- **Windows event logs** (.evtx) — via EvtxECmd
- **Timeline data** (.plaso) — via Plaso (pinfo.py, psort.py)

The `win7-32-nromanoff-10.3.58.5.zip` archive also contains a 9.6 GB E01 disk image (`win7-32-nromanoff-c-drive.E01`) which could be used for multi-evidence correlation in future testing.
