# Dataset Documentation

## Overview

FIND EVIL! was tested against two independent forensic evidence files from the SANS AI Hackathon 2026 evidence repository. Both are memory dumps from compromised Windows systems in the `shieldbase` Active Directory domain.

## Evidence Sources

| Property | Case 1: SRL-2018 | Case 2: nromanoff |
|----------|------------------|-------------------|
| **File** | `base-file-memory.img` | `win7-32-nromanoff-memory-raw.001` |
| **Source** | [SANS Egnyte](https://sansorg.egnyte.com/fl/HhH7crTYT4JK) (HACKATHON-2026 folder) | Same repository |
| **Archive** | `base-file-memory.7z` (304 MB) | `win7-32-nromanoff-10.3.58.5.zip` (14.8 GB) |
| **Size** | 2,147,483,648 bytes (2 GB) | 2,147,483,648 bytes (2 GB) |
| **Format** | Raw memory dump | Raw memory dump |
| **OS** | Windows Server 2012 R2 x64 | Windows 7 SP1 x86 |
| **Hostname** | base-file.shieldbase.lan | shieldbase\nromanoff |
| **IP Address** | 172.16.4.5 | 10.3.58.5 |
| **SHA-256** | `4c192e5dc751...b5ce22fd` | `f40af394587fe1f6e6ed6b48e4840a4d4b5927c5d73d8e243d9d31225517d728` |
| **Attack Type** | Metasploit / Meterpreter C2 | Coreflood RAT / Spinlock backdoor |

## Reproducibility

### Prerequisites
- Docker Desktop installed
- ~10 GB free disk space (for both evidence files + container)

### Steps to Reproduce

1. **Clone the repository:**
   ```bash
   git clone https://github.com/SkylerLWatson/FIND-EVIL.git
   cd FIND-EVIL
   ```

2. **Download evidence files:**
   - Visit https://sansorg.egnyte.com/fl/HhH7crTYT4JK
   - Download from the HACKATHON-2026 folder:
     - `base-file-memory.7z` → extract to `test_data/`
     - `win7-32-nromanoff-10.3.58.5.zip` → extract memory dump to `test_data/win7-32-nromanoff-memory/`

3. **Start the Docker environment:**
   ```bash
   docker compose up -d
   ```

4. **Verify evidence is mounted:**
   ```bash
   docker exec find-evil-sift ls /evidence/
   ```

5. **Run investigation:**
   Open in Claude Code or Cursor IDE and instruct:
   ```
   Investigate /evidence/base-file-memory.img
   ```

### Expected Results

The agent should autonomously:
- Identify the OS profile and running processes
- Detect malicious process trees and network connections
- Extract and decode encoded commands
- Search memory strings for IOCs
- Write and validate YARA detection rules
- Produce a structured report with CONFIRMED/INFERRED findings

Results should match the findings documented in the accuracy report (`docs/accuracy_report.md`).

## Evidence Integrity

Evidence files are mounted into the Docker container as **read-only** via the `docker-compose.yml` volume configuration:

```yaml
volumes:
  - ./test_data:/evidence:ro
```

SHA-256 hashes are computed before and after each investigation to verify zero spoliation. The MCP server's guardrails enforce:
- Read-only file access (no write operations on evidence)
- Path validation (all tool arguments must reference `/evidence/`)
- Command allowlist (only approved forensic binaries can execute)

## Data Classification

All evidence files are provided by SANS Institute specifically for the AI Hackathon 2026. They contain synthetic/lab-generated attack scenarios and do not contain real personally identifiable information. The `nromanoff` username and classified document paths are part of the training scenario.

## Additional Evidence Types (Supported, Not Yet Tested)

The MCP server supports but has not yet been tested against:
- **Disk images** (.E01, .dd) — via Sleuth Kit (fls, icat, mmls)
- **Network captures** (.pcap, .pcapng) — via Zeek/tshark
- **Log files** (.evtx) — via log2timeline/plaso
- **Timeline data** — via mactime

The `win7-32-nromanoff-10.3.58.5.zip` archive also contains a 9.6 GB E01 disk image (`win7-32-nromanoff-c-drive.E01`) which could be used for multi-evidence correlation in future testing.
