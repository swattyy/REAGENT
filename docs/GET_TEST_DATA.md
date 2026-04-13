# Getting Test Evidence

Reagent's repository ships **one small** public-domain capture
(`test_data/http.cap`, 25 KB) so a cold clone can smoke-test the build end
to end. Full case evidence (disk images, memory dumps) is not committed —
it's too large for version control. This doc tells you how to verify the
bundled sample and where to get real evidence.

> **TL;DR** — drop any supported evidence into `./test_data/` on the host.
> It's mounted read-only at `/evidence/` inside the container.

---

## Bundled smoke-test sample

`test_data/http.cap` — 43-packet HTTP capture from Wireshark's public
[SampleCaptures](https://wiki.wireshark.org/SampleCaptures) collection.
SHA-256: `25a72bdf10339f2c29916920c8b9501d294923108de8f29b19aba7cc001ab60d`.

Verify the toolchain works end-to-end against it:

```bash
MSYS_NO_PATHCONV=1 docker compose run --rm --entrypoint capinfos sift \
  /evidence/http.cap
```

Expected: `Number of packets: 43`, `File size: 25 kB`. If that prints,
the Docker image built correctly and the MCP guardrails are letting
tools reach mounted evidence.

---

## Supported evidence types

| Type | Extension | Parser |
|---|---|---|
| Disk image (Expert Witness) | `.E01` (+ segments `.E02`, `.E03`, …) | `ewfmount` → Sleuth Kit |
| Disk image (raw) | `.dd`, `.img`, `.raw` | Sleuth Kit directly |
| Memory dump | `.vmem`, `.mem`, `.raw`, `.img` | Volatility 3 |
| Network capture | `.pcap`, `.pcapng` | tshark + Zeek |
| Windows event log | `.evtx` | EvtxECmd |
| Plaso storage | `.plaso` | psort |

---

## Recommended public datasets

### 1. SRL-2018 (what this project was tuned on)

Full small-business compromise scenario — DC, DMZ FTP server, and workstation
disk images plus a memory dump. Used by the authors to validate the
investigation pipeline.

- Source: https://www.cfreds.nist.gov/ (NIST Computer Forensic Reference Data Sets)
- Size: ~15–25 GB compressed per host
- Covers: disk forensics, memory forensics, lateral movement, persistence

```bash
# After download, expected layout:
test_data/SRL-2018/base-dc-cdrive.E01
test_data/SRL-2018/dmz-ftp-cdrive.E01
test_data/SRL-2018/base-wkstn-01-c-drive.E01
test_data/base-wkstn-01-mem.img
```

> **Note on `base-` prefix.** In this dataset, files named `base-*` are
> **not** clean baselines — they contain the compromised evidence. Naming
> is misleading.

### 2. Volatility Foundation memory samples

Small, classic memory dumps ideal for smoke testing the memory playbook.

- Source: https://github.com/volatilityfoundation/volatility/wiki/Memory-Samples
- Examples: `cridex.vmem` (128 MB), `zeus.vmem` (128 MB), `stuxnet.vmem` (380 MB)

### 3. Wireshark SampleCaptures

Tiny PCAPs (KB-scale) to smoke-test network forensic tools.

- Source: https://wiki.wireshark.org/SampleCaptures
- Good choices: `http.cap`, `telnet-cooked.pcap`, `smtp.pcap`

### 4. NIST CFReDS

Broader reference corpus — disk images, memory, mobile, etc.

- Source: https://www.cfreds.nist.gov/

---

## Running an investigation against test data

Once evidence is under `./test_data/`:

```bash
# Disk (E01)
MSYS_NO_PATHCONV=1 docker compose run --rm --entrypoint python3 sift \
  -m agents.cli /evidence/SRL-2018/base-wkstn-01-c-drive.E01 \
  --case WKSTN-SMOKE

# Memory
MSYS_NO_PATHCONV=1 docker compose run --rm --entrypoint python3 sift \
  -m agents.cli /evidence/base-wkstn-01-mem.img \
  --case WKSTN-MEM-SMOKE

# Network
MSYS_NO_PATHCONV=1 docker compose run --rm --entrypoint python3 sift \
  -m agents.cli /evidence/capture.pcap \
  --case NET-SMOKE
```

`MSYS_NO_PATHCONV=1` is only needed when invoking `docker compose` from
Git Bash on Windows — it stops MSYS from mangling the `/evidence/...` path.
On Linux / macOS / PowerShell, omit it.

---

## Build-only validation (no evidence required)

To confirm the toolkit builds cleanly without any evidence at all:

```bash
bash setup.sh
```

The healthcheck inside `setup.sh` verifies all 20+ forensic tools are
installed and callable — a green healthcheck means the Docker image is
correct even if you have nothing to analyze yet.
