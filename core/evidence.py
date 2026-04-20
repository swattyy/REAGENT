"""Evidence type detection based on file extension and filename hints."""
from __future__ import annotations

from pathlib import PurePosixPath

from agents.models import EvidenceType

EXTENSION_MAP: dict[str, EvidenceType] = {
    # Memory dumps (unambiguous extensions)
    ".vmem": EvidenceType.MEMORY,
    ".raw": EvidenceType.MEMORY,
    ".dmp": EvidenceType.MEMORY,
    ".lime": EvidenceType.MEMORY,
    ".mem": EvidenceType.MEMORY,
    # Disk images
    ".dd": EvidenceType.DISK,
    ".e01": EvidenceType.DISK,
    ".aff": EvidenceType.DISK,
    ".vhd": EvidenceType.DISK,
    ".vhdx": EvidenceType.DISK,
    ".vmdk": EvidenceType.DISK,
    # Network captures
    ".pcap": EvidenceType.NETWORK,
    ".pcapng": EvidenceType.NETWORK,
    ".cap": EvidenceType.NETWORK,
    # Timeline
    ".plaso": EvidenceType.TIMELINE,
    # Windows event logs
    ".evtx": EvidenceType.LOG,
    # Registry hives
    ".reg": EvidenceType.REGISTRY,
    ".regf": EvidenceType.REGISTRY,
}

# Ambiguous extensions need filename hints to disambiguate.
# .img is the main offender — used for both raw memory dumps (e.g.
# base-wkstn-01-mem.img) and disk images (e.g. ubuntu-server.img).
_MEMORY_HINTS = ("-mem", "_mem", "memory", "ram", "physmem", "winpmem", "lime")
_DISK_HINTS = ("-disk", "_disk", "cdrive", "drive", "hdd", "ssd", "partition", "boot")


def detect_evidence_type(path: str) -> EvidenceType:
    """Detect evidence type from file extension and filename hints.

    Unambiguous extensions (.vmem, .raw, .e01, .pcap, etc.) map directly.
    Ambiguous extensions (.img) fall back to filename hint matching.
    Returns EvidenceType.UNKNOWN if no signal is found.
    """
    p = PurePosixPath(path)
    ext = p.suffix.lower()
    stem = p.stem.lower()

    if ext in EXTENSION_MAP:
        return EXTENSION_MAP[ext]

    # Ambiguous extensions: use filename hints.
    # .001/.002/.003 are FTK Imager's default extensions — used for raw
    # memory dumps AND for segmented disk images (dd/E01). Disambiguate
    # by filename hint just like .img.
    if ext in (".img", ".001", ".002", ".003"):
        if any(h in stem for h in _MEMORY_HINTS):
            return EvidenceType.MEMORY
        if any(h in stem for h in _DISK_HINTS):
            return EvidenceType.DISK
        # No hint — default to DISK (more common case for bare .img files)
        return EvidenceType.DISK

    return EvidenceType.UNKNOWN
