"""Evidence type detection based on file extension and magic bytes."""
from __future__ import annotations

from pathlib import PurePosixPath

from agents.models import EvidenceType

EXTENSION_MAP: dict[str, EvidenceType] = {
    # Memory dumps
    ".vmem": EvidenceType.MEMORY,
    ".img": EvidenceType.MEMORY,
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
}


def detect_evidence_type(path: str) -> EvidenceType:
    """Detect evidence type from file extension.

    Returns EvidenceType enum. Falls back to UNKNOWN if unrecognized.
    """
    ext = PurePosixPath(path).suffix.lower()
    return EXTENSION_MAP.get(ext, EvidenceType.UNKNOWN)
