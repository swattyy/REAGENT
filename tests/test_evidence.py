import pytest
from core.evidence import detect_evidence_type
from agents.models import EvidenceType


class TestEvidenceDetection:
    def test_memory_by_extension(self):
        assert detect_evidence_type("/tmp/evidence/memory.vmem") == EvidenceType.MEMORY
        assert detect_evidence_type("/tmp/evidence/memory.raw") == EvidenceType.MEMORY
        assert detect_evidence_type("/tmp/evidence/memory.dmp") == EvidenceType.MEMORY
        assert detect_evidence_type("/tmp/evidence/memory.lime") == EvidenceType.MEMORY
        assert detect_evidence_type("/tmp/evidence/memory.mem") == EvidenceType.MEMORY

    def test_disk_by_extension(self):
        assert detect_evidence_type("/evidence/disk.dd") == EvidenceType.DISK
        assert detect_evidence_type("/evidence/disk.E01") == EvidenceType.DISK
        assert detect_evidence_type("/evidence/disk.e01") == EvidenceType.DISK
        assert detect_evidence_type("/evidence/disk.img") == EvidenceType.DISK

    def test_network_by_extension(self):
        assert detect_evidence_type("/evidence/capture.pcap") == EvidenceType.NETWORK
        assert detect_evidence_type("/evidence/capture.pcapng") == EvidenceType.NETWORK

    def test_timeline_by_extension(self):
        assert detect_evidence_type("/evidence/timeline.plaso") == EvidenceType.TIMELINE

    def test_unknown_extension(self):
        assert detect_evidence_type("/evidence/file.txt") == EvidenceType.UNKNOWN
        assert detect_evidence_type("/evidence/file.zip") == EvidenceType.UNKNOWN
