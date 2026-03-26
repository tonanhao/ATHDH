"""Tests for embedded_detector.py — PE and script detection."""

import os
import tempfile

import pytest

from analyzer.embedded_detector import EmbeddedObjectDetector


@pytest.fixture
def detector():
    return EmbeddedObjectDetector()


def make_pe_bytes(pe_offset: int = 0x40) -> bytes:
    header = b"MZ" + b"\x90" * 58
    header = header[:60] + pe_offset.to_bytes(4, "little")
    return header + b"PE\x00\x00" + b"\x00" * 100


class TestEmbeddedObjectDetector:
    def test_detect_empty_dir_returns_empty(self, detector, tmp_path):
        findings = detector.detect(str(tmp_path))
        assert findings == []

    def test_detects_pe_header(self, detector, tmp_path):
        emb = tmp_path / "word" / "embeddings" / "oleObject1.bin"
        emb.parent.mkdir(parents=True, exist_ok=True)
        emb.write_bytes(make_pe_bytes())

        findings = detector.detect(str(tmp_path))
        assert len(findings) == 1
        assert findings[0].vector == "EMBEDDED_PE"
        assert findings[0].score == 50

    def test_detects_bat_script(self, detector, tmp_path):
        emb = tmp_path / "word" / "embeddings" / "script.bat"
        emb.parent.mkdir(parents=True, exist_ok=True)
        emb.write_bytes(b"@echo off\necho hacked\n")

        findings = detector.detect(str(tmp_path))
        assert any(f.vector == "EMBEDDED_SCRIPT" for f in findings)

    def test_detects_powershell_script(self, detector, tmp_path):
        emb = tmp_path / "word" / "embeddings" / "payload.ps1"
        emb.parent.mkdir(parents=True, exist_ok=True)
        emb.write_bytes(b"Set-ExecutionPolicy Bypass\n")

        findings = detector.detect(str(tmp_path))
        assert any(f.vector == "EMBEDDED_SCRIPT" for f in findings)

    def test_detects_script_signature_in_bin(self, detector, tmp_path):
        emb = tmp_path / "word" / "objectPool" / "ole.bin"
        emb.parent.mkdir(parents=True, exist_ok=True)
        emb.write_bytes(b"\x00" * 100 + b"@echo off" + b"\x00" * 100)

        findings = detector.detect(str(tmp_path))
        assert any(f.vector == "EMBEDDED_SCRIPT" for f in findings)
