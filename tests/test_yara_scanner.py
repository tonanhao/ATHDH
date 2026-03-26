"""Tests for yara_scanner.py — YARA and pattern-based scanning."""

import os
import tempfile

import pytest

from analyzer.yara_scanner import YARAScanner, PatternScanner


@pytest.fixture
def scanner():
    return YARAScanner()


@pytest.fixture
def pattern_scanner():
    return PatternScanner()


class TestPatternScanner:
    def test_empty_dir(self, pattern_scanner, tmp_path):
        findings = pattern_scanner.scan(str(tmp_path))
        assert findings == []

    def test_detects_vba_autoexec_shell(self, pattern_scanner, tmp_path):
        vba = tmp_path / "word" / "vbaProject.bin"
        vba.parent.mkdir(parents=True, exist_ok=True)
        vba.write_bytes(
            b"MZ" + b"\x90" * 62 + b"\x00" * 4 +
            b"\x00" * 60 + b"\x00" * 4 +
            b"Sub AutoOpen\nShell \"calc.exe\"\nEnd Sub"
        )
        findings = pattern_scanner.scan(str(tmp_path))
        assert any("VBA_AutoExec_Shell" in f.description for f in findings)

    def test_detects_pe_in_binary(self, pattern_scanner, tmp_path):
        pe = tmp_path / "word" / "embeddings" / "ole.bin"
        pe.parent.mkdir(parents=True, exist_ok=True)
        header = b"MZ" + b"\x90" * 58
        header = header[:60] + (0x40).to_bytes(4, "little")
        pe.write_bytes(header + b"PE\x00\x00" + b"\x00" * 100)
        findings = pattern_scanner.scan(str(tmp_path))
        assert any("Embedded_PE_Executable" in f.description for f in findings)

    def test_detects_dde_in_xml(self, pattern_scanner, tmp_path):
        xml = tmp_path / "word" / "document.xml"
        xml.parent.mkdir(parents=True, exist_ok=True)
        xml.write_text(
            '<?xml version="1.0"?>'
            '<w:document xmlns:w="http://test">'
            '<w:instrText>DDEAUTO cmd.exe /c calc</w:instrText>'
            '</w:document>'
        )
        findings = pattern_scanner.scan(str(tmp_path))
        assert any("DDE_Command_Injection" in f.description for f in findings)

    def test_detects_double_extension(self, pattern_scanner, tmp_path):
        f = tmp_path / "document.pdf.exe"
        f.write_bytes(b"test content")
        findings = pattern_scanner.scan(str(tmp_path))
        assert any("Double_Extension_File" in f.description for f in findings)


class TestYARAScanner:
    def test_returns_empty_when_no_rules(self, scanner, tmp_path):
        s = YARAScanner(rules_dir="nonexistent")
        findings = s.scan(str(tmp_path))
        assert findings == []
