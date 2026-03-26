"""Tests for ole_analyzer.py — VBA macro detection."""

import os
import tempfile

import pytest

from analyzer.ole_analyzer import OLEMacroAnalyzer


@pytest.fixture
def analyzer():
    return OLEMacroAnalyzer()


class TestOLEMacroAnalyzer:
    def test_analyze_no_vba_returns_empty(self, analyzer, tmp_path):
        findings = analyzer.analyze(str(tmp_path))
        assert findings == []

    def test_detects_vba_macro(self, analyzer, tmp_path):
        vba = tmp_path / "word" / "vbaProject.bin"
        vba.parent.mkdir(parents=True, exist_ok=True)
        vba.write_bytes(
            b"MZ" + b"\x90" * 62 +
            b"\x00" * 4 +
            b"\x00" * 60 +
            b"\x00" * 4 +
            b"Attribute VB_Name = \"Module1\"\nSub Test()\nEnd Sub"
        )

        findings = analyzer.analyze(str(tmp_path))
        assert any(f.vector == "VBA_MACRO" for f in findings)

    def test_detects_autoopen(self, analyzer, tmp_path):
        vba = tmp_path / "word" / "vbaProject.bin"
        vba.parent.mkdir(parents=True, exist_ok=True)
        vba.write_bytes(
            b"MZ" + b"\x90" * 62 + b"\x00" * 4 +
            b"\x00" * 60 + b"\x00" * 4 +
            b"Sub AutoOpen()\nMsgBox \"test\"\nEnd Sub"
        )

        findings = analyzer.analyze(str(tmp_path))
        assert any(f.vector == "AUTO_OPEN" for f in findings)
        assert any(f.score == 30 for f in findings)

    def test_detects_shell_call(self, analyzer, tmp_path):
        vba = tmp_path / "word" / "vbaProject.bin"
        vba.parent.mkdir(parents=True, exist_ok=True)
        vba.write_bytes(
            b"MZ" + b"\x90" * 62 + b"\x00" * 4 +
            b"\x00" * 60 + b"\x00" * 4 +
            b"Sub AutoOpen()\nShell \"calc.exe\"\nEnd Sub"
        )

        findings = analyzer.analyze(str(tmp_path))
        assert any(f.vector == "SHELL_CALL" for f in findings)
        assert any(f.score == 40 for f in findings)

    def test_detects_chr_obfuscation(self, analyzer, tmp_path):
        vba = tmp_path / "word" / "vbaProject.bin"
        vba.parent.mkdir(parents=True, exist_ok=True)
        vba.write_bytes(
            b"MZ" + b"\x90" * 62 + b"\x00" * 4 +
            b"\x00" * 60 + b"\x00" * 4 +
            b"Sub Test()\n  s = Chr(65) & Chr(66)\nEnd Sub"
        )

        findings = analyzer.analyze(str(tmp_path))
        assert any(f.vector == "YARA_MATCH" and "Chr" in f.description for f in findings)
