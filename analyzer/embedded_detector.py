"""Detect embedded PE executables and script files."""

import os
from pathlib import Path
from typing import List

from .models import Finding, Severity, Vector


MZ_HEADER = b"\x4D\x5A"
PE_SIGNATURE_OFFSETS = range(0x3C, 0x200)

SCRIPT_EXTENSIONS = {".ps1", ".bat", ".cmd", ".vbs", ".js", ".jse", ".wsf", ".sh"}
SCRIPT_SIGNATURES = [
    b"#!-",          # shell script
    b"@echo off",    # batch
    b"<script",      # HTML script
    b"<job",         # JScript/WScript
    b"var ",         # JavaScript
    b"#!/bin/bash",  # bash script
    b"Set-",         # PowerShell
]


class EmbeddedObjectDetector:
    """Scan embedded parts for PE executables and malicious scripts."""

    def detect(self, extracted_dir: str) -> List[Finding]:
        findings: List[Finding] = []
        extracted = Path(extracted_dir)

        for part in extracted.rglob("*"):
            if not part.is_file() or part.stat().st_size == 0:
                continue

            findings.extend(self._scan_file(part, extracted))

        return findings

    def _scan_file(self, path: Path, extracted: Path) -> List[Finding]:
        findings: List[Finding] = []
        rel_path = str(path.relative_to(extracted))

        if self._has_pe_header(path):
            findings.append(Finding(
                vector=Vector.EMBEDDED_PE.value,
                severity=Severity.CRITICAL.value,
                description="Embedded PE executable detected (MZ header)",
                location=rel_path,
                score=50,
            ))
            return findings

        if self._is_embedded_object(path):
            findings.extend(self._analyze_embedded_object(path, rel_path))

        return findings

    def _has_pe_header(self, path: Path) -> bool:
        try:
            with open(path, "rb") as f:
                header = f.read(0x200)
                if not header.startswith(MZ_HEADER):
                    return False
                if len(header) < 0x3C + 4:
                    return False
                pe_offset_bytes = header[0x3C:0x40]
                pe_offset = int.from_bytes(pe_offset_bytes, "little")
                if pe_offset + 4 > len(header):
                    return False
                pe_sig = header[pe_offset:pe_offset + 4]
                return pe_sig == b"\x50\x45\x00\x00"
        except (OSError, IOError):
            return False

    def _is_embedded_object(self, path: Path) -> bool:
        obj_dirs = ["word", "embeddings", "objectPool"]
        for d in obj_dirs:
            if d in str(path):
                return True
        if path.suffix.lower() in {".bin", ".exe", ".dll", ".ole"}:
            return True
        return False

    def _analyze_embedded_object(self, path: Path, rel_path: str) -> List[Finding]:
        findings: List[Finding] = []

        if path.suffix.lower() in SCRIPT_EXTENSIONS:
            findings.append(Finding(
                vector=Vector.EMBEDDED_SCRIPT.value,
                severity=Severity.HIGH.value,
                description=f"Embedded script file: {path.name}",
                location=rel_path,
                score=35,
            ))
            return findings

        try:
            with open(path, "rb") as f:
                chunk = f.read(4096)
                for sig in SCRIPT_SIGNATURES:
                    if sig in chunk:
                        ext = path.suffix.lower() or path.name
                        findings.append(Finding(
                            vector=Vector.EMBEDDED_SCRIPT.value,
                            severity=Severity.HIGH.value,
                            description=f"Script content detected in embedded object: {path.name}",
                            location=rel_path,
                            score=35,
                        ))
                        return findings
        except (OSError, IOError):
            pass

        return findings
