"""Extract VBA macro stream, classify and deobfuscate."""

import os
import re
import subprocess
import tempfile
from pathlib import Path
from typing import List, Optional

from .models import Finding, Severity, Vector


class OLEMacroAnalyzer:
    """Analyze DOCX for embedded VBA macros using oletools."""

    AUTO_OPEN_PATTERNS = re.compile(
        r'\b(AutoOpen|Document_Open|Workbook_Open|Auto_Open)\b',
        re.IGNORECASE,
    )
    SHELL_PATTERNS = re.compile(
        r'(Shell\s*\(|WScript\.Shell|wscript\.shell|'
        r'powershell|cmd\.exe|cmd /c|'
        r'CreateObject\(["\']WScript\.Shell["\']\)|'
        r'Scripting\.Dictionary|'
        r'Execute|DownloadString|DownloadFile|'
        r'Win32_Process)',
        re.IGNORECASE,
    )
    CHR_PATTERN = re.compile(r'\bChr\((\d+)\)', re.IGNORECASE)
    STRING_CONCAT = re.compile(r'("[^"]*"\s*&|&\s*"[^"]*")+')

    def analyze(self, extracted_dir: str) -> List[Finding]:
        findings: List[Finding] = []
        vba_project = Path(extracted_dir) / "word" / "vbaProject.bin"

        if not vba_project.exists():
            return findings

        macro_code = self._extract_vba(str(vba_project))
        if not macro_code:
            return findings

        findings.append(Finding(
            vector=Vector.VBA_MACRO.value,
            severity=Severity.MEDIUM.value,
            description="VBA macro detected in document",
            location=str(vba_project.relative_to(extracted_dir)),
            score=10,
        ))

        if self.AUTO_OPEN_PATTERNS.search(macro_code):
            findings.append(Finding(
                vector=Vector.AUTO_OPEN.value,
                severity=Severity.HIGH.value,
                description="AutoOpen / Document_Open macro detected",
                location=str(vba_project.relative_to(extracted_dir)),
                score=30,
            ))

        shell_matches = list(self.SHELL_PATTERNS.finditer(macro_code))
        if shell_matches:
            descriptions = list({m.group(0).lower() for m in shell_matches})[:5]
            findings.append(Finding(
                vector=Vector.SHELL_CALL.value,
                severity=Severity.CRITICAL.value,
                description=f"Shell/PowerShell execution detected: {', '.join(descriptions)}",
                location=str(vba_project.relative_to(extracted_dir)),
                score=40,
            ))

        if self.CHR_PATTERN.search(macro_code):
            findings.append(Finding(
                vector=Vector.YARA_MATCH.value,
                severity=Severity.MEDIUM.value,
                description="VBA obfuscation: Chr() encoding detected",
                location=str(vba_project.relative_to(extracted_dir)),
                score=15,
            ))

        if self.STRING_CONCAT.search(macro_code):
            findings.append(Finding(
                vector=Vector.YARA_MATCH.value,
                severity=Severity.LOW.value,
                description="VBA obfuscation: string concatenation detected",
                location=str(vba_project.relative_to(extracted_dir)),
                score=10,
            ))

        return findings

    def _extract_vba(self, vba_path: str) -> Optional[str]:
        try:
            result = subprocess.run(
                ["olevba", "--compat", "--code", vba_path],
                capture_output=True,
                timeout=30,
            )
            if result.returncode == 0 and result.stdout:
                return result.stdout.decode("utf-8", errors="replace")
        except (subprocess.SubprocessError, FileNotFoundError, OSError):
            pass

        try:
            result = subprocess.run(
                ["olevba", vba_path],
                capture_output=True,
                timeout=30,
            )
            if result.returncode == 0 and result.stdout:
                return result.stdout.decode("utf-8", errors="replace")
        except (subprocess.SubprocessError, FileNotFoundError, OSError):
            pass

        return self._fallback_extract(vba_path)

    def _fallback_extract(self, vba_path: str) -> Optional[str]:
        try:
            import olefile
            ole = olefile.OleFileIO(vba_path)
            streams = []
            for entry in ole.listdir():
                name = "/".join(entry)
                if "vba" in name.lower() or name.startswith("VBA"):
                    try:
                        data = ole.openstream(entry).read()
                        text = data.decode("latin-1", errors="ignore")
                        streams.append(text)
                    except (OSError, UnicodeDecodeError):
                        pass
            ole.close()
            if streams:
                return "\n".join(streams)
        except Exception:
            pass

        try:
            with open(vba_path, "rb") as f:
                data = f.read()
            text = data.decode("latin-1", errors="ignore")
            if "Sub " in text or "Function " in text or "Attribute" in text:
                return text
        except Exception:
            pass

        return None
