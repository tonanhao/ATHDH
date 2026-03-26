"""Pattern-based scanner — fallback when YARA is unavailable, or companion scanner."""

import re
from pathlib import Path
from typing import List, Pattern

from .models import Finding, Severity, Vector


RULE_PATTERNS: List[dict] = [
    {
        "name": "VBA_AutoExec_Shell",
        "description": "VBA macro with AutoOpen and Shell execution",
        "severity": "HIGH",
        "score": 30,
        "file_patterns": ["*.bin"],
        "content_patterns": [
            re.compile(r'\bSub\s+AutoOpen\b', re.IGNORECASE),
            re.compile(r'\bSub\s+Document_Open\b', re.IGNORECASE),
            re.compile(r'\bShell\s*\(', re.IGNORECASE),
            re.compile(r'WScript\.Shell', re.IGNORECASE),
        ],
        "condition": "auto_and_shell",
    },
    {
        "name": "VBA_PowerShell_Execution",
        "description": "VBA macro executing PowerShell commands",
        "severity": "HIGH",
        "score": 35,
        "file_patterns": ["*.bin"],
        "content_patterns": [
            re.compile(r'powershell', re.IGNORECASE),
            re.compile(r'\.Exec\b', re.IGNORECASE),
            re.compile(r'\.Run\b', re.IGNORECASE),
            re.compile(r'cmd\s+/c', re.IGNORECASE),
        ],
        "condition": "any_2",
    },
    {
        "name": "VBA_Download_Execute",
        "description": "VBA macro with download/execute pattern",
        "severity": "CRITICAL",
        "score": 40,
        "file_patterns": ["*.bin"],
        "content_patterns": [
            re.compile(r'XMLHTTP', re.IGNORECASE),
            re.compile(r'Adodb\.Stream', re.IGNORECASE),
            re.compile(r'SaveToFile', re.IGNORECASE),
            re.compile(r'DownloadString', re.IGNORECASE),
            re.compile(r'DownloadFile', re.IGNORECASE),
        ],
        "condition": "any_2",
    },
    {
        "name": "VBA_Obfuscation_Chr",
        "description": "VBA obfuscation using Chr() encoding",
        "severity": "MEDIUM",
        "score": 20,
        "file_patterns": ["*.bin"],
        "content_patterns": [
            re.compile(r'Chr\s*\(', re.IGNORECASE),
            re.compile(r'&', re.IGNORECASE),
        ],
        "condition": "all",
    },
    {
        "name": "Embedded_PE_Executable",
        "description": "PE executable embedded in document (MZ + PE signature)",
        "severity": "CRITICAL",
        "score": 50,
        "file_patterns": ["*.bin", "*.exe", "*.dll", "*.ole"],
        "binary_patterns": [b"MZ", b"PE\x00\x00"],
    },
    {
        "name": "DDE_Command_Injection",
        "description": "DDE field code with command execution",
        "severity": "CRITICAL",
        "score": 40,
        "file_patterns": ["*.xml"],
        "content_patterns": [
            re.compile(r'instrText[^>]*>.*?DDEAUTO', re.IGNORECASE | re.DOTALL),
            re.compile(r'instrText[^>]*>.*?DDE\s', re.IGNORECASE | re.DOTALL),
            re.compile(r'instrText[^>]*>.*?powershell', re.IGNORECASE | re.DOTALL),
            re.compile(r'instrText[^>]*>.*?cmd\.exe', re.IGNORECASE | re.DOTALL),
            re.compile(r'instrText[^>]*>.*?mshta', re.IGNORECASE | re.DOTALL),
        ],
        "condition": "dde_and_cmd",
    },
    {
        "name": "INCLUDE_Field_External",
        "description": "INCLUDE field pointing to external resource",
        "severity": "HIGH",
        "score": 25,
        "file_patterns": ["*.xml"],
        "content_patterns": [
            re.compile(r'instrText[^>]*>.*?INCLUDE', re.IGNORECASE | re.DOTALL),
            re.compile(r'instrText[^>]*>.*?https?://', re.IGNORECASE | re.DOTALL),
        ],
        "condition": "all",
    },
    {
        "name": "Base64_Encoded_Content",
        "description": "Base64 encoded content detected (common obfuscation)",
        "severity": "MEDIUM",
        "score": 15,
        "file_patterns": ["*.bin"],
        "content_patterns": [
            re.compile(r'[A-Za-z0-9+\/]{50,}={0,2}'),
        ],
    },
    {
        "name": "Double_Extension_File",
        "description": "Double extension file (common malware trick)",
        "severity": "HIGH",
        "score": 25,
        "file_patterns": ["*"],
        "name_patterns": [
            re.compile(r'\.pdf\.exe', re.IGNORECASE),
            re.compile(r'\.doc\.exe', re.IGNORECASE),
            re.compile(r'\.xls\.exe', re.IGNORECASE),
            re.compile(r'\.txt\.js', re.IGNORECASE),
            re.compile(r'\.jpg\.bat', re.IGNORECASE),
        ],
    },
    {
        "name": "Nested_ZIP",
        "description": "Nested ZIP archive inside document",
        "severity": "MEDIUM",
        "score": 20,
        "file_patterns": ["*.bin", "*.ole"],
        "binary_patterns": [b"PK\x03\x04", b"PK\x05\x06"],
    },
]


class PatternScanner:
    """Regex/binary pattern scanner — equivalent to YARA rules."""

    def scan(self, extracted_dir: str) -> List[Finding]:
        findings: List[Finding] = []
        extracted = Path(extracted_dir)

        for rule in RULE_PATTERNS:
            findings.extend(self._check_rule(rule, extracted))

        return findings

    def _check_rule(self, rule: dict, extracted: Path) -> List[Finding]:
        findings: List[Finding] = []

        for file_path in extracted.rglob("*"):
            if not file_path.is_file() or file_path.stat().st_size == 0:
                continue

            rel_path = str(file_path.relative_to(extracted))

            if self._matches_rule(rule, file_path):
                findings.append(Finding(
                    vector=Vector.YARA_MATCH.value,
                    severity=rule["severity"],
                    description=f"YARA match: {rule['name']} — {rule['description']}",
                    location=rel_path,
                    score=rule["score"],
                ))

        return findings

    def _matches_rule(self, rule: dict, file_path: Path) -> bool:
        file_name = file_path.name.lower()

        if not self._matches_file_patterns(rule, file_name):
            return False

        if "name_patterns" in rule:
            for pat in rule["name_patterns"]:
                if pat.search(file_name):
                    return True
            return False

        matches: List[bool] = []

        if "binary_patterns" in rule:
            try:
                with open(file_path, "rb") as f:
                    data = f.read(8192)
                return all(p in data for p in rule["binary_patterns"])
            except (OSError, IOError):
                return False

        try:
            content = file_path.read_text(encoding="utf-8", errors="ignore")
        except (OSError, UnicodeDecodeError):
            try:
                content = file_path.read_bytes().decode("latin-1", errors="ignore")
            except Exception:
                return False

        for pat in rule.get("content_patterns", []):
            matches.append(bool(pat.search(content)))

        if not matches:
            return False

        condition = rule.get("condition", "any")
        if condition == "all":
            return all(matches)
        elif condition == "any_2":
            return sum(matches) >= 2
        elif condition == "auto_and_shell":
            return matches[0] or matches[1] and (matches[2] or matches[3])
        elif condition == "dde_and_cmd":
            return (matches[0] or matches[1]) and any(matches[2:])
        return any(matches)

    def _matches_file_patterns(self, rule: dict, file_name: str) -> bool:
        patterns = rule.get("file_patterns", ["*"])
        for p in patterns:
            if p == "*":
                return True
            p = p.replace(".", r"\.").replace("*", ".*")
            if re.match(f"^{p}$", file_name, re.IGNORECASE):
                return True
        return False


YARA_AVAILABLE = False
try:
    import yara
    YARA_AVAILABLE = True
except ImportError:
    pass


class YARAScanner:
    """Scan extracted DOCX parts using YARA (if available) or pattern matching."""

    RULE_SCORES = {
        "VBA_AutoExec_Shell": 30,
        "VBA_PowerShell_Execution": 35,
        "VBA_Download_Execute": 40,
        "VBA_Obfuscation_Chr": 20,
        "VBA_Obfuscation_StringReverse": 20,
        "VBA_API_Call": 25,
        "Embedded_PE_Executable": 50,
        "Embedded_DLL": 40,
        "Embedded_EXE_Fragment": 45,
        "DDE_Command_Injection": 40,
        "DDE_Excel_Link": 20,
        "INCLUDE_Field_External": 25,
        "LINK_Field": 15,
        "Base64_Encoded_Content": 15,
        "Hex_Encoded_Content": 10,
        "Double_Extension_File": 25,
        "Nested_ZIP": 20,
        "Macro_Inactive_Content": 5,
    }

    def __init__(self, rules_dir: str = "rules"):
        self.rules_dir = Path(rules_dir)
        self._yara_compiled = None
        self._pattern_scanner = PatternScanner()

    def scan(self, extracted_dir: str) -> List[Finding]:
        findings: List[Finding] = []

        if YARA_AVAILABLE:
            findings.extend(self._scan_with_yara(extracted_dir))

        findings.extend(self._pattern_scanner.scan(extracted_dir))

        seen = set()
        unique: List[Finding] = []
        for f in findings:
            key = (f.vector, f.location, f.description)
            if key not in seen:
                seen.add(key)
                unique.append(f)

        return unique

    def _scan_with_yara(self, extracted_dir: str) -> List[Finding]:
        findings: List[Finding] = []
        compiled = self._get_yara_rules()
        if compiled is None:
            return findings

        extracted = Path(extracted_dir)
        for file_path in extracted.rglob("*"):
            if not file_path.is_file() or file_path.stat().st_size == 0:
                continue
            try:
                rel_path = str(file_path.relative_to(extracted))
                for match in compiled.match(str(file_path), timeout=10):
                    score = self.RULE_SCORES.get(match.rule, 20)
                    findings.append(Finding(
                        vector=Vector.YARA_MATCH.value,
                        severity=self._score_to_severity(score),
                        description=(
                            f"YARA match: {match.rule} — "
                            f"{match.meta.get('description', 'no description')}"
                        ),
                        location=rel_path,
                        score=score,
                    ))
            except Exception:
                pass

        return findings

    def _get_yara_rules(self):
        if not YARA_AVAILABLE or not self.rules_dir.exists():
            return None
        if self._yara_compiled is not None:
            return self._yara_compiled

        rule_files = list(self.rules_dir.glob("*.yar"))
        if not rule_files:
            return None

        try:
            self._yara_compiled = yara.compile(filepaths={
                rf.stem: str(rf) for rf in rule_files
            })
        except Exception:
            self._yara_compiled = None

        return self._yara_compiled

    def _score_to_severity(self, score: int) -> str:
        if score >= 40:
            return Severity.CRITICAL.value
        elif score >= 25:
            return Severity.HIGH.value
        elif score >= 15:
            return Severity.MEDIUM.value
        return Severity.LOW.value
