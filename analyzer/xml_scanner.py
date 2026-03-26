"""Parse document.xml — detect malicious field codes (DDE, INCLUDE, LINK, QUOTE)."""

import os
import re
from pathlib import Path
from typing import List

from lxml import etree

from .models import Finding, Severity, Vector


class XMLContentScanner:
    """Scan document.xml and supporting XML files for malicious content."""

    DDE_COMMANDS = re.compile(
        r'(DDEAUTO|DDE)\s+[^"]*?(cmd\.exe|powershell|\.exe|wscript|cscript|mshta|rundll32)',
        re.IGNORECASE,
    )
    DDE_PATTERN = re.compile(r'(DDEAUTO|DDE)\s+', re.IGNORECASE)
    INCLUDE_PATTERN = re.compile(r'INCLUDE(?:PICTURE|FIELD|TEXT)?\s+', re.IGNORECASE)
    LINK_PATTERN = re.compile(r'LINK\s+"', re.IGNORECASE)
    QUOTE_PATTERN = re.compile(r'QUOTE\s+"', re.IGNORECASE)

    def scan(self, extracted_dir: str) -> List[Finding]:
        findings: List[Finding] = []
        extracted = Path(extracted_dir)

        document_xml = extracted / "word" / "document.xml"
        if document_xml.exists():
            findings.extend(self._scan_document_xml(document_xml))

        for xml_file in extracted.rglob("*.xml"):
            findings.extend(self._scan_xml_file(xml_file))

        return findings

    def _scan_document_xml(self, path: Path) -> List[Finding]:
        findings: List[Finding] = []

        try:
            tree = etree.parse(str(path))
        except etree.XMLSyntaxError:
            return findings

        raw_text = etree.tostring(tree.getroot(), encoding="unicode")

        matches = list(self.DDE_COMMANDS.finditer(raw_text))
        for m in matches:
            findings.append(Finding(
                vector=Vector.DDE_FIELD.value,
                severity=Severity.CRITICAL.value,
                description=f"DDE command injection detected: {m.group(0)[:80]}",
                location=str(path),
                score=40,
            ))

        for m in self.DDE_PATTERN.finditer(raw_text):
            if not any(m.group(0) in found.description for found in findings):
                findings.append(Finding(
                    vector=Vector.DDE_FIELD.value,
                    severity=Severity.HIGH.value,
                    description=f"DDE field code detected: {m.group(0)}",
                    location=str(path),
                    score=30,
                ))

        for m in self.INCLUDE_PATTERN.finditer(raw_text):
            findings.append(Finding(
                vector=Vector.SUSPICIOUS_FIELD.value,
                severity=Severity.HIGH.value,
                description=f"INCLUDE field code detected",
                location=str(path),
                score=25,
            ))

        for m in self.LINK_PATTERN.finditer(raw_text):
            findings.append(Finding(
                vector=Vector.SUSPICIOUS_FIELD.value,
                severity=Severity.MEDIUM.value,
                description=f"LINK field code detected",
                location=str(path),
                score=15,
            ))

        for m in self.QUOTE_PATTERN.finditer(raw_text):
            findings.append(Finding(
                vector=Vector.SUSPICIOUS_FIELD.value,
                severity=Severity.LOW.value,
                description=f"QUOTE field code detected",
                location=str(path),
                score=10,
            ))

        return findings

    def _scan_xml_file(self, path: Path) -> List[Finding]:
        findings: List[Finding] = []
        try:
            content = path.read_text(encoding="utf-8", errors="ignore")
        except (OSError, UnicodeDecodeError):
            return findings

        if "http://schemas.microsoft.com/office/" in content:
            if self.DDE_PATTERN.search(content):
                findings.append(Finding(
                    vector=Vector.DDE_FIELD.value,
                    severity=Severity.HIGH.value,
                    description="DDE reference in XML schema",
                    location=str(path),
                    score=25,
                ))

        return findings
