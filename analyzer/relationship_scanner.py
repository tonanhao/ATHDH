"""Scan .rels files for external URLs — detect Template Injection."""

import os
from pathlib import Path
from typing import List

from lxml import etree

from .models import Finding, Severity, Vector


class RelationshipScanner:
    """Parse all .rels files in extracted DOCX to detect external URLs."""

    SUSPICIOUS_TYPES = [
        "http://schemas.openxmlformats.org/officeDocument/2006/relationships/attachedTemplate",
    ]

    def scan(self, extracted_dir: str) -> List[Finding]:
        findings: List[Finding] = []
        extracted = Path(extracted_dir)

        for rels_file in extracted.rglob("*.rels"):
            findings.extend(self._parse_rels(rels_file, extracted))

        return findings

    def _parse_rels(self, rels_path: Path, extracted: Path) -> List[Finding]:
        findings: List[Finding] = []
        rel_path = str(rels_path.relative_to(extracted))

        try:
            tree = etree.parse(str(rels_path))
        except etree.XMLSyntaxError:
            return findings

        ns = {"rel": "http://schemas.openxmlformats.org/package/2006/relationships"}

        for rel in tree.findall(".//rel:Relationship", ns):
            target = rel.get("Target", "")
            rel_type = rel.get("Type", "")
            rel_id = rel.get("Id", "")

            if self._is_external_url(target):
                location = f"{rel_path} (Id={rel_id})"

                if rel_type in self.SUSPICIOUS_TYPES:
                    findings.append(Finding(
                        vector=Vector.TEMPLATE_INJECTION.value,
                        severity=Severity.CRITICAL.value,
                        description=f"External template injection detected: {target}",
                        location=location,
                        score=35,
                    ))
                else:
                    findings.append(Finding(
                        vector=Vector.EXTERNAL_URL.value,
                        severity=Severity.MEDIUM.value,
                        description=f"External URL in relationship: {target}",
                        location=location,
                        score=20,
                    ))

        return findings

    def _is_external_url(self, target: str) -> bool:
        """Check if target is an external URL (http/https/file)."""
        target_lower = target.lower().strip()
        return target_lower.startswith(("http://", "https://", "file://", "\\\\"))
