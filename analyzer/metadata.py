"""Extract and analyze metadata from docProps/core.xml."""

from pathlib import Path
from typing import List

from lxml import etree

from .models import Finding, Severity, Vector


class MetadataAnalyzer:
    """Extract and flag suspicious metadata in DOCX files."""

    SUSPICIOUS_REVISION_THRESHOLD = 10

    def scan(self, extracted_dir: str) -> List[Finding]:
        findings: List[Finding] = []
        core_props = Path(extracted_dir) / "docProps" / "core.xml"

        if not core_props.exists():
            return findings

        try:
            tree = etree.parse(str(core_props))
        except etree.XMLSyntaxError:
            return findings

        ns = {
            "cp": "http://schemas.openxmlformats.org/package/2006/metadata/core-properties",
            "dc": "http://purl.org/dc/elements/1.1/",
            "dcterms": "http://purl.org/dc/terms/",
        }

        creator = tree.findtext(".//dc:creator", "", ns)
        last_mod = tree.findtext(".//cp:lastModifiedBy", "", ns)
        rev_count = tree.findtext(".//cp:revision", "", ns)
        title = tree.findtext(".//dc:title", "", ns)
        subject = tree.findtext(".//dc:subject", "", ns)

        if rev_count:
            try:
                rev = int(rev_count)
                if rev > self.SUSPICIOUS_REVISION_THRESHOLD:
                    findings.append(Finding(
                        vector=Vector.METADATA_ANOMALY.value,
                        severity=Severity.LOW.value,
                        description=f"Suspicious high revision count: {rev}",
                        location="docProps/core.xml",
                        score=5,
                    ))
            except ValueError:
                pass

        suspicious_keywords = ["malware", "payload", "exploit", "pwned", "hacked"]
        all_text = " ".join(
            filter(None, [creator, last_mod, title, subject])
        ).lower()

        if any(kw in all_text for kw in suspicious_keywords):
            findings.append(Finding(
                vector=Vector.METADATA_ANOMALY.value,
                severity=Severity.MEDIUM.value,
                description=f"Suspicious keyword in metadata: {all_text[:100]}",
                location="docProps/core.xml",
                score=10,
            ))

        return findings
