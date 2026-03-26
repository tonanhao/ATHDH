"""DocxAnalyzer orchestrator — coordinate all scanning modules."""

from pathlib import Path
from typing import List

from .extractor import UnzipExtractor
from .relationship_scanner import Finding, RelationshipScanner
from .xml_scanner import XMLContentScanner
from .metadata import MetadataAnalyzer
from .ole_analyzer import OLEMacroAnalyzer
from .embedded_detector import EmbeddedObjectDetector
from .yara_scanner import YARAScanner


VERDICT_THRESHOLDS = {
    "CLEAN": 20,
    "SUSPICIOUS": 60,
}


class DocxAnalyzer:
    def __init__(self):
        self.extractor = UnzipExtractor()
        self.relationship_scanner = RelationshipScanner()
        self.xml_scanner = XMLContentScanner()
        self.metadata_analyzer = MetadataAnalyzer()
        self.ole_analyzer = OLEMacroAnalyzer()
        self.embedded_detector = EmbeddedObjectDetector()
        self.yara_scanner = YARAScanner()

    def analyze(self, file_path: str) -> dict:
        """Run full analysis pipeline on a DOCX file."""
        fp = Path(file_path)

        if not self.extractor.validate_docx(str(fp)):
            raise ValueError(f"Invalid DOCX file: {fp}")

        extraction = self.extractor.extract(str(fp))

        try:
            findings: List[Finding] = []
            findings.extend(self.relationship_scanner.scan(extraction.temp_dir))
            findings.extend(self.xml_scanner.scan(extraction.temp_dir))
            findings.extend(self.metadata_analyzer.scan(extraction.temp_dir))
            findings.extend(self.ole_analyzer.analyze(extraction.temp_dir))
            findings.extend(self.embedded_detector.detect(extraction.temp_dir))
            findings.extend(self.yara_scanner.scan(extraction.temp_dir))

            total_score = sum(f.score for f in findings)
            verdict = self._compute_verdict(total_score)

            return {
                "file": str(fp),
                "file_size": fp.stat().st_size,
                "score": total_score,
                "verdict": verdict,
                "findings": findings,
                "parts": extraction.parts,
            }
        finally:
            self.extractor.cleanup(extraction)

    def _compute_verdict(self, score: int) -> str:
        if score < VERDICT_THRESHOLDS["CLEAN"]:
            return "CLEAN"
        elif score < VERDICT_THRESHOLDS["SUSPICIOUS"]:
            return "SUSPICIOUS"
        return "MALICIOUS"
