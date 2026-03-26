"""Tests for metadata.py — suspicious metadata detection."""

import os
import tempfile

import pytest

from analyzer.metadata import MetadataAnalyzer


@pytest.fixture
def analyzer():
    return MetadataAnalyzer()


class TestMetadataAnalyzer:
    def test_scan_clean_returns_empty(self, analyzer):
        td = tempfile.mkdtemp()
        os.makedirs(os.path.join(td, "docProps"), exist_ok=True)
        core = b"""\
<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties"
  xmlns:dc="http://purl.org/dc/elements/1.1/">
  <dc:creator>Normal User</dc:creator>
  <cp:revision>2</cp:revision>
</cp:coreProperties>"""
        with open(os.path.join(td, "docProps", "core.xml"), "wb") as f:
            f.write(core)
        findings = analyzer.scan(td)
        assert findings == []

    def test_detects_high_revision_count(self, analyzer):
        td = tempfile.mkdtemp()
        os.makedirs(os.path.join(td, "docProps"), exist_ok=True)
        core = b"""\
<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties">
  <cp:revision>15</cp:revision>
</cp:coreProperties>"""
        with open(os.path.join(td, "docProps", "core.xml"), "wb") as f:
            f.write(core)
        findings = analyzer.scan(td)
        assert any(f.vector == "METADATA_ANOMALY" for f in findings)

    def test_detects_suspicious_keywords(self, analyzer):
        td = tempfile.mkdtemp()
        os.makedirs(os.path.join(td, "docProps"), exist_ok=True)
        core = b"""\
<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties"
  xmlns:dc="http://purl.org/dc/elements/1.1/">
  <dc:title>Malware Payload Document</dc:title>
  <dc:creator>exploit_builder</dc:creator>
</cp:coreProperties>"""
        with open(os.path.join(td, "docProps", "core.xml"), "wb") as f:
            f.write(core)
        findings = analyzer.scan(td)
        assert any(f.vector == "METADATA_ANOMALY" for f in findings)
