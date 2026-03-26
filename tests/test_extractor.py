"""Tests for extractor.py — UnzipExtractor."""

import os
import tempfile
from pathlib import Path

import pytest

from analyzer.extractor import UnzipExtractor


@pytest.fixture
def extractor():
    return UnzipExtractor()


@pytest.fixture
def sample_docx():
    """Path to clean_sample.docx."""
    return os.path.join(os.path.dirname(__file__), "..", "samples", "clean_sample.docx")


class TestValidateDocx:
    def test_valid_docx(self, extractor, sample_docx):
        assert extractor.validate_docx(sample_docx) is True

    def test_nonexistent_file(self, extractor):
        assert extractor.validate_docx("nonexistent.docx") is False

    def test_not_a_zip(self, extractor, tmp_path):
        fake = tmp_path / "fake.docx"
        fake.write_text("not a zip")
        assert extractor.validate_docx(str(fake)) is False


class TestExtract:
    def test_extract_returns_parts(self, extractor, sample_docx):
        result = extractor.extract(sample_docx)
        assert len(result.parts) > 0
        assert result.temp_dir is not None
        extractor.cleanup(result)

    def test_extract_has_content_types(self, extractor, sample_docx):
        result = extractor.extract(sample_docx)
        assert len(result.content_types) > 0
        extractor.cleanup(result)

    def test_extract_finds_document_xml(self, extractor, sample_docx):
        result = extractor.extract(sample_docx)
        paths = [p.path for p in result.parts]
        assert any("document.xml" in p for p in paths)
        extractor.cleanup(result)

    def test_extract_nonexistent_raises(self, extractor):
        with pytest.raises(FileNotFoundError):
            extractor.extract("nonexistent.docx")

    def test_extract_bad_zip_raises(self, extractor, tmp_path):
        fake = tmp_path / "bad.docx"
        fake.write_text("not zip")
        with pytest.raises(ValueError):
            extractor.extract(str(fake))
