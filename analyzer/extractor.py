"""Unzip DOCX, validate ZIP structure, list parts with content types."""

import os
import shutil
import tempfile
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

import lxml.etree as ET


@dataclass
class DocxPart:
    path: str
    content_type: Optional[str] = None
    size: int = 0


@dataclass
class ExtractionResult:
    temp_dir: str
    parts: List[DocxPart] = field(default_factory=list)
    content_types: Dict[str, str] = field(default_factory=dict)


class UnzipExtractor:
    """Extract and analyze DOCX (ZIP-based) file structure."""

    DOCX_MIME = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"

    def extract(self, file_path: str, output_dir: Optional[str] = None) -> ExtractionResult:
        """Extract DOCX to temp directory, return ExtractionResult with all parts."""
        file_path_obj = Path(file_path)

        if not file_path_obj.exists():
            raise FileNotFoundError(f"File not found: {file_path_obj}")

        if not zipfile.is_zipfile(file_path_obj):
            raise ValueError(f"Not a valid ZIP/DOCX file: {file_path_obj}")

        # Extract to temp dir or specified output
        if output_dir:
            temp_dir = output_dir
            os.makedirs(temp_dir, exist_ok=True)
        else:
            temp_dir = tempfile.mkdtemp(prefix="docx_analyzer_")

        with zipfile.ZipFile(file_path_obj, "r") as zf:
            zf.extractall(temp_dir)

        result = ExtractionResult(temp_dir=temp_dir)

        # Parse [Content_Types].xml
        content_types_path = Path(temp_dir) / "[Content_Types].xml"
        if content_types_path.exists():
            result.content_types = self._parse_content_types(content_types_path)

        # List all parts
        for root, dirs, files in os.walk(temp_dir):
            for fname in files:
                full_path = Path(root) / fname
                rel_path = str(full_path.relative_to(temp_dir)).replace("\\", "/")

                # Normalize path for matching
                normalized = rel_path

                part = DocxPart(
                    path=rel_path,
                    content_type=result.content_types.get(normalized),
                    size=full_path.stat().st_size,
                )

                # If no exact match, try matching by extension
                if part.content_type is None:
                    part.content_type = self._guess_content_type(normalized, result.content_types)

                result.parts.append(part)

        return result

    def cleanup(self, result: ExtractionResult):
        """Remove temp directory after analysis."""
        if result.temp_dir and os.path.exists(result.temp_dir):
            shutil.rmtree(result.temp_dir, ignore_errors=True)

    def _parse_content_types(self, path: Path) -> Dict[str, str]:
        """Parse [Content_Types].xml → map part path to content type."""
        mapping: Dict[str, str] = {}

        try:
            tree = ET.parse(str(path))
            root = tree.getroot()

            ns = {
                "ct": "http://schemas.openxmlformats.org/package/2006/content-types"
            }

            # Default extensions
            for default in root.findall("ct:Default", ns):
                ext = default.get("Extension", "").lower()
                ctype = default.get("ContentType", "")
                if ext:
                    mapping[f".{ext}"] = ctype

            # Override specific parts
            for override in root.findall("ct:Override", ns):
                part_name = override.get("PartName", "").lstrip("/")
                ctype = override.get("ContentType", "")
                if part_name:
                    mapping[part_name] = ctype

        except ET.XMLSyntaxError:
            pass

        return mapping

    def _guess_content_type(self, path: str, content_types: Dict[str, str]) -> Optional[str]:
        """Guess content type from extension using Default mappings."""
        ext = Path(path).suffix.lower()
        return content_types.get(ext)

    def validate_docx(self, file_path: str) -> bool:
        """Check if file is a valid DOCX/DOCM (has required parts)."""
        try:
            with zipfile.ZipFile(file_path, "r") as zf:
                names = zf.namelist()
                required = ["[Content_Types].xml", "word/document.xml"]
                return all(r in names for r in required)
        except (zipfile.BadZipFile, FileNotFoundError):
            return False
