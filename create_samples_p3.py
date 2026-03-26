"""Create DOCX sample with VBA macro (harmless) for testing."""

import io
import os
import zipfile

SAMPLES_DIR = os.path.join(os.path.dirname(__file__), "samples")


def create_vba_sample():
    OUTPUT = os.path.join(SAMPLES_DIR, "macro_sample.docx")

    vba_content = (
        b"Attribute VB_Name = \"Module1\"\n"
        b"Sub AutoOpen()\n"
        b"    Shell \"calc.exe\"\n"
        b"End Sub\n"
        b"Sub Document_Open()\n"
        b"    Shell \"notepad.exe\"\n"
        b"End Sub\n"
    )

    vba_project = create_minimal_vba_project(vba_content)

    CONTENT_TYPES = b"""\
<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Default Extension="bin" ContentType="application/vnd.ms-office.vbaProject"/>
  <Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
  <Override PartName="/word/vbaProject.bin" ContentType="application/vnd.ms-office.vbaProject"/>
</Types>"""

    ROOT_RELS = b"""\
<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>
</Relationships>"""

    DOC_RELS = b"""\
<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/vbaProject" Target="vbaProject.bin"/>
</Relationships>"""

    DOCUMENT = b"""\
<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:body>
    <w:p>
      <w:r>
        <w:t>Document with VBA macro - AutoOpen demo</w:t>
      </w:r>
    </w:p>
  </w:body>
</w:document>"""

    with zipfile.ZipFile(OUTPUT, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", CONTENT_TYPES)
        zf.writestr("_rels/.rels", ROOT_RELS)
        zf.writestr("word/_rels/document.xml.rels", DOC_RELS)
        zf.writestr("word/document.xml", DOCUMENT)
        zf.writestr("word/vbaProject.bin", vba_project)

    print(f"Created: {OUTPUT} ({os.path.getsize(OUTPUT)} bytes)")


def create_minimal_vba_project(vba_code: bytes) -> bytes:
    return create_fallback_vba(vba_code)


def create_fallback_vba(vba_code: bytes) -> bytes:
    """Fallback: return raw VBA code with OLE-like header for detection."""
    header = (
        b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1"
        b"\x00\x00\x00\x00\x00\x00\x00\x00"
        b"\x00\x00\x00\x00\x00\x00\x00\x00"
        b"\x3E\x00\x03\x00\xFE\xFF\x09\x00"
    )
    return header + vba_code


def create_embedded_pe_sample():
    OUTPUT = os.path.join(SAMPLES_DIR, "embedded_pe_sample.docx")

    pe_offset = 0x40
    dos_header = b"MZ" + b"\x90" * 58
    dos_header = dos_header[:60] + (pe_offset).to_bytes(4, "little")
    assert len(dos_header) == 64, f"Header size {len(dos_header)}, expected 64"
    pe_sig = b"PE\x00\x00"
    pe_header = pe_sig + b"\x64\x86\x00\x00" + b"\x00" * 100
    pe_content = dos_header + pe_header

    CONTENT_TYPES = b"""\
<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
  <Override PartName="/word/embeddings/oleObject1.bin" ContentType="application/vnd.openxmlformats-officedocument.oleObject"/>
</Types>"""

    ROOT_RELS = b"""\
<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>
  <Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/oleObject" Target="word/embeddings/oleObject1.bin"/>
</Relationships>"""

    DOCUMENT = b"""\
<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:body>
    <w:p>
      <w:r>
        <w:t>Document with embedded object</w:t>
      </w:r>
    </w:p>
  </w:body>
</w:document>"""

    os.makedirs(os.path.join(SAMPLES_DIR, "word", "embeddings"), exist_ok=True)

    with zipfile.ZipFile(OUTPUT, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", CONTENT_TYPES)
        zf.writestr("_rels/.rels", ROOT_RELS)
        zf.writestr("word/document.xml", DOCUMENT)
        zf.writestr("word/embeddings/oleObject1.bin", pe_content)

    print(f"Created: {OUTPUT} ({os.path.getsize(OUTPUT)} bytes)")


def create_embedded_script_sample():
    OUTPUT = os.path.join(SAMPLES_DIR, "embedded_script_sample.docx")

    script_content = b"@echo off\necho hacked\n"

    CONTENT_TYPES = b"""\
<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
</Types>"""

    ROOT_RELS = b"""\
<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>
</Relationships>"""

    DOCUMENT = b"""\
<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:body>
    <w:p><w:r><w:t>Script embedding test</w:t></w:r></w:p>
  </w:body>
</w:document>"""

    with zipfile.ZipFile(OUTPUT, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", CONTENT_TYPES)
        zf.writestr("_rels/.rels", ROOT_RELS)
        zf.writestr("word/document.xml", DOCUMENT)
        zf.writestr("word/embeddings/script.bat", script_content)

    print(f"Created: {OUTPUT} ({os.path.getsize(OUTPUT)} bytes)")


def main():
    os.makedirs(SAMPLES_DIR, exist_ok=True)
    create_vba_sample()
    create_embedded_pe_sample()
    create_embedded_script_sample()
    print("All Phase 3 samples created.")


if __name__ == "__main__":
    main()
