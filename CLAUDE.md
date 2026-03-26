# DOCX Malware Analyzer — Project Plan

## Tổng quan đề tài

**Tên đồ án:** Xây dựng công cụ phân tích file format độc quyền để phát hiện malware ẩn  
**Môn học:** An toàn hệ điều hành và ngôn ngữ lập trình  
**Nhóm:** 2–3 người  
**Ngôn ngữ chính:** Python 3.11+  
**Format mục tiêu:** DOCX (Office Open XML — Microsoft proprietary format)

---

## Bối cảnh & Vấn đề

DOCX là format độc quyền của Microsoft (OOXML), được chuẩn hóa một phần bởi ISO 29500 nhưng phần lớn đặc tả vẫn do Microsoft kiểm soát. Cấu trúc thực chất là một ZIP archive chứa nhiều file XML và binary stream — điều này tạo ra nhiều attack surface ẩn mà người dùng thông thường không nhìn thấy.

**Các vector tấn công chính cần detect:**

1. **VBA Macro** — code Visual Basic ẩn trong OLE stream, chạy tự động khi mở file (`AutoOpen`, `Document_Open`)
2. **OLE Embedded Object** — nhúng file `.exe`, `.dll`, `.ps1` bên trong document
3. **External Template Injection** — file `.rels` trỏ đến URL bên ngoài để tải macro từ xa
4. **Malicious Field Codes** — `DDEAUTO`, `INCLUDE`, `LINK` trong `document.xml` có thể execute command
5. **Suspicious Metadata** — author, revision count bất thường trong `docProps/core.xml`

---

## Kiến trúc hệ thống

```
input: suspicious.docx
            │
            ▼
┌───────────────────────────────────────┐
│           DocxAnalyzer (core)         │
│                                       │
│  ┌─────────────────────────────────┐  │
│  │  1. UnzipExtractor              │  │
│  │     Giải nén ZIP, liệt kê parts │  │
│  └──────────────┬──────────────────┘  │
│                 │                     │
│  ┌──────────────▼──────────────────┐  │
│  │  2. RelationshipScanner         │  │
│  │     Parse .rels → detect URL    │  │
│  └──────────────┬──────────────────┘  │
│                 │                     │
│  ┌──────────────▼──────────────────┐  │
│  │  3. XMLContentScanner           │  │
│  │     Parse document.xml          │  │
│  │     → Field codes, DDE, links   │  │
│  └──────────────┬──────────────────┘  │
│                 │                     │
│  ┌──────────────▼──────────────────┐  │
│  │  4. OLEMacroAnalyzer            │  │
│  │     Extract VBA stream          │  │
│  │     → Deobfuscate + classify    │  │
│  └──────────────┬──────────────────┘  │
│                 │                     │
│  ┌──────────────▼──────────────────┐  │
│  │  5. EmbeddedObjectDetector      │  │
│  │     Scan embedded parts         │  │
│  │     → PE header, script sig     │  │
│  └──────────────┬──────────────────┘  │
│                 │                     │
│  ┌──────────────▼──────────────────┐  │
│  │  6. YARAScanner                 │  │
│  │     Chạy YARA rules toàn bộ     │  │
│  └──────────────┬──────────────────┘  │
└────────────────┬──────────────────────┘
                 │
                 ▼
        ReportGenerator
   CLEAN / SUSPICIOUS / MALICIOUS
   + chi tiết từng finding
```

---

## Cấu trúc thư mục

```
ATHDH/
│
├── CLAUDE.md                   ← file này
├── README.md
├── requirements.txt
│
├── analyzer/
│   ├── __init__.py
│   ├── core.py                 ← DocxAnalyzer orchestrator
│   ├── extractor.py            ← UnzipExtractor
│   ├── relationship_scanner.py ← External URL detection
│   ├── xml_scanner.py          ← Field codes, DDE
│   ├── ole_analyzer.py         ← VBA macro extraction
│   ├── embedded_detector.py    ← PE header, scripts
│   └── yara_scanner.py         ← YARA rule engine
│
├── rules/
│   ├── vba_suspicious.yar      ← Rules cho VBA
│   ├── pe_header.yar           ← Rules cho embedded PE
│   ├── dde_attack.yar          ← Rules cho DDE
│   └── obfuscation.yar         ← Rules cho obfuscated code
│
├── report/
│   ├── __init__.py
│   ├── generator.py            ← Tổng hợp kết quả
│   └── templates/
│       ├── report.html         ← HTML report template
│       └── report.json.tpl     ← JSON output template
│
├── samples/                    ← File mẫu để test (KHÔNG commit file độc hại thật)
│   ├── clean_sample.docx
│   ├── macro_sample.docx       ← Tự tạo macro vô hại để demo
│   └── dde_sample.docx
│
├── tests/
│   ├── test_extractor.py
│   ├── test_relationship_scanner.py
│   ├── test_xml_scanner.py
│   ├── test_ole_analyzer.py
│   ├── test_embedded_detector.py
│   └── test_yara_scanner.py
│
└── main.py                     ← CLI entry point
```

---

## Kế hoạch theo Phase

### Phase 1 — Foundation (Tuần 1–2)
**Mục tiêu:** Hiểu cấu trúc DOCX, dựng skeleton project

Công việc:
- Đọc OOXML spec, mổ xẻ một file DOCX bằng tay (unzip, xem từng file XML)
- Setup project: virtual env, `requirements.txt`, cấu trúc thư mục
- Viết `extractor.py`: giải nén DOCX, validate ZIP structure, liệt kê parts
- Parse `[Content_Types].xml` để identify từng part type
- Viết test skeleton cho tất cả modules
- Tạo `clean_sample.docx` làm baseline

Deliverable: Project chạy được, unzip và list parts của bất kỳ DOCX nào

---

### Phase 2 — XML & Relationship Analysis (Tuần 3)
**Mục tiêu:** Detect các threat vector trong XML layer

Công việc:
- Viết `relationship_scanner.py`: parse tất cả `.rels` file, flag external URL → detect Template Injection
- Viết `xml_scanner.py`: parse `word/document.xml`, tìm field codes độc hại (`DDEAUTO`, `INCLUDE`, `LINK`, `QUOTE`)
- Parse `docProps/core.xml`: extract metadata, flag revision count bất thường, author lạ
- Định nghĩa `Finding` dataclass: `vector`, `severity`, `description`, `location`, `score`

Deliverable: Detect được CVE-2017-0199 (Template Injection) trên sample file

---

### Phase 3 — OLE/VBA & Binary Analysis (Tuần 4–5)
**Mục tiêu:** Detect threat vector trong binary layer

Công việc:
- Viết `ole_analyzer.py`: dùng `oletools` extract VBA stream từ `word/vbaProject.bin`
- Phân loại macro: tìm `AutoOpen`, `Document_Open`, `Shell`, `WScript`, `PowerShell`
- Deobfuscate macro đơn giản: detect string concatenation, `Chr()` encoding
- Viết `embedded_detector.py`: scan embedded parts tìm PE magic bytes (`MZ` / `4D5A`)
- Detect embedded script files (`.ps1`, `.bat`, `.vbs`) qua extension và content signature
- Tạo `macro_sample.docx` với VBA macro vô hại để test

Deliverable: Detect được VBA AutoOpen + Shell call, extract macro ra file `.vba`

---

### Phase 4 — YARA Engine (Tuần 6)
**Mục tiêu:** Thêm lớp detection dựa trên pattern matching

Công việc:
- Viết YARA rules: `vba_suspicious.yar`, `pe_header.yar`, `dde_attack.yar`, `obfuscation.yar`
- Viết `yara_scanner.py`: chạy tất cả rules lên từng extracted file
- Tích hợp YARA findings vào `Finding` objects với score tương ứng
- Test rules với các sample đã tạo, tinh chỉnh để giảm false positive

Deliverable: YARA scan chạy được, match đúng trên các sample

---

### Phase 5 — Integration & Report (Tuần 7)
**Mục tiêu:** Gắn kết tất cả modules, xuất kết quả

Công việc:
- Viết `core.py`: orchestrator chạy tuần tự tất cả 6 module, gom findings
- Implement scoring system, tính verdict: `CLEAN / SUSPICIOUS / MALICIOUS`
- Viết `report/generator.py`: tổng hợp findings thành HTML report và JSON output
- Viết `main.py`: CLI với `argparse`, support scan file đơn và thư mục
- Tạo `dde_sample.docx` để hoàn thiện bộ test

Deliverable: `python main.py scan file.docx` chạy end-to-end ra HTML report

---

### Phase 6 — Testing, Polish & Demo (Tuần 8)
**Mục tiêu:** Đảm bảo chất lượng, chuẩn bị bảo vệ

Công việc:
- Viết unit tests đủ cho tất cả modules (`pytest`)
- Fix bug, tinh chỉnh scoring để giảm false positive/negative
- Hoàn thiện HTML report template: đẹp, rõ ràng, highlight từng finding
- Viết báo cáo đồ án
- Chuẩn bị demo script (xem phần Demo Plan bên dưới)

Deliverable: Project hoàn chỉnh, test coverage > 80%, báo cáo + demo ready

---

## Threat Model & Severity Levels

```
CLEAN       Không phát hiện dấu hiệu nào đáng ngờ
SUSPICIOUS  Có dấu hiệu nhưng chưa chắc chắn là độc hại
            (ví dụ: macro không có AutoOpen, external URL bình thường)
MALICIOUS   Phát hiện ít nhất 1 indicator rõ ràng
            (ví dụ: AutoOpen + Shell call, embedded PE, DDE command)
```

**Scoring system:**

| Finding | Điểm |
|---|---|
| VBA macro tồn tại | +10 |
| AutoOpen / Document_Open | +30 |
| Shell / WScript / PowerShell trong macro | +40 |
| External template URL | +35 |
| DDEAUTO field code | +40 |
| Embedded PE (MZ header) | +50 |
| Embedded script file | +35 |
| YARA rule match | +20 đến +50 tùy rule |
| Metadata bất thường | +5 |

`< 20` → CLEAN | `20–59` → SUSPICIOUS | `≥ 60` → MALICIOUS

---

## Stack kỹ thuật

```
# Core parsing
zipfile          ← built-in, giải nén DOCX
lxml             ← parse XML nhanh hơn xml.etree
construct        ← parse binary structure (OLE, PE header)
oletools         ← extract VBA macro (olevba, mraptor)

# YARA
yara-python      ← chạy YARA rules

# Report
jinja2           ← render HTML report
rich             ← terminal output đẹp

# Testing
pytest
pytest-cov
```

---

## YARA Rules mẫu

```yara
// rules/vba_suspicious.yar
rule VBA_AutoExec_Shell {
    meta:
        description = "VBA macro với AutoOpen gọi Shell"
        severity = "HIGH"
    strings:
        $auto1 = "AutoOpen" nocase
        $auto2 = "Document_Open" nocase
        $shell1 = "Shell(" nocase
        $shell2 = "WScript.Shell" nocase
        $shell3 = "PowerShell" nocase
    condition:
        any of ($auto*) and any of ($shell*)
}

// rules/dde_attack.yar
rule DDE_Command_Injection {
    meta:
        description = "DDE field code có thể execute command"
        severity = "HIGH"
    strings:
        $dde1 = "DDEAUTO" nocase
        $dde2 = "DDE " nocase
        $cmd  = "cmd.exe" nocase
        $ps   = "powershell" nocase
    condition:
        any of ($dde*) and any of ($cmd, $ps)
}

// rules/pe_header.yar
rule Embedded_PE_Executable {
    meta:
        description = "File PE (executable) nhúng bên trong"
        severity = "CRITICAL"
    strings:
        $mz = { 4D 5A }         // MZ header
        $pe = { 50 45 00 00 }   // PE signature
    condition:
        $mz at 0 and for any i in (0x3C..0x200) : ($pe at i)
}
```

---

## CLI Usage

```bash
# Scan một file
python main.py scan suspicious.docx

# Scan với HTML report
python main.py scan suspicious.docx --output report.html

# Scan thư mục
python main.py scan ./samples/ --recursive

# Verbose mode (show từng finding)
python main.py scan suspicious.docx --verbose

# JSON output (dùng cho integration)
python main.py scan suspicious.docx --format json
```

**Output mẫu trên terminal:**
```
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  DOCX Analyzer v1.0
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  File    : suspicious.docx
  Size    : 48.3 KB
  Result  : ⛔ MALICIOUS (score: 120)
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

  Findings:
  [CRITICAL +50] Embedded PE executable detected in embeddings/oleObject1.bin
  [HIGH     +40] VBA AutoOpen calls Shell() → possible code execution
  [HIGH     +30] AutoOpen / Document_Open macro present
  [MEDIUM   +20] YARA match: VBA_AutoExec_Shell

  Extracted macro saved to: output/macro_dump.vba
  Full report: output/report.html
```

---

## Timeline tóm tắt

| Tuần | Phase | Deliverable chính |
|---|---|---|
| 1–2 | Phase 1 — Foundation | Unzip + list parts DOCX |
| 3 | Phase 2 — XML Analysis | Detect Template Injection, DDE |
| 4–5 | Phase 3 — OLE/Binary | Detect VBA macro, embedded PE |
| 6 | Phase 4 — YARA | Pattern matching engine |
| 7 | Phase 5 — Integration | CLI + HTML report end-to-end |
| 8 | Phase 6 — Polish | Tests, báo cáo, demo |

---

## Demo Plan

**Slide 1 — Vấn đề:** Mở `macro_sample.docx` trên Windows → thấy file bình thường
**Slide 2 — Tấn công:** Hex editor show VBA stream ẩn bên trong ZIP
**Slide 3 — Tool chạy:** `python main.py scan macro_sample.docx --verbose`
**Slide 4 — Kết quả:** Terminal output + HTML report highlight đúng chỗ độc hại
**Slide 5 — So sánh:** Chạy lại với `clean_sample.docx` → CLEAN

---

## Tài liệu tham khảo

- OOXML Spec: https://www.ecma-international.org/publications-and-standards/standards/ecma-376/
- oletools: https://github.com/decalage2/oletools
- YARA docs: https://yara.readthedocs.io/
- construct: https://construct.readthedocs.io/
- CVE references: CVE-2017-11882 (Equation Editor), CVE-2017-0199 (Template Injection)
