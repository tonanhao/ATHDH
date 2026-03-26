# ATHDH - DOCX Malware Analyzer

Công cụ phân tích file DOCX để phát hiện malware ẩn (VBA Macro, OLE Object, Template Injection, DDE Attack, Embedded PE).

## Cài Đặt

### 1. Clone project

```bash
git clone <repository-url>
cd ATHDH
```

### 2. Tạo môi trường ảo (khuyến nghị hoặc không cần)

```bash
python -m venv venv

# Windows
venv\Scripts\activate

# Linux/Mac
source venv/bin/activate
```

### 3. Cài đặt các package

```bash
pip install -r requirements.txt
```

### 4. (Optional) Cerebras AI

Nếu muốn sử dụng phân tích AI, cài đặt:

```bash
pip install cerebras-cloud-sdk
```

## Sử Dụng

### Chế Độ 1: Terminal (Hiển thị popup kết quả)

Phân tích một file và hiện popup:
```bash
python main.py --analyze file.docx
```

### Chế Độ 2: Terminal (Scan nâng cao)

Scan một file:
```bash
python main.py scan file.docx
```

Scan với báo cáo HTML:
```bash
python main.py scan file.docx --output report.html
```

Scan thư mục:
```bash
python main.py scan ./samples/
```

Scan thư mục đệ quy:
```bash
python main.py scan ./samples/ --recursive
```

## Tích Hợp Chuột Phải (Windows)

### Cài Đặt

**Bước 1:** Mở CMD as Administrator

**Bước 2:** Chạy installer

```bash
cd C:\path\to\ATHDH
python installer.py --install
```

**Bước 3:** Sau khi cài đặt xong, click chuột phải vào bất kỳ file .docx nào sẽ thấy menu "ATHDH - Phân tích & Giải nén"

> **Lưu ý Windows 11:** Nếu không thấy menu ATHDH, hãy click "Show more options" để hiện menu đầy đủ.

### Gỡ Cài Đặt

```bash
python installer.py --uninstall
```

### Xóa thủ công (nếu lỗi quyền)

Chạy PowerShell as Administrator:

```powershell
Remove-Item -Path "HKCU:\Software\Classes\SystemFileAssociations\.docx\shell\ATHDH" -Recurse -ErrorAction SilentlyContinue
Remove-Item -Path "HKCU:\Software\Classes\SystemFileAssociations\.docm\shell\ATHDH" -Recurse -ErrorAction SilentlyContinue
Remove-Item -Path "HKCU:\Software\Classes\*\shell\ATHDH" -Recurse -ErrorAction SilentlyContinue
```

## Các Tính Năng Phân Tích

| Vector | Mô Tả |
|--------|-------|
| VBA Macro | Phát hiện VBA stream trong file |
| AutoOpen/Document_Open | Macro tự động khi mở file |
| Shell/PowerShell Call | Thực thi lệnh nguy hiểm |
| External Template URL | Template Injection (CVE-2017-0199) |
| DDEAUTO Command | DDE field code thực thi lệnh |
| Embedded PE | File thực thi nhúng trong file |
| Embedded Script | Script (.bat, .ps1, .vbs) nhúng |

## Điểm Số

| Kết Quả | Điểm |
|---------|------|
| CLEAN | < 20 |
| SUSPICIOUS | 20 - 59 |
| MALICIOUS | >= 60 |

## Cấu Trúc Thư Mục

```
ATHDH/
├── main.py              # Entry point
├── gui.py               # GUI interface
├── installer.py         # Shell integration installer
├── requirements.txt     # Python packages
├── analyzer/            # Các module phân tích
│   ├── core.py          # Orchestrator
│   ├── extractor.py     # Giải nén ZIP
│   ├── ole_analyzer.py  # Phân tích VBA
│   ├── yara_scanner.py  # Pattern matching
│   └── llm_analyzer.py  # Phân tích AI
├── rules/               # YARA rules
├── samples/             # File mẫu test
└── tests/               # Unit tests
```

## Xử Lý Lỗi

### Lỗi "Access is denied" khi cài đặt shell integration

- Chạy CMD as Administrator
- Hoặc xóa thủ công registry như hướng dẫn trên

### Lỗi "No module named 'cerebras'"

```bash
pip install cerebras-cloud-sdk
```

### YARA không cài được

Tool vẫn hoạt động với pattern-based scanner, không cần YARA.

## Testing

```bash
pytest tests/ -v
pytest tests/ --cov=analyzer --cov-report=term-missing
```

## Giấy Phép

Dự án học thuật - An toàn hệ thống