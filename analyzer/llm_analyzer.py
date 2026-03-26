"""LLM-powered code analysis to explain malware intent."""

import os
import re
from pathlib import Path
from typing import Any, Dict, List, Optional

from analyzer.models import Finding


LLM_AVAILABLE = False
try:
    from cerebras.cloud.sdk import Cerebras
    LLM_AVAILABLE = True
except ImportError:
    pass


class LLMAnalyzer:
    """Use LLM to analyze and explain detected threats."""

    SYSTEM_PROMPT = """Bạn là chuyên gia an ninh mạng. Nhiệm vụ của bạn là phân tích các đoạn mã VBA được phát hiện trong file DOCX.

QUAN TRỌNG - ĐỌC KỸ:
- Chỉ phân tích NHỮNG GÌ CÓ TRONG ĐOẠN MÃ được cung cấp
- KHÔNG được bịa đặt, tưởng tượng các hành động không có trong code
- Nếu đoạn mã chỉ có các lệnh vô hại như định dạng text, chèn hình, hiển thị thông báo -> ghi nhận là vô hại
- KHÔNG được lấy ví dụ về mã độc hay hành vi nguy hiểm nếu code không có

Cách phân tích đúng:
1. Đọc kỹ từng dòng code được cung cấp
2. Nếu chỉ có: Font settings, Shape creation, MsgBox -> ghi nhận AN TOÀN
3. Nếu có: Shell, WScript, CreateObject, PowerShell, cmd.exe -> cảnh báo NGUY HIỂM

Trả lời ngắn gọn bằng tiếng Việt."""

    API_KEY = "csk-jknhfcj9kfm2nw38jwv5m8twm4pyvp9wkmhwx3wkcm8dm3mh"
    MODEL = "llama-3.1-8b"

    def __init__(self):
        self._client = None
        self._enabled = self._load_settings()

    def _load_settings(self) -> bool:
        try:
            if not LLM_AVAILABLE:
                return False

            self._client = Cerebras(
                api_key=self.API_KEY,
            )
            return True
        except Exception as e:
            return False

    def analyze(self, extracted_dir: str, findings: List[Finding]) -> Optional[Dict[str, Any]]:
        if not self._enabled or not self._client:
            return None

        if not findings:
            return None

        code_snippets = self._extract_code(extracted_dir, findings)
        if not code_snippets:
            return None

        return self._query_llm(code_snippets, findings)

    def _extract_code(self, extracted_dir: str, findings: List[Finding]) -> str:
        snippets = []
        extracted = Path(extracted_dir)

        for f in findings:
            if f.vector not in ("VBA_MACRO", "AUTO_OPEN", "SHELL_CALL", "YARA_MATCH"):
                continue

            rel_path = f.location.replace("\\", "/")
            file_path = extracted / rel_path

            if not file_path.exists():
                continue

            try:
                content = file_path.read_bytes().decode("latin-1", errors="ignore")
                vba_parts = self._extract_vba_content(content)
                if vba_parts:
                    snippets.append(f"=== File: {rel_path} ===\n{vba_parts}")
            except (OSError, UnicodeDecodeError):
                pass

        return "\n\n".join(snippets)[:8000]

    def _extract_vba_content(self, raw: str) -> str:
        lines = raw.split("\n")
        result = []
        for line in lines:
            stripped = line.strip()
            # Skip comments
            if stripped.startswith(("'", "Rem ", "Rem", "'")):
                continue
            # Only include actual code lines
            if stripped.startswith(("Sub ", "Function ", "End Sub", "End Function", 
                                   "Dim ", "Set ", "With ", "End With",
                                   "If ", "Then", "Else", "End If",
                                   "For ", "Next", "Do ", "Loop",
                                   "Call ", "Execute", "Run")):
                result.append(stripped)
            # Include lines with dangerous keywords (but not in comments)
            elif any(kw in stripped for kw in ["Shell", "WScript", "CreateObject", "PowerShell", 
                                                 "cmd", "URLDownload", "Execute", "DownloadFile",
                                                 "SaveToFile", "Open ", "Write ", "RegWrite"]):
                if not stripped.startswith("'"):
                    result.append(stripped)
        return "\n".join(result[:150])

    def _query_llm(self, code: str, findings: List[Finding]) -> Optional[Dict[str, Any]]:
        threat_summary = "\n".join(
            f"- [{f.severity}] {f.description} (score: +{f.score})"
            for f in findings
        )

        user_prompt = f"""Phân tích đoạn mã VBA macro sau đây được phát hiện trong file DOCX độc hại:

THREATS DETECTED:
{threat_summary}

VBA CODE:
{code}

Hãy phân tích và giải thích."""

        try:
            response = self._client.chat.completions.create(
                model=self.MODEL,
                messages=[
                    {"role": "system", "content": self.SYSTEM_PROMPT},
                    {"role": "user", "content": user_prompt},
                ],
                max_tokens=2048,
            )

            msg = response.choices[0].message
            content = msg.content or ""

            if not content:
                return {"analysis": "AI tra ve rong", "reasoning": "", "model": self.MODEL}

            return {
                "analysis": content,
                "reasoning": "",
                "model": self.MODEL,
            }
        except Exception as e:
            return {"analysis": f"Loi LLM: {str(e)}", "reasoning": "", "model": self.MODEL}
