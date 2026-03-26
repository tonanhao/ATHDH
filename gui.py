"""GUI for DOCX Malware Analyzer - Tkinter interface."""
# -*- coding: utf-8 -*-
import sys
import io

if sys.platform == 'win32':
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8')
    sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding='utf-8')

import os
import threading
import tkinter as tk
from tkinter import ttk, messagebox, scrolledtext, filedialog
from pathlib import Path
import tempfile

from analyzer.core import DocxAnalyzer
from analyzer.extractor import UnzipExtractor
from analyzer.llm_analyzer import LLMAnalyzer


class DocxAnalyzerGUI:
    def __init__(self, root):
        self.root = root
        self.root.title("ATHDH - DOCX Malware Analyzer")
        self.root.geometry("750x750")
        self.root.resizable(True, True)
        
        self.analyzer = DocxAnalyzer()
        self.extractor = UnzipExtractor()
        self.current_result = None
        self.extract_dir = None
        
        self._setup_styles()
        self._create_widgets()
        self._center_window()
        
    def _setup_styles(self):
        style = ttk.Style()
        style.theme_use('clam')
        
        style.configure('Title.TLabel', font=('Segoe UI', 16, 'bold'), foreground='#2c3e50')
        style.configure('Result.TLabel', font=('Segoe UI', 24, 'bold'))
        style.configure('Clean.TLabel', foreground='#27ae60')
        style.configure('Suspicious.TLabel', foreground='#f39c12')
        style.configure('Malicious.TLabel', foreground='#e74c3c')
        
    def _center_window(self):
        self.root.update_idletasks()
        width = self.root.winfo_width()
        height = self.root.winfo_height()
        x = (self.root.winfo_screenwidth() // 2) - (width // 2)
        y = (self.root.winfo_screenheight() // 2) - (height // 2)
        self.root.geometry(f'{width}x{height}+{x}+{y}')
        
    def _create_widgets(self):
        main_frame = ttk.Frame(self.root, padding="20")
        main_frame.pack(fill=tk.BOTH, expand=True)
        
        title = ttk.Label(main_frame, text="🔍 ATHDH - DOCX Malware Analyzer", style='Title.TLabel')
        title.pack(pady=(0, 20))
        
        file_frame = ttk.Frame(main_frame)
        file_frame.pack(fill=tk.X, pady=(0, 15))
        
        ttk.Label(file_frame, text="📁 Chọn file DOCX:").pack(anchor=tk.W)
        
        self.file_entry = ttk.Entry(file_frame, font=('Segoe UI', 11))
        self.file_entry.pack(fill=tk.X, pady=(5, 10))
        
        btn_frame = ttk.Frame(file_frame)
        btn_frame.pack(fill=tk.X)
        
        ttk.Button(btn_frame, text="📂 Chọn File", command=self.select_file).pack(side=tk.LEFT, padx=(0, 10))
        ttk.Button(btn_frame, text="▶️ Phân Tích Ngay", command=self.analyze_file).pack(side=tk.LEFT, padx=(0, 10))
        
        self.status_label = ttk.Label(main_frame, text="Sẵn sàng", foreground='#7f8c8d')
        self.status_label.pack(anchor=tk.W, pady=(0, 10))
        
        self.progress = ttk.Progressbar(main_frame, mode='indeterminate')
        self.progress.pack(fill=tk.X, pady=(0, 10))
        
        result_frame = ttk.LabelFrame(main_frame, text=" Kết Quả Phân Tích ", padding="15")
        result_frame.pack(fill=tk.BOTH, expand=True, pady=(0, 10))
        
        self.result_label = ttk.Label(result_frame, text="Chưa có kết quả", 
                                        font=('Segoe UI', 14), foreground='#95a5a6')
        self.result_label.pack(pady=(0, 10))
        
        self.findings_text = scrolledtext.ScrolledText(result_frame, height=12, 
                                                         font=('Consolas', 10), wrap=tk.WORD)
        self.findings_text.pack(fill=tk.BOTH, expand=True)
        
        self.friendly_msg = ttk.Label(result_frame, text="", font=('Segoe UI', 11, 'italic'),
                                       foreground='#34495e', wraplength=600, justify=tk.CENTER)
        self.friendly_msg.pack(pady=(10, 0))
        
        action_frame = ttk.Frame(main_frame)
        action_frame.pack(fill=tk.X, pady=(10, 0))
        
        self.extract_btn = ttk.Button(action_frame, text="📦 Giải Nén File", 
                                        command=self.extract_current_file, state=tk.DISABLED)
        self.extract_btn.pack(side=tk.LEFT, padx=(0, 10))
        
        ttk.Button(action_frame, text="📋 Copy Kết Quả", command=self.copy_result).pack(side=tk.LEFT, padx=(0, 10))
        
    def select_file(self):
        from tkinter import filedialog
        filename = filedialog.askopenfilename(
            title="Chọn file DOCX",
            filetypes=[("DOCX files", "*.docx *.docm"), ("All files", "*.*")]
        )
        if filename:
            self.file_entry.delete(0, tk.END)
            self.file_entry.insert(0, filename)
            
    def analyze_file(self):
        file_path = self.file_entry.get().strip()
        
        if not file_path:
            messagebox.showwarning("Cảnh báo", "Vui lòng chọn file DOCX!")
            return
            
        if not os.path.exists(file_path):
            messagebox.showerror("Lỗi", "File không tồn tại!")
            return
            
        if not file_path.lower().endswith(('.docx', '.docm')):
            messagebox.showwarning("Cảnh báo", "Vui chọn file .docx hoặc .docm!")
            return
            
        self._run_analysis(file_path)
        
    def _run_analysis(self, file_path):
        self.progress.pack(fill=tk.X)
        self.progress.start()
        self.status_label.config(text="🔄 Đang phân tích...", foreground='#3498db')
        self.result_label.config(text="...")
        self.findings_text.delete(1.0, tk.END)
        self.friendly_msg.config(text="")
        self.extract_btn.config(state=tk.DISABLED)
        
        threading.Thread(target=self._analysis_worker, args=(file_path,), daemon=True).start()
        
    def _analysis_worker(self, file_path):
        try:
            result = self.analyzer.analyze(file_path)
            self.current_result = result
            
            self.root.after(0, lambda: self._display_result(result))
            
        except Exception as e:
            self.root.after(0, lambda: self._show_error(str(e)))
            
    def _display_result(self, result):
        self.progress.stop()
        self.progress.pack_forget()
        
        verdict = result['verdict']
        score = result['score']
        
        verdict_text = {
            'CLEAN': '✅ AN TOÀN',
            'SUSPICIOUS': '⚠️ NGHI NGỜ',
            'MALICIOUS': '🚨 NGUY HIỂM'
        }
        
        verdict_color = {
            'CLEAN': '#27ae60',
            'SUSPICIOUS': '#f39c12', 
            'MALICIOUS': '#e74c3c'
        }
        
        self.result_label.config(
            text=f"{verdict_text[verdict]} (Điểm: {score})",
            foreground=verdict_color[verdict]
        )
        
        findings = result.get('findings', [])
        if findings:
            self.findings_text.insert(tk.END, "📋 Các phát hiện:\n\n")
            for f in findings:
                icon = self._get_severity_icon(f.severity)
                self.findings_text.insert(tk.END, f"{icon} [{f.severity}] +{f.score} điểm\n")
                self.findings_text.insert(tk.END, f"   {f.description}\n")
                self.findings_text.insert(tk.END, f"   📍 Vị trí: {f.location}\n\n")
        else:
            self.findings_text.insert(tk.END, "✅ Không phát hiện mối đe dọa nào!\n")
            
        friendly = self._generate_friendly_message(verdict, findings, score)
        self.friendly_msg.config(text=friendly)
        
        self.status_label.config(text="✅ Phân tích hoàn tất", foreground='#27ae60')
        self.extract_btn.config(state=tk.NORMAL)
        
    def _get_severity_icon(self, severity):
        icons = {
            'LOW': '🔵',
            'MEDIUM': '🟡', 
            'HIGH': '🟠',
            'CRITICAL': '🔴'
        }
        return icons.get(severity, '⚪')
        
    def _generate_friendly_message(self, verdict, findings, score):
        if verdict == 'CLEAN':
            return (
                "🎉 Tuyệt vời! File của bạn an toàn.\n"
                "Không phát hiện mã độc, macro hay nội dung đáng ngờ nào.\n"
                "Bạn có thể yên tâm mở file này!"
            )
            
        elif verdict == 'SUSPICIOUS':
            reasons = [f.description for f in findings[:3]]
            return (
                "⚠️ Cẩn thận! File này có một số điểm đáng ngờ.\n"
                f"Điểm nguy cơ: {score}\n"
                f"Lý do: {', '.join(reasons)}\n\n"
                "💡 Khuyến nghị: Không mở file nếu không rõ nguồn gốc.\n"
                "Hãy cẩn thận với các file từ email lạ!"
            )
            
        else:
            reasons = [f.description for f in findings[:4]]
            return (
                "🚨 CẢNH BÁO NGHIÊM TRỌNG!\n"
                f"Điểm nguy cơ: {score} - RẤT CAO!\n\n"
                "Phát hiện các mối đe dọa:\n"
                + "\n".join(f"  • {r}" for r in reasons) + "\n\n"
                "❌ KHÔNG MỞ FILE NÀY!\n"
                "Đây có thể là file độc hại chứa:\n"
                "  • Macro virus\n"
                "  • Mã độc ẩn\n"
                "  • Lệnh nguy hiểm tự động\n\n"
                "🔒 Hãy xóa file này ngay lập tức!"
            )
            
    def _show_error(self, error_msg):
        self.progress.stop()
        self.progress.pack_forget()
        self.status_label.config(text="❌ Lỗi", foreground='#e74c3c')
        messagebox.showerror("Lỗi Phân Tích", f"Không thể phân tích file:\n{error_msg}")
        
    def extract_current_file(self):
        if not self.current_result:
            return
            
        file_path = self.current_result['file']
        
        folder_selected = filedialog.askdirectory(title="Chọn thư mục giải nén")
        if not folder_selected:
            return
            
        try:
            extraction = self.extractor.extract(file_path)
            self.extract_dir = Path(folder_selected) / f"{Path(file_path).stem}_extracted"
            self.extract_dir.mkdir(parents=True, exist_ok=True)
            
            import shutil
            shutil.copytree(extraction.temp_dir, self.extract_dir, dirs_exist_ok=True)
            self.extractor.cleanup(extraction)
            
            messagebox.showinfo("Thành công", 
                f"✅ Đã giải nén thành công!\n\n"
                f"Thư mục: {self.extract_dir}\n\n"
                f"Bạn có thể xem nội dung bên trong.")
                
        except Exception as e:
            messagebox.showerror("Lỗi", f"Không thể giải nén:\n{str(e)}")
            
    def copy_result(self):
        if not self.current_result:
            return
            
        text = self.findings_text.get(1.0, tk.END).strip()
        self.root.clipboard_clear()
        self.root.clipboard_append(text)
        messagebox.showinfo("Đã copy", "Kết quả đã được copy vào clipboard!")


def run_gui():
    root = tk.Tk()
    app = DocxAnalyzerGUI(root)
    root.mainloop()


def analyze_and_show(file_path: str):
    """Called from shell integration - analyze and show popup result."""
    import sys
    import io
    
    sys.stdout = io.StringIO()
    sys.stderr = io.StringIO()
    
    root = None
    llm_analyzer = None
    
    # Load LLM analyzer (silent)
    try:
        llm_analyzer = LLMAnalyzer()
    except:
        llm_analyzer = None
    
    try:
        root = tk.Tk()
        root.withdraw()
        
        analyzer = DocxAnalyzer()
        result = analyzer.analyze(file_path)
        
        verdict = result['verdict']
        score = result['score']
        findings = result.get('findings', [])
        
        title = "ATHDH - Kết Quả Phân Tích"
        
        msg = f"Tệp: {Path(file_path).name}\n"
        msg += f"Điểm: {score}\n"
        
        # Check if we should trigger AI (all except CLEAN)
        trigger_ai = (verdict in ('SUSPICIOUS', 'MALICIOUS') and llm_analyzer and 
                    llm_analyzer._enabled and llm_analyzer._client)
        
        if verdict == 'CLEAN':
            msg += "Kết quả: AN TOÀN\n\n"
            msg += "Không phát hiện mối đe dọa nào!\n"
            messagebox.showinfo(title, msg)
        elif verdict == 'SUSPICIOUS':
            msg += "Kết quả: NGHI NGỜ\n\n"
            if findings:
                msg += "Các phát hiện:\n"
                for f in findings[:5]:
                    msg += f"- {f.description}\n"
            
            # Call AI for SUSPICIOUS
            if trigger_ai:
                llm_result = None
                try:
                    from analyzer.extractor import UnzipExtractor
                    extractor = UnzipExtractor()
                    extraction = extractor.extract(file_path)
                    llm_result = llm_analyzer.analyze(extraction.temp_dir, findings)
                    extractor.cleanup(extraction)
                except:
                    pass
                
                if llm_result and llm_result.get('analysis'):
                    msg += "\n" + "="*40 + "\n"
                    msg += "PHÂN TÍCH AI:\n\n"
                    ai_content = llm_result['analysis'].replace('**', '').strip()
                    msg += ai_content[:2500]
            
            messagebox.showwarning(title, msg)
        else:
            msg += "Kết quả: NGUY HIỂM\n\n"
            if findings:
                msg += "Các phát hiện:\n"
                for f in findings[:5]:
                    msg += f"- {f.description}\n"
            
            if trigger_ai:
                # Call AI and wait for result
                llm_result = None
                try:
                    from analyzer.extractor import UnzipExtractor
                    extractor = UnzipExtractor()
                    extraction = extractor.extract(file_path)
                    llm_result = llm_analyzer.analyze(extraction.temp_dir, findings)
                    extractor.cleanup(extraction)
                except:
                    pass
                
                # Show combined result with AI
                if llm_result and llm_result.get('analysis'):
                    msg += "\n" + "="*40 + "\n"
                    msg += "PHÂN TÍCH AI:\n\n"
                    # Clean AI response - remove ** and format
                    ai_content = llm_result['analysis'].replace('**', '').strip()
                    # Show more content
                    msg += ai_content[:2500]
                
                messagebox.showerror(title, msg)
            else:
                messagebox.showerror(title, msg)
            
        root.mainloop()
            
    except Exception as e:
        try:
            if root is None:
                root = tk.Tk()
                root.withdraw()
            messagebox.showerror("Lỗi", f"Không thể phân tích:\n{str(e)}")
            root.mainloop()
        except:
            pass


if __name__ == "__main__":
    run_gui()
