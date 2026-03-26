"""CLI entry point for DOCX Malware Analyzer."""

import argparse
import os
import sys

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

from analyzer.core import DocxAnalyzer
from report.generator import ReportGenerator


def run_gui_mode():
    """Chạy GUI mode - mở cửa sổ Tkinter."""
    from gui import run_gui
    run_gui()


def run_analyze_and_popup(file_path: str):
    """Chạy phân tích và hiển thị popup kết quả."""
    from gui import analyze_and_show
    analyze_and_show(file_path)


def main():
    if len(sys.argv) > 1 and sys.argv[1] == '--gui':
        run_gui_mode()
        return
        
    if len(sys.argv) > 1 and sys.argv[1] == '--analyze':
        if len(sys.argv) < 3:
            print("Thiếu file để phân tích!")
            sys.exit(1)
        run_analyze_and_popup(sys.argv[2])
        return
        
    parser = argparse.ArgumentParser(
        prog="docx-analyzer",
        description="DOCX Malware Analyzer — detect hidden threats in Office documents",
    )
    parser.add_argument("--gui", action="store_true", help="Mở giao diện GUI")
    subparsers = parser.add_subparsers(dest="command")

    scan_parser = subparsers.add_parser("scan", help="Scan a DOCX file or directory")
    scan_parser.add_argument("target", help="Path to DOCX file or directory")
    scan_parser.add_argument("--output", "-o", help="Output report directory")
    scan_parser.add_argument("--format", "-f", choices=["html", "json"], default="html")
    scan_parser.add_argument("--recursive", "-r", action="store_true",
        help="Scan directories recursively")
    scan_parser.add_argument("--verbose", "-v", action="store_true")

    args = parser.parse_args()

    if args.gui:
        run_gui_mode()
        return
        
    if args.command == "scan":
        targets = _resolve_targets(args.target, args.recursive)
        if not targets:
            print(f"No DOCX files found at: {args.target}")
            sys.exit(1)

        generator = ReportGenerator()
        all_results = []

        for target in targets:
            try:
                analyzer = DocxAnalyzer()
                result = analyzer.analyze(target)
                all_results.append(result)
                print_result(result, verbose=args.verbose)

                if args.output:
                    out_path = args.output
                    if out_path.lower().endswith((".html", ".json")):
                        os.makedirs(os.path.dirname(out_path) or ".", exist_ok=True)
                    else:
                        os.makedirs(out_path, exist_ok=True)
                        fp_name = os.path.splitext(os.path.basename(target))[0]
                        ext = "html" if args.format == "html" else "json"
                        out_path = os.path.join(out_path, f"{fp_name}_report.{ext}")
                    generator.generate(result, out_path, fmt=args.format)
                    print(f"  Report saved to: {out_path}")
                    print()
            except ValueError as e:
                print(f"  [SKIP] {target}: {e}")
            except Exception as e:
                print(f"  [ERROR] {target}: {e}")

        if len(all_results) > 1 and args.output:
            _generate_summary(all_results, args.output, args.format, generator)
    else:
        parser.print_help()


def _resolve_targets(target: str, recursive: bool):
    if os.path.isfile(target):
        if target.lower().endswith((".docx", ".docm")):
            return [target]
        return []
    elif os.path.isdir(target):
        results = []
        if recursive:
            for root, dirs, files in os.walk(target):
                for f in files:
                    if f.lower().endswith((".docx", ".docm")):
                        results.append(os.path.join(root, f))
        else:
            for f in os.listdir(target):
                fp = os.path.join(target, f)
                if os.path.isfile(fp) and f.lower().endswith((".docx", ".docm")):
                    results.append(fp)
        return sorted(results)
    return []


def _generate_summary(results, output_dir, fmt, generator):
    summary = os.path.join(output_dir, f"summary.{fmt}")
    combined = {
        "total_files": len(results),
        "clean": sum(1 for r in results if r["verdict"] == "CLEAN"),
        "suspicious": sum(1 for r in results if r["verdict"] == "SUSPICIOUS"),
        "malicious": sum(1 for r in results if r["verdict"] == "MALICIOUS"),
        "results": results,
    }
    generator.generate(combined, summary, fmt=fmt)
    print(f"Summary saved to: {summary}")


def print_result(result: dict, verbose: bool = False):
    verdict_map = {"CLEAN": "[OK]", "SUSPICIOUS": "[!!]", "MALICIOUS": "[XX]"}
    verdict_color = {"CLEAN": "green", "SUSPICIOUS": "yellow", "MALICIOUS": "red"}
    verdict = result["verdict"]

    try:
        from rich.console import Console
        console = Console(force_terminal=True)
        console.rule("DOCX Analyzer v1.0")
        console.print(f"  File    : {result['file']}")
        console.print(f"  Size    : {result['file_size'] / 1024:.1f} KB")
        console.print(
            f"  Result  : {verdict_map.get(verdict, '')} {verdict} (score: {result['score']})",
            style=verdict_color.get(verdict, "white"),
        )
        if result["findings"]:
            console.print()
            console.print("[bold]Findings:[/bold]")
            for f in result["findings"]:
                console.print(f"  [{f.severity} +{f.score}] {f.description}")
                if verbose:
                    console.print(f"              Location: {f.location}")
        else:
            console.print()
            console.print("[green]No threats detected.[/green]")
        console.print()
    except Exception:
        print()
        print("-" * 60)
        print(f"  File    : {result['file']}")
        print(f"  Size    : {result['file_size'] / 1024:.1f} KB")
        print(f"  Result  : {verdict_map.get(verdict, '')} {verdict} (score: {result['score']})")
        if result["findings"]:
            print()
            print("  Findings:")
            for f in result["findings"]:
                print(f"    [{f.severity} +{f.score}] {f.description}")
                if verbose:
                    print(f"              Location: {f.location}")
        else:
            print("  No threats detected.")
        print()


if __name__ == "__main__":
    main()
