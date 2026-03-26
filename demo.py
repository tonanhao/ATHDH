"""Demo script for DOCX Malware Analyzer presentation."""

import os
import subprocess
import sys

DEMO_DIR = os.path.dirname(__file__)
SAMPLES = {
    "clean_sample.docx": "File bình thường",
    "macro_sample.docx": "VBA Macro + AutoOpen + Shell",
    "dde_sample.docx": "DDE Command Injection",
    "template_injection_sample.docx": "Template Injection (CVE-2017-0199)",
    "embedded_pe_sample.docx": "Embedded PE Executable",
    "embedded_script_sample.docx": "Embedded Script (.bat)",
    "metadata_suspicious_sample.docx": "Suspicious Metadata",
}

SAMPLES_DIR = os.path.join(DEMO_DIR, "samples")
OUTPUT_DIR = os.path.join(DEMO_DIR, "output")


def run(cmd):
    print(f"\n{'='*60}")
    print(f"  $ {cmd}")
    print(f"{'='*60}")
    result = subprocess.run(cmd, shell=True, capture_output=False)
    return result.returncode


def main():
    print("=" * 60)
    print("  DOCX MALWARE ANALYZER — DEMO")
    print("=" * 60)

    print("\nSlide 1: File bình thường")
    run(f'py main.py scan {SAMPLES_DIR}/clean_sample.docx --verbose')

    print("\nSlide 2: VBA Macro + AutoOpen + Shell")
    run(f'py main.py scan {SAMPLES_DIR}/macro_sample.docx --verbose')

    print("\nSlide 3: DDE Command Injection")
    run(f'py main.py scan {SAMPLES_DIR}/dde_sample.docx --verbose')

    print("\nSlide 4: Template Injection (CVE-2017-0199)")
    run(f'py main.py scan {SAMPLES_DIR}/template_injection_sample.docx --verbose')

    print("\nSlide 5: Embedded PE Executable")
    run(f'py main.py scan {SAMPLES_DIR}/embedded_pe_sample.docx --verbose')

    print("\nSlide 6: Embedded Script")
    run(f'py main.py scan {SAMPLES_DIR}/embedded_script_sample.docx --verbose')

    print("\nSlide 7: Batch scan to --output")
    run(f'py main.py scan {SAMPLES_DIR}/ --output {OUTPUT_DIR} --format html')

    print("\n" + "=" * 60)
    print("  DEMO COMPLETE")
    print("=" * 60)


if __name__ == "__main__":
    main()
