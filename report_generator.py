"""
================================================================================
SecureWatch - Integrity Report Generator
================================================================================
Module: report_generator.py
Purpose: Formats and exports file integrity scan reports to readable .txt
         and spreadsheet-ready .csv files.
================================================================================
"""

import csv
from pathlib import Path
from typing import Union
from integrity_monitor import ScanResult


class ReportGenerator:
    """Handles generating and exporting formatted integrity reports."""

    @staticmethod
    def generate_text_report(scan_result: ScanResult) -> str:
        """Construct a formatted text report with ASCII tables and summary."""
        lines = [
            "=" * 80,
            "              SECUREWATCH - FILE INTEGRITY MONITORING REPORT",
            "                  SHA-512 Cryptographic Verification",
            "=" * 80,
            f"Monitored Folder : {scan_result.folder_path}",
            f"Scan Date & Time : {scan_result.timestamp}",
            f"Scan Duration    : {scan_result.elapsed_seconds} seconds",
            f"Hashing Engine   : Custom SHA-512 (FIPS 180-4 From Scratch)",
            "-" * 80,
            "EXECUTIVE SUMMARY:",
            f"  Total Files on Disk : {scan_result.total_files_scanned}",
            f"  [✓] Unchanged Files : {scan_result.count_unchanged}",
            f"  [⚠] Modified Files  : {scan_result.count_modified}",
            f"  [+] New Files       : {scan_result.count_new}",
            f"  [✕] Deleted Files   : {scan_result.count_deleted}",
            "=" * 80,
            "DETAILED FILE INTEGRITY BREAKDOWN:",
            "-" * 80,
        ]

        if not scan_result.records:
            lines.append("No files detected or monitored.")
        else:
            for idx, rec in enumerate(scan_result.records, start=1):
                lines.append(f"#{idx:03d} | {rec.status_symbol} | {rec.relative_path}")
                lines.append(f"     Filename      : {rec.filename}")
                lines.append(f"     Size (Bytes)  : {rec.size_bytes if rec.size_bytes is not None else 'N/A'}")
                lines.append(f"     Last Modified : {rec.modified_time or 'N/A'}")
                lines.append(f"     Baseline Hash : {rec.baseline_hash or 'NONE (New File)'}")
                lines.append(f"     Current Hash  : {rec.current_hash or 'NONE (Deleted File)'}")
                if rec.error:
                    lines.append(f"     Error Notice  : {rec.error}")
                lines.append("-" * 80)

        lines.extend([
            "=" * 80,
            "End of SecureWatch Integrity Report.",
            "Generated for B.Tech Cryptography & Network Security Evaluation.",
            "=" * 80
        ])

        return "\n".join(lines)

    @classmethod
    def export_text_report(cls, scan_result: ScanResult, destination_path: Union[str, Path]) -> Path:
        """Write the text report to destination_path."""
        dest = Path(destination_path)
        dest.parent.mkdir(parents=True, exist_ok=True)
        content = cls.generate_text_report(scan_result)
        dest.write_text(content, encoding="utf-8")
        return dest

    @staticmethod
    def export_csv_report(scan_result: ScanResult, destination_path: Union[str, Path]) -> Path:
        """Export tabular scan results to a standard CSV file."""
        dest = Path(destination_path)
        dest.parent.mkdir(parents=True, exist_ok=True)

        fieldnames = [
            "Filename",
            "Relative Path",
            "Status",
            "Current SHA-512 Hash",
            "Baseline SHA-512 Hash",
            "Size (Bytes)",
            "Last Modified",
            "Error Details"
        ]

        with open(dest, "w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            # Write metadata header comment block
            writer.writerow(["# SecureWatch File Integrity Report"])
            writer.writerow(["# Folder", scan_result.folder_path])
            writer.writerow(["# Timestamp", scan_result.timestamp])
            writer.writerow([
                "# Summary",
                f"Total={scan_result.total_files_scanned}",
                f"Unchanged={scan_result.count_unchanged}",
                f"Modified={scan_result.count_modified}",
                f"New={scan_result.count_new}",
                f"Deleted={scan_result.count_deleted}"
            ])
            writer.writerow([])  # blank separator line
            writer.writerow(fieldnames)

            for rec in scan_result.records:
                writer.writerow([
                    rec.filename,
                    rec.relative_path,
                    rec.status,
                    rec.current_hash or "",
                    rec.baseline_hash or "",
                    rec.size_bytes if rec.size_bytes is not None else "",
                    rec.modified_time or "",
                    rec.error or ""
                ])

        return dest
