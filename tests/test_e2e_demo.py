"""
================================================================================
Test Suite: End-to-End Live Demonstration Workflow
================================================================================
Module: tests/test_e2e_demo.py
Purpose: Programmatically simulates and verifies the exact 5-minute university
         live demonstration steps requested in Requirement 24:
         1. Create demo folder 'Integrity_Test' with initial files
         2. Create baseline using custom SHA-512
         3. Modify one file
         4. Delete one file
         5. Add one new file
         6. Leave files unchanged
         7. Scan for changes
         8. Verify all 4 statuses: UNCHANGED, MODIFIED, NEW, DELETED
         9. Export text and CSV reports
         10. Verify custom SHA-512 matches hashlib.sha512 for every file
================================================================================
"""

import hashlib
import sys
import unittest
from pathlib import Path

# Ensure root workspace is in sys.path
ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

import demo_setup
from baseline_manager import BaselineManager
from integrity_monitor import (
    IntegrityMonitor,
    STATUS_UNCHANGED,
    STATUS_MODIFIED,
    STATUS_NEW,
    STATUS_DELETED,
)
from report_generator import ReportGenerator
from sha512_custom import sha512_file


class TestEndToEndDemonstration(unittest.TestCase):
    """Verifies the exact student viva demonstration scenario."""

    def test_live_demo_workflow(self):
        print("\n" + "=" * 70)
        print("STARTING END-TO-END DEMO WORKFLOW VERIFICATION")
        print("=" * 70)

        # Step 1: Initialize demo folder
        demo_setup.create_initial_folder()
        demo_dir = demo_setup.DEMO_DIR
        self.assertTrue(demo_dir.exists())

        # Step 2: Initialize monitor & create baseline
        baseline_file = ROOT_DIR / "data" / "baseline.json"
        baseline_mgr = BaselineManager(storage_path=baseline_file)
        monitor = IntegrityMonitor(baseline_mgr)

        base_summary = monitor.create_baseline(str(demo_dir))
        self.assertEqual(base_summary["total_files"], 4)
        self.assertEqual(base_summary["hashed_files"], 4)
        print(f"[✓] Baseline created: {base_summary['hashed_files']} files hashed in {base_summary['elapsed_seconds']}s")

        # Verify custom hashes match hashlib on baseline
        for rel_p, data in baseline_mgr.load_baseline()["files"].items():
            full_p = demo_dir / rel_p
            ref_hash = hashlib.sha512(full_p.read_bytes()).hexdigest()
            self.assertEqual(data["sha512"], ref_hash)
        print("[✓] All baseline hashes match hashlib.sha512() reference exactly.")

        # Step 3: Apply demonstration modifications
        demo_setup.apply_demonstration_changes()

        # Step 4: Scan for changes
        scan_res = monitor.scan_for_changes(str(demo_dir))

        print(f"\n[✓] Scan Complete:")
        print(f"    - Files Scanned : {scan_res.total_files_scanned}")
        print(f"    - Unchanged     : {scan_res.count_unchanged}")
        print(f"    - Modified      : {scan_res.count_modified}")
        print(f"    - New           : {scan_res.count_new}")
        print(f"    - Deleted       : {scan_res.count_deleted}")

        # Assert counts
        self.assertEqual(scan_res.total_files_scanned, 4)
        self.assertEqual(scan_res.count_unchanged, 2)
        self.assertEqual(scan_res.count_modified, 1)
        self.assertEqual(scan_res.count_new, 1)
        self.assertEqual(scan_res.count_deleted, 1)

        # Check records
        status_map = {r.relative_path: r for r in scan_res.records}
        self.assertEqual(status_map["unchanged.txt"].status, STATUS_UNCHANGED)
        self.assertEqual(status_map["documents/assignment.pdf"].status, STATUS_UNCHANGED)
        self.assertEqual(status_map["modified.txt"].status, STATUS_MODIFIED)
        self.assertEqual(status_map["new_file.txt"].status, STATUS_NEW)
        self.assertEqual(status_map["deleted.txt"].status, STATUS_DELETED)

        # Step 5: Export reports
        report_txt = ROOT_DIR / "sample_integrity_report.txt"
        report_csv = ROOT_DIR / "sample_integrity_report.csv"
        ReportGenerator.export_text_report(scan_res, report_txt)
        ReportGenerator.export_csv_report(scan_res, report_csv)

        self.assertTrue(report_txt.exists())
        self.assertTrue(report_csv.exists())
        print(f"[✓] Reports successfully exported to:\n    {report_txt}\n    {report_csv}")

        print("=" * 70)
        print("ALL END-TO-END DEMO WORKFLOW TESTS PASSED PERFECTLY!")
        print("=" * 70)


if __name__ == "__main__":
    unittest.main(verbosity=2)
