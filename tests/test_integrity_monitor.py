"""
================================================================================
Test Suite: Integrity Monitor Lifecycle (Unchanged, Modified, New, Deleted)
================================================================================
Module: tests/test_integrity_monitor.py
Purpose: Programmatically simulates the complete life-cycle of a monitored
         folder to verify that:
         1. Baseline creation hashes all files properly.
         2. Unchanged files are recognized as UNCHANGED.
         3. Modified files are recognized as MODIFIED.
         4. Newly added files are recognized as NEW.
         5. Deleted files are recognized as DELETED.
         6. Nested subfolders are preserved correctly.
================================================================================
"""

import shutil
import sys
import tempfile
import unittest
from pathlib import Path

# Ensure root workspace directory is in sys.path
ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from baseline_manager import BaselineManager
from integrity_monitor import (
    IntegrityMonitor,
    STATUS_UNCHANGED,
    STATUS_MODIFIED,
    STATUS_NEW,
    STATUS_DELETED,
)


class TestIntegrityMonitorLifecycle(unittest.TestCase):
    """End-to-end verification of folder baseline creation and change detection."""

    def setUp(self):
        # Create separate temp directories for monitored folder and baseline storage
        self.temp_dir = tempfile.mkdtemp()
        self.monitor_folder = Path(self.temp_dir) / "test_monitored_folder"
        self.monitor_folder.mkdir(parents=True)

        self.baseline_storage = Path(self.temp_dir) / "data" / "baseline.json"
        self.baseline_mgr = BaselineManager(storage_path=self.baseline_storage)
        self.monitor = IntegrityMonitor(baseline_manager=self.baseline_mgr)

    def tearDown(self):
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_full_integrity_cycle(self):
        # 1. Populate initial files (flat + nested)
        unchanged_file = self.monitor_folder / "unchanged.txt"
        unchanged_file.write_text("This file will remain completely untouched.", encoding="utf-8")

        modified_file = self.monitor_folder / "modified.txt"
        modified_file.write_text("Original content version 1.0.", encoding="utf-8")

        deleted_file = self.monitor_folder / "deleted.txt"
        deleted_file.write_text("This file will be deleted before rescan.", encoding="utf-8")

        nested_dir = self.monitor_folder / "nested_docs"
        nested_dir.mkdir()
        nested_file = self.monitor_folder / "nested_docs" / "report.docx"
        nested_file.write_bytes(b"\x50\x4B\x03\x04InitialFakeZipDocBytes")

        # 2. Create baseline
        res_baseline = self.monitor.create_baseline(str(self.monitor_folder))
        self.assertEqual(res_baseline["total_files"], 4)
        self.assertTrue(self.baseline_mgr.baseline_exists())

        # 3. Perform actions:
        # - Keep unchanged.txt unchanged
        # - Keep nested_docs/report.docx unchanged
        # - Modify modified.txt
        modified_file.write_text("MODIFIED CONTENT version 2.0 with critical changes!", encoding="utf-8")
        # - Delete deleted.txt
        deleted_file.unlink()
        # - Add new.txt
        new_file = self.monitor_folder / "new.txt"
        new_file.write_text("Brand new file created after baseline.", encoding="utf-8")

        # 4. Scan for changes
        scan_result = self.monitor.scan_for_changes(str(self.monitor_folder))

        # Check total counts
        self.assertEqual(scan_result.total_files_scanned, 4)  # unchanged, modified, nested, new currently on disk
        self.assertEqual(scan_result.count_unchanged, 2)     # unchanged.txt + nested_docs/report.docx
        self.assertEqual(scan_result.count_modified, 1)      # modified.txt
        self.assertEqual(scan_result.count_new, 1)           # new.txt
        self.assertEqual(scan_result.count_deleted, 1)       # deleted.txt

        # Check individual file classifications
        status_by_path = {r.relative_path: r.status for r in scan_result.records}

        self.assertEqual(status_by_path.get("unchanged.txt"), STATUS_UNCHANGED)
        self.assertEqual(status_by_path.get("nested_docs/report.docx"), STATUS_UNCHANGED)
        self.assertEqual(status_by_path.get("modified.txt"), STATUS_MODIFIED)
        self.assertEqual(status_by_path.get("new.txt"), STATUS_NEW)
        self.assertEqual(status_by_path.get("deleted.txt"), STATUS_DELETED)

        print("\n--- Integrity Monitor Lifecycle Test Result ---")
        for rec in scan_result.records:
            print(f"File: {rec.relative_path:<25} -> {rec.status_symbol}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
