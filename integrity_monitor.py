"""
================================================================================
SecureWatch - Integrity Monitor Engine
================================================================================
Module: integrity_monitor.py
Purpose: Core file integrity scanning and comparison engine.
         Uses custom SHA-512 implementation to detect Unchanged, Modified,
         New, and Deleted files across flat and nested directory structures.
================================================================================
"""

import os
import time
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Callable, Dict, List, Optional, Any

from baseline_manager import BaselineManager
from sha512_custom import sha512_file


# Status Constants and Visual Indicators
STATUS_UNCHANGED = "UNCHANGED"
STATUS_MODIFIED = "MODIFIED"
STATUS_NEW = "NEW"
STATUS_DELETED = "DELETED"

STATUS_SYMBOLS = {
    STATUS_UNCHANGED: "✓ UNCHANGED",
    STATUS_MODIFIED: "⚠ MODIFIED",
    STATUS_NEW: "+ NEW",
    STATUS_DELETED: "✕ DELETED",
}


@dataclass
class FileRecord:
    """Represents a single file's integrity state."""
    filename: str
    relative_path: str
    status: str
    status_symbol: str
    current_hash: Optional[str]
    baseline_hash: Optional[str]
    size_bytes: Optional[int] = None
    modified_time: Optional[str] = None
    error: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "filename": self.filename,
            "relative_path": self.relative_path,
            "status": self.status,
            "status_symbol": self.status_symbol,
            "current_hash": self.current_hash or "—",
            "baseline_hash": self.baseline_hash or "—",
            "size_bytes": self.size_bytes if self.size_bytes is not None else "—",
            "modified_time": self.modified_time or "—",
            "error": self.error or "",
        }


@dataclass
class ScanResult:
    """Represents the complete outcome of an integrity scan."""
    folder_path: str
    timestamp: str
    total_files_scanned: int
    count_unchanged: int = 0
    count_modified: int = 0
    count_new: int = 0
    count_deleted: int = 0
    records: List[FileRecord] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    elapsed_seconds: float = 0.0


class IntegrityMonitor:
    """
    Core integrity monitoring controller.
    Scans folders, manages baselines, and compares cryptographic hashes.
    """

    def __init__(self, baseline_manager: Optional[BaselineManager] = None):
        self.baseline_mgr = baseline_manager or BaselineManager()

    @staticmethod
    def _collect_files(folder_path: Path) -> List[Path]:
        """
        Recursively discover all regular files inside folder_path.
        Skips broken symlinks or inaccessible nodes gracefully.
        """
        collected = []
        for root, dirs, files in os.walk(folder_path, followlinks=False):
            # Sort for deterministic processing order
            dirs.sort()
            files.sort()
            for file_name in files:
                full_path = Path(root) / file_name
                # Avoid attempting to read the data directory if it's placed inside
                if full_path.is_file():
                    collected.append(full_path)
        return collected

    def create_baseline(
        self,
        folder_path_str: str,
        progress_callback: Optional[Callable[[int, int, str], None]] = None
    ) -> Dict[str, Any]:
        """
        Scans all files in the given folder, calculates custom SHA-512 hashes,
        and saves the baseline to persistent storage.

        :param folder_path_str: Target folder to baseline
        :param progress_callback: Optional callable(current_idx, total_count, current_filename)
        :return: Summary dict with file count, errors, and path
        """
        folder_path = Path(folder_path_str).resolve()
        if not folder_path.exists():
            raise FileNotFoundError(f"Selected folder does not exist: {folder_path}")
        if not folder_path.is_dir():
            raise NotADirectoryError(f"Selected path is not a directory: {folder_path}")

        start_time = time.time()
        file_paths = self._collect_files(folder_path)
        total_files = len(file_paths)

        files_data: Dict[str, Dict[str, Any]] = {}
        errors: List[str] = []

        for idx, file_path in enumerate(file_paths, start=1):
            rel_path = file_path.relative_to(folder_path).as_posix()
            if progress_callback:
                progress_callback(idx, total_files, rel_path)

            try:
                # Custom SHA-512 calculation
                file_hash = sha512_file(file_path)
                stat = file_path.stat()
                mtime_str = datetime.fromtimestamp(stat.st_mtime).strftime("%Y-%m-%d %H:%M:%S")

                files_data[rel_path] = {
                    "sha512": file_hash,
                    "size_bytes": stat.st_size,
                    "modified_time": mtime_str
                }
            except (PermissionError, OSError) as e:
                errors.append(f"Failed to hash {rel_path}: {e}")

        # Persist baseline via BaselineManager
        saved_file = self.baseline_mgr.save_baseline(str(folder_path), files_data)
        elapsed = time.time() - start_time

        return {
            "folder_path": str(folder_path),
            "total_files": total_files,
            "hashed_files": len(files_data),
            "errors": errors,
            "baseline_file": str(saved_file),
            "elapsed_seconds": round(elapsed, 3)
        }

    def scan_for_changes(
        self,
        folder_path_str: str,
        progress_callback: Optional[Callable[[int, int, str], None]] = None
    ) -> ScanResult:
        """
        Scans the folder and compares its current cryptographic state
        with the stored baseline. Classifies each file as UNCHANGED,
        MODIFIED, NEW, or DELETED.

        :param folder_path_str: Target folder to scan
        :param progress_callback: Optional callable(current_idx, total_count, current_filename)
        :return: ScanResult containing classified file records and summary counts
        """
        folder_path = Path(folder_path_str).resolve()
        if not folder_path.exists():
            raise FileNotFoundError(f"Monitored folder does not exist: {folder_path}")
        if not folder_path.is_dir():
            raise NotADirectoryError(f"Selected path is not a directory: {folder_path}")

        # Load stored baseline
        baseline = self.baseline_mgr.load_baseline()
        baseline_files: Dict[str, Dict[str, Any]] = baseline.get("files", {})

        start_time = time.time()
        current_files = self._collect_files(folder_path)
        total_items_to_process = len(current_files) + len(baseline_files)

        current_file_map: Dict[str, Path] = {}
        for p in current_files:
            rel = p.relative_to(folder_path).as_posix()
            current_file_map[rel] = p

        records: List[FileRecord] = []
        errors: List[str] = []
        processed_rel_paths = set()

        idx = 0

        # 1. Compare current files against baseline (Detect UNCHANGED, MODIFIED, and NEW)
        for rel_path, file_path in sorted(current_file_map.items()):
            idx += 1
            if progress_callback:
                progress_callback(idx, total_items_to_process, rel_path)

            processed_rel_paths.add(rel_path)
            filename = file_path.name

            try:
                # Custom SHA-512 calculation of current file
                curr_hash = sha512_file(file_path)
                stat = file_path.stat()
                size_bytes = stat.st_size
                mtime_str = datetime.fromtimestamp(stat.st_mtime).strftime("%Y-%m-%d %H:%M:%S")
            except (PermissionError, OSError) as e:
                errors.append(f"Permission or read error for {rel_path}: {e}")
                records.append(
                    FileRecord(
                        filename=filename,
                        relative_path=rel_path,
                        status="ERROR",
                        status_symbol="⚠ ERROR",
                        current_hash=None,
                        baseline_hash=baseline_files.get(rel_path, {}).get("sha512"),
                        error=str(e)
                    )
                )
                continue

            # Classification
            if rel_path in baseline_files:
                base_hash = baseline_files[rel_path].get("sha512", "")
                if curr_hash.lower() == base_hash.lower():
                    status = STATUS_UNCHANGED
                else:
                    status = STATUS_MODIFIED

                records.append(
                    FileRecord(
                        filename=filename,
                        relative_path=rel_path,
                        status=status,
                        status_symbol=STATUS_SYMBOLS[status],
                        current_hash=curr_hash,
                        baseline_hash=base_hash,
                        size_bytes=size_bytes,
                        modified_time=mtime_str
                    )
                )
            else:
                # File is present in directory but not in baseline
                status = STATUS_NEW
                records.append(
                    FileRecord(
                        filename=filename,
                        relative_path=rel_path,
                        status=status,
                        status_symbol=STATUS_SYMBOLS[status],
                        current_hash=curr_hash,
                        baseline_hash=None,
                        size_bytes=size_bytes,
                        modified_time=mtime_str
                    )
                )

        # 2. Check for DELETED files (present in baseline but missing from disk)
        for rel_path, base_info in sorted(baseline_files.items()):
            if rel_path not in processed_rel_paths:
                idx += 1
                if progress_callback:
                    progress_callback(idx, total_items_to_process, rel_path)

                filename = Path(rel_path).name
                status = STATUS_DELETED
                records.append(
                    FileRecord(
                        filename=filename,
                        relative_path=rel_path,
                        status=status,
                        status_symbol=STATUS_SYMBOLS[status],
                        current_hash=None,
                        baseline_hash=base_info.get("sha512"),
                        size_bytes=base_info.get("size_bytes"),
                        modified_time=base_info.get("modified_time")
                    )
                )

        # Calculate summary counts
        unchanged_count = sum(1 for r in records if r.status == STATUS_UNCHANGED)
        modified_count = sum(1 for r in records if r.status == STATUS_MODIFIED)
        new_count = sum(1 for r in records if r.status == STATUS_NEW)
        deleted_count = sum(1 for r in records if r.status == STATUS_DELETED)

        elapsed = time.time() - start_time
        timestamp_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        return ScanResult(
            folder_path=str(folder_path),
            timestamp=timestamp_str,
            total_files_scanned=len(current_files),
            count_unchanged=unchanged_count,
            count_modified=modified_count,
            count_new=new_count,
            count_deleted=deleted_count,
            records=records,
            errors=errors,
            elapsed_seconds=round(elapsed, 3)
        )
