"""
================================================================================
SecureWatch - Baseline Manager
================================================================================
Module: baseline_manager.py
Purpose: Handles persistent storage, loading, validation, and reset of
         cryptographic folder baselines using JSON. Keeps baseline data
         isolated from the monitored folder to prevent recursive self-hashing.
================================================================================
"""

import json
import os
from datetime import datetime
from pathlib import Path
from typing import Dict, Any, Optional


class BaselineManager:
    """
    Manages persistent JSON storage of file integrity baselines.
    """

    DEFAULT_BASELINE_DIR = Path(__file__).resolve().parent / "data"
    DEFAULT_BASELINE_FILE = DEFAULT_BASELINE_DIR / "baseline.json"

    def __init__(self, storage_path: Optional[Path] = None):
        self.storage_path = Path(storage_path) if storage_path else self.DEFAULT_BASELINE_FILE
        self._ensure_storage_dir()

    def _ensure_storage_dir(self) -> None:
        """Create storage directory if it does not exist."""
        self.storage_path.parent.mkdir(parents=True, exist_ok=True)

    def baseline_exists(self) -> bool:
        """Check if a baseline file currently exists on disk and is non-empty."""
        return self.storage_path.is_file() and self.storage_path.stat().st_size > 0

    def save_baseline(
        self,
        folder_path: str,
        files_data: Dict[str, Dict[str, Any]]
    ) -> Path:
        """
        Save baseline data atomically to JSON.
        
        Structure:
        {
            "metadata": {
                "folder_path": "...",
                "created_at": "YYYY-MM-DD HH:MM:SS",
                "total_files": N,
                "algorithm": "SHA-512 (Custom From Scratch)"
            },
            "files": {
                "relative/path/to/file.ext": {
                    "sha512": "...",
                    "size_bytes": 1234,
                    "modified_time": "..."
                }
            }
        }
        """
        self._ensure_storage_dir()
        now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        payload = {
            "metadata": {
                "folder_path": str(Path(folder_path).resolve()),
                "created_at": now_str,
                "total_files": len(files_data),
                "algorithm": "SHA-512 (Custom From Scratch)",
                "system": "SecureWatch File Integrity Monitor"
            },
            "files": files_data
        }

        # Write to temporary file first then replace to ensure atomic write
        temp_file = self.storage_path.with_suffix(".tmp")
        with open(temp_file, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=4, ensure_ascii=False)
        
        temp_file.replace(self.storage_path)
        return self.storage_path

    def load_baseline(self) -> Dict[str, Any]:
        """
        Load and validate the existing baseline from disk.
        Raises FileNotFoundError if baseline doesn't exist,
        or ValueError if the JSON structure is malformed.
        """
        if not self.baseline_exists():
            raise FileNotFoundError("No baseline found. Please create a baseline first.")

        try:
            with open(self.storage_path, "r", encoding="utf-8") as f:
                data = json.load(f)
        except json.JSONDecodeError as e:
            raise ValueError(f"Baseline file is corrupted or not valid JSON: {e}")

        if not isinstance(data, dict) or "files" not in data:
            raise ValueError("Corrupt baseline schema: missing 'files' dictionary.")

        return data

    def reset_baseline(self) -> bool:
        """Safely delete the existing baseline file if present."""
        if self.storage_path.is_file():
            try:
                self.storage_path.unlink()
                return True
            except OSError as e:
                raise OSError(f"Could not remove baseline file: {e}")
        return False

    def get_metadata(self) -> Optional[Dict[str, Any]]:
        """Return baseline metadata dictionary without loading all file records."""
        if not self.baseline_exists():
            return None
        try:
            data = self.load_baseline()
            return data.get("metadata", {})
        except Exception:
            return None
