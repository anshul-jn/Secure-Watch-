"""
================================================================================
SecureWatch - University Demonstration Setup Helper
================================================================================
Module: demo_setup.py
Purpose: Creates and prepares the 'Integrity_Test' folder for quick and
         foolproof live 5-minute university demonstrations and testing.

Usage:
  python demo_setup.py init    -> Creates fresh initial test folder
  python demo_setup.py change  -> Applies modifications (Modify, Delete, Add)
  python demo_setup.py reset   -> Cleans up and recreates initial state
================================================================================
"""

import sys
from pathlib import Path

DEMO_DIR = Path(__file__).resolve().parent / "Integrity_Test"


def create_initial_folder():
    """Initializes the demo folder with original files ready for baseline creation."""
    if DEMO_DIR.exists():
        import shutil
        shutil.rmtree(DEMO_DIR)

    DEMO_DIR.mkdir(parents=True, exist_ok=True)
    nested_dir = DEMO_DIR / "documents"
    nested_dir.mkdir(parents=True, exist_ok=True)

    # 1. Unchanged file
    (DEMO_DIR / "unchanged.txt").write_text(
        "SecureWatch File Integrity Monitor - This file will remain untouched.\n"
        "Integrity Status expected: UNCHANGED.\n",
        encoding="utf-8"
    )

    # 2. File to be modified
    (DEMO_DIR / "modified.txt").write_text(
        "Initial version of confidential project notes.\n"
        "Author: Cryptography Student\n"
        "Security Classification: Internal\n",
        encoding="utf-8"
    )

    # 3. File to be deleted
    (DEMO_DIR / "deleted.txt").write_text(
        "Temporary cache file that will be deleted after baseline creation.\n"
        "Integrity Status expected: DELETED.\n",
        encoding="utf-8"
    )

    # 4. Nested document
    (nested_dir / "assignment.pdf").write_bytes(
        b"%PDF-1.4\n1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n"
        b"B.Tech Cryptography & Network Security Lab Assignment Report\n"
        b"%%EOF\n"
    )

    print(f"✓ Initial demonstration folder created at:\n  {DEMO_DIR}")
    print("Files created:")
    print("  - unchanged.txt")
    print("  - modified.txt")
    print("  - deleted.txt")
    print("  - documents/assignment.pdf")
    print("\nNext step: Launch SecureWatch, select this folder, and click [CREATE BASELINE].")


def apply_demonstration_changes():
    """Applies modifications: modifies 1 file, deletes 1 file, adds 1 file."""
    if not DEMO_DIR.exists():
        print("Demo directory does not exist! Run 'python demo_setup.py init' first.")
        return

    # 1. Modify modified.txt
    mod_path = DEMO_DIR / "modified.txt"
    if mod_path.exists():
        mod_path.write_text(
            "ALERT: Unauthorized modification detected in confidential project notes!\n"
            "Tampered content injected at: 2026-11-29.\n"
            "Integrity Status expected: MODIFIED.\n",
            encoding="utf-8"
        )
        print("  ✓ MODIFIED: modified.txt has been tampered with.")
    else:
        print("  ⚠ modified.txt not found to modify.")

    # 2. Delete deleted.txt
    del_path = DEMO_DIR / "deleted.txt"
    if del_path.exists():
        del_path.unlink()
        print("  ✓ DELETED: deleted.txt has been removed from disk.")
    else:
        print("  ⚠ deleted.txt already missing.")

    # 3. Add new_file.txt
    new_path = DEMO_DIR / "new_file.txt"
    new_path.write_text(
        "Newly created file that was NOT present during the baseline scan.\n"
        "Integrity Status expected: NEW.\n",
        encoding="utf-8"
    )
    print("  ✓ NEW: new_file.txt has been created.")

    print("\nModifications applied successfully!")
    print("Return to SecureWatch and click [SCAN FOR CHANGES] to see all 4 statuses.")


def main():
    if len(sys.argv) > 1 and sys.argv[1].lower() in ("change", "modify", "simulate"):
        apply_demonstration_changes()
    elif len(sys.argv) > 1 and sys.argv[1].lower() in ("reset", "clean"):
        create_initial_folder()
    else:
        create_initial_folder()


if __name__ == "__main__":
    main()
