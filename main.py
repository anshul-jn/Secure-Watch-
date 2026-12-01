"""
================================================================================
SecureWatch – SHA-512 Based File Integrity Monitoring System
================================================================================
Application: main.py
Description: Main graphical user interface built with Python 3 Tkinter/ttk.
             Provides folder selection, baseline creation, change detection,
             status reporting, report exporting, and side-by-side SHA-512
             verification against Python's standard library.
Author: B.Tech Cryptography and Network Security Student Project
================================================================================
"""

import hashlib
import os
import sys
import threading
import time
import tkinter as tk
from tkinter import ttk, filedialog, messagebox
from pathlib import Path
from typing import Optional

# Ensure project modules are importable
ROOT_DIR = Path(__file__).resolve().parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from baseline_manager import BaselineManager
from integrity_monitor import (
    IntegrityMonitor,
    ScanResult,
    FileRecord,
    STATUS_UNCHANGED,
    STATUS_MODIFIED,
    STATUS_NEW,
    STATUS_DELETED,
    STATUS_SYMBOLS,
)
from report_generator import ReportGenerator
from sha512_custom import sha512_string, sha512_file, sha512_bytes


class VerificationWindow(tk.Toplevel):
    """
    Dedicated window to verify the custom SHA-512 implementation against
    Python's standard hashlib.sha512 reference implementation.
    """

    def __init__(self, parent):
        super().__init__(parent)
        self.title("SHA-512 Algorithm Verification – Custom vs Standard Library")
        self.geometry("860x650")
        self.minsize(780, 580)
        self.configure(bg="#F4F6F9")

        # Make modal-like but allow window controls
        self.transient(parent)
        self.grab_set()

        self._build_ui()

    def _build_ui(self):
        # Header banner
        header = tk.Frame(self, bg="#1E293B", padx=20, pady=15)
        header.pack(fill=tk.X)

        title = tk.Label(
            header,
            text="SHA-512 Engine Dual-Verification",
            font=("Segoe UI", 14, "bold"),
            fg="#F8FAFC",
            bg="#1E293B"
        )
        title.pack(anchor="w")

        subtitle = tk.Label(
            header,
            text="Comparing Custom Scratch Implementation (FIPS 180-4) with Python standard hashlib.sha512()",
            font=("Segoe UI", 9),
            fg="#94A3B8",
            bg="#1E293B"
        )
        subtitle.pack(anchor="w", pady=(2, 0))

        content = tk.Frame(self, bg="#F4F6F9", padx=20, pady=15)
        content.pack(fill=tk.BOTH, expand=True)

        # Input selection section
        src_group = ttk.LabelFrame(content, text=" 1. Select Verification Source ", padding=12)
        src_group.pack(fill=tk.X, pady=(0, 10))

        # Mode radiobuttons
        self.mode_var = tk.StringVar(value="sample")

        radio_row = ttk.Frame(src_group)
        radio_row.pack(fill=tk.X, pady=(0, 8))

        ttk.Radiobutton(
            radio_row,
            text="Standard NIST / Test Samples",
            variable=self.mode_var,
            value="sample",
            command=self._on_mode_change
        ).pack(side=tk.LEFT, padx=(0, 15))

        ttk.Radiobutton(
            radio_row,
            text="Custom Text Input",
            variable=self.mode_var,
            value="text",
            command=self._on_mode_change
        ).pack(side=tk.LEFT, padx=(0, 15))

        ttk.Radiobutton(
            radio_row,
            text="Inspect Any File from Disk",
            variable=self.mode_var,
            value="file",
            command=self._on_mode_change
        ).pack(side=tk.LEFT)

        # Container for interactive input
        self.input_container = ttk.Frame(src_group)
        self.input_container.pack(fill=tk.X, pady=5)

        # Sample combo
        self.samples = {
            "Empty string (0 bytes - NIST Vector)": b"",
            "Short string: 'abc' (NIST Vector)": b"abc",
            "Sentence: 'The quick brown fox jumps over the lazy dog'": b"The quick brown fox jumps over the lazy dog",
            "Avalanche check: 'The quick brown fox jumps over the lazy dog.'": b"The quick brown fox jumps over the lazy dog.",
            "Longer text sample (128 bytes - Exactly 1 SHA-512 block)": b"A" * 128,
            "Boundary length sample (112 bytes - SHA-512 padding edge)": b"B" * 112,
        }

        self.sample_combo = ttk.Combobox(
            self.input_container,
            values=list(self.samples.keys()),
            state="readonly",
            width=65
        )
        self.sample_combo.current(0)
        self.sample_combo.bind("<<ComboboxSelected>>", lambda e: self.run_verification())

        # Custom text entry
        self.custom_text_entry = ttk.Entry(self.input_container, width=65)

        # File selection row
        self.file_row = ttk.Frame(self.input_container)
        self.file_path_var = tk.StringVar()
        self.file_entry = ttk.Entry(self.file_row, textvariable=self.file_path_var, width=50)
        self.file_entry.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 5))
        self.file_browse_btn = ttk.Button(self.file_row, text="Browse...", command=self._browse_verify_file)
        self.file_browse_btn.pack(side=tk.RIGHT)

        # Verify Action Button
        btn_frame = ttk.Frame(src_group)
        btn_frame.pack(fill=tk.X, pady=(8, 0))
        self.verify_btn = ttk.Button(btn_frame, text="Execute Verification Test", command=self.run_verification)
        self.verify_btn.pack(side=tk.LEFT)

        # Results Group
        res_group = ttk.LabelFrame(content, text=" 2. Hash Comparison Results ", padding=12)
        res_group.pack(fill=tk.BOTH, expand=True)

        # Status Banner
        self.result_banner = tk.Label(
            res_group,
            text="Press 'Execute Verification Test' to begin",
            font=("Segoe UI", 11, "bold"),
            bg="#E2E8F0",
            fg="#334155",
            pady=8
        )
        self.result_banner.pack(fill=tk.X, pady=(0, 10))

        # Custom SHA-512 Box
        custom_lbl = ttk.Label(res_group, text="Custom SHA-512 (From Scratch - NIST FIPS 180-4):", font=("Segoe UI", 9, "bold"))
        custom_lbl.pack(anchor="w")
        self.custom_hash_box = tk.Text(res_group, height=2, wrap=tk.CHAR, font=("Consolas", 10), bg="#FFFFFF", relief=tk.SOLID, bd=1)
        self.custom_hash_box.pack(fill=tk.X, pady=(2, 8))

        # Hashlib Box
        ref_lbl = ttk.Label(res_group, text="Reference Python hashlib.sha512():", font=("Segoe UI", 9, "bold"))
        ref_lbl.pack(anchor="w")
        self.ref_hash_box = tk.Text(res_group, height=2, wrap=tk.CHAR, font=("Consolas", 10), bg="#FFFFFF", relief=tk.SOLID, bd=1)
        self.ref_hash_box.pack(fill=tk.X, pady=(2, 8))

        # Metrics row
        metrics_frame = ttk.Frame(res_group)
        metrics_frame.pack(fill=tk.X, pady=4)

        self.custom_time_lbl = ttk.Label(metrics_frame, text="Execution: —", font=("Segoe UI", 8))
        self.custom_time_lbl.pack(side=tk.LEFT, padx=(0, 20))

        self.length_lbl = ttk.Label(metrics_frame, text="Digest Length: —", font=("Segoe UI", 8))
        self.length_lbl.pack(side=tk.LEFT)

        # Close button
        bottom_bar = ttk.Frame(self)
        bottom_bar.pack(fill=tk.X, padx=20, pady=(0, 15))
        ttk.Button(bottom_bar, text="Close", command=self.destroy).pack(side=tk.RIGHT)

        # Initialize view
        self._on_mode_change()
        self.run_verification()

    def _on_mode_change(self):
        # Clear child widgets inside input container
        for child in self.input_container.winfo_children():
            child.pack_forget()

        mode = self.mode_var.get()
        if mode == "sample":
            self.sample_combo.pack(fill=tk.X)
        elif mode == "text":
            self.custom_text_entry.pack(fill=tk.X)
            self.custom_text_entry.focus_set()
        elif mode == "file":
            self.file_row.pack(fill=tk.X)

    def _browse_verify_file(self):
        chosen = filedialog.askopenfilename(
            parent=self,
            title="Select Any File to Verify SHA-512"
        )
        if chosen:
            self.file_path_var.set(chosen)
            self.run_verification()

    def run_verification(self):
        mode = self.mode_var.get()
        data_bytes = None
        target_name = ""

        try:
            if mode == "sample":
                sel_key = self.sample_combo.get()
                data_bytes = self.samples.get(sel_key, b"")
                target_name = f"Sample: {sel_key}"
            elif mode == "text":
                text = self.custom_text_entry.get()
                data_bytes = text.encode("utf-8")
                target_name = f"Custom text ({len(data_bytes)} bytes)"
            elif mode == "file":
                f_path = self.file_path_var.get()
                if not f_path or not Path(f_path).is_file():
                    messagebox.showwarning("File Missing", "Please select a valid file to verify.", parent=self)
                    return
                target_name = f"File: {Path(f_path).name}"

            # Calculate custom hash and reference hash
            t0 = time.perf_counter()
            if mode == "file":
                custom_hash = sha512_file(f_path)
            else:
                custom_hash = sha512_bytes(data_bytes)
            custom_time = (time.perf_counter() - t0) * 1000

            if mode == "file":
                ref_hasher = hashlib.sha512()
                with open(f_path, "rb") as f:
                    while chunk := f.read(65536):
                        ref_hasher.update(chunk)
                ref_hash = ref_hasher.hexdigest()
            else:
                ref_hash = hashlib.sha512(data_bytes).hexdigest()

            # Update Text Boxes
            self.custom_hash_box.delete("1.0", tk.END)
            self.custom_hash_box.insert(tk.END, custom_hash)

            self.ref_hash_box.delete("1.0", tk.END)
            self.ref_hash_box.insert(tk.END, ref_hash)

            self.custom_time_lbl.config(text=f"Custom Engine Compute Time: {custom_time:.2f} ms")
            self.length_lbl.config(text=f"Hash Length: {len(custom_hash)} chars (512 bits / 64 bytes)")

            # Check equality
            if custom_hash == ref_hash:
                self.result_banner.config(
                    text="✓ HASHES MATCH – Custom Scratch SHA-512 Verified Correct!",
                    bg="#DCFCE7",
                    fg="#166534"
                )
            else:
                self.result_banner.config(
                    text="✗ HASH MISMATCH – Differences Detected!",
                    bg="#FEE2E2",
                    fg="#991B1B"
                )

        except Exception as e:
            messagebox.showerror("Verification Error", f"An error occurred during verification:\n{e}", parent=self)


class FileDetailsDialog(tk.Toplevel):
    """Modal dialog displaying the full 128-character hashes for a selected file record."""

    def __init__(self, parent, record: FileRecord):
        super().__init__(parent)
        self.title(f"Integrity Details – {record.filename}")
        self.geometry("740x480")
        self.minsize(680, 420)
        self.configure(bg="#F8FAFC")
        self.transient(parent)
        self.grab_set()

        content = ttk.Frame(self, padding=20)
        content.pack(fill=tk.BOTH, expand=True)

        # Title & Status
        hdr = ttk.Frame(content)
        hdr.pack(fill=tk.X, pady=(0, 15))
        ttk.Label(hdr, text=record.filename, font=("Segoe UI", 13, "bold")).pack(side=tk.LEFT)
        status_lbl = tk.Label(
            hdr,
            text=f"  {record.status_symbol}  ",
            font=("Segoe UI", 10, "bold"),
            bg="#E2E8F0",
            fg="#1E293B",
            relief=tk.RIDGE
        )
        status_lbl.pack(side=tk.RIGHT)

        # Meta properties
        props_frame = ttk.LabelFrame(content, text=" File Properties ", padding=10)
        props_frame.pack(fill=tk.X, pady=(0, 15))

        ttk.Label(props_frame, text=f"Relative Path : {record.relative_path}").pack(anchor="w", pady=2)
        size_str = f"{record.size_bytes:,} bytes" if record.size_bytes is not None else "N/A"
        ttk.Label(props_frame, text=f"File Size     : {size_str}").pack(anchor="w", pady=2)
        ttk.Label(props_frame, text=f"Last Modified : {record.modified_time or 'N/A'}").pack(anchor="w", pady=2)

        # Baseline Hash
        base_group = ttk.LabelFrame(content, text=" Baseline SHA-512 Hash (128 hex chars) ", padding=10)
        base_group.pack(fill=tk.X, pady=(0, 10))
        base_txt = tk.Text(base_group, height=2, wrap=tk.CHAR, font=("Consolas", 9), relief=tk.SOLID, bd=1)
        base_txt.insert(tk.END, record.baseline_hash or "NONE (File did not exist in baseline)")
        base_txt.configure(state="disabled", bg="#F1F5F9")
        base_txt.pack(fill=tk.X)

        # Current Hash
        curr_group = ttk.LabelFrame(content, text=" Current SHA-512 Hash (128 hex chars) ", padding=10)
        curr_group.pack(fill=tk.X, pady=(0, 15))
        curr_txt = tk.Text(curr_group, height=2, wrap=tk.CHAR, font=("Consolas", 9), relief=tk.SOLID, bd=1)
        curr_txt.insert(tk.END, record.current_hash or "NONE (File currently deleted or missing)")
        curr_txt.configure(state="disabled", bg="#F1F5F9")
        curr_txt.pack(fill=tk.X)

        # Close button
        btn_bar = ttk.Frame(content)
        btn_bar.pack(fill=tk.X)
        ttk.Button(btn_bar, text="Close", command=self.destroy).pack(side=tk.RIGHT)


class SecureWatchApp:
    """Main application controller and user interface window."""

    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title("SecureWatch – SHA-512 Based File Integrity Monitoring System")
        self.root.geometry("1020x720")
        self.root.minsize(920, 620)

        # Initialize engines
        self.baseline_mgr = BaselineManager()
        self.monitor = IntegrityMonitor(self.baseline_mgr)
        self.latest_scan_result: Optional[ScanResult] = None
        self.is_busy = False

        self._configure_styles()
        self._build_main_ui()
        self._update_baseline_status_indicator()

    def _configure_styles(self):
        """Define ttk styles for clean and modern look."""
        self.style = ttk.Style()
        try:
            self.style.theme_use("clam")
        except tk.TclError:
            pass

        self.root.configure(bg="#F1F5F9")

        # Configure custom colors
        self.style.configure(".", font=("Segoe UI", 9))
        self.style.configure("Header.TFrame", background="#0F172A")
        self.style.configure("Treeview.Heading", font=("Segoe UI", 9, "bold"))
        self.style.configure("Treeview", rowheight=26, font=("Segoe UI", 9))
        self.style.map("Treeview", background=[("selected", "#0284C7")])

        # Button styles
        self.style.configure("Primary.TButton", font=("Segoe UI", 9, "bold"))
        self.style.configure("Action.TButton", font=("Segoe UI", 9))

    def _build_main_ui(self):
        # 1. Top Header Banner
        header = tk.Frame(self.root, bg="#0F172A", padx=25, pady=18)
        header.pack(fill=tk.X)

        title_lbl = tk.Label(
            header,
            text="SECUREWATCH",
            font=("Segoe UI", 16, "bold"),
            fg="#38BDF8",
            bg="#0F172A"
        )
        title_lbl.pack(anchor="w")

        sub_lbl = tk.Label(
            header,
            text="SHA-512 Based File Integrity Monitoring System | B.Tech Cryptography & Network Security",
            font=("Segoe UI", 9),
            fg="#94A3B8",
            bg="#0F172A"
        )
        sub_lbl.pack(anchor="w", pady=(2, 0))

        # Main scrollable/padded container
        main_frame = ttk.Frame(self.root, padding=18)
        main_frame.pack(fill=tk.BOTH, expand=True)

        # 2. Folder Selection Section
        folder_group = ttk.LabelFrame(main_frame, text=" Monitored Folder Selection ", padding=12)
        folder_group.pack(fill=tk.X, pady=(0, 12))

        folder_row = ttk.Frame(folder_group)
        folder_row.pack(fill=tk.X)

        ttk.Label(folder_row, text="Target Directory:").pack(side=tk.LEFT, padx=(0, 8))

        self.folder_path_var = tk.StringVar()
        self.folder_entry = ttk.Entry(folder_row, textvariable=self.folder_path_var, font=("Segoe UI", 9))
        self.folder_entry.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 8))

        self.browse_btn = ttk.Button(folder_row, text="Browse Folder...", command=self._on_browse_folder)
        self.browse_btn.pack(side=tk.RIGHT)

        # Baseline info indicator
        self.baseline_info_lbl = ttk.Label(
            folder_group,
            text="Checking baseline status...",
            font=("Segoe UI", 8, "italic"),
            foreground="#64748B"
        )
        self.baseline_info_lbl.pack(anchor="w", pady=(6, 0))

        # 3. Main Action Bar
        action_bar = ttk.Frame(main_frame)
        action_bar.pack(fill=tk.X, pady=(0, 12))

        self.btn_create_baseline = tk.Button(
            action_bar,
            text="CREATE BASELINE",
            font=("Segoe UI", 10, "bold"),
            bg="#0284C7",
            fg="#FFFFFF",
            activebackground="#0369A1",
            activeforeground="#FFFFFF",
            relief=tk.RAISED,
            padx=16,
            pady=8,
            cursor="hand2",
            command=self._on_create_baseline
        )
        self.btn_create_baseline.pack(side=tk.LEFT, padx=(0, 10))

        self.btn_scan_changes = tk.Button(
            action_bar,
            text="SCAN FOR CHANGES",
            font=("Segoe UI", 10, "bold"),
            bg="#059669",
            fg="#FFFFFF",
            activebackground="#047857",
            activeforeground="#FFFFFF",
            relief=tk.RAISED,
            padx=16,
            pady=8,
            cursor="hand2",
            command=self._on_scan_changes
        )
        self.btn_scan_changes.pack(side=tk.LEFT, padx=(0, 10))

        self.btn_verify = ttk.Button(
            action_bar,
            text="Verify SHA-512...",
            command=self._on_open_verify_window
        )
        self.btn_verify.pack(side=tk.LEFT, padx=(0, 10))

        self.btn_export = ttk.Button(
            action_bar,
            text="Export Report...",
            command=self._on_export_report
        )
        self.btn_export.pack(side=tk.LEFT, padx=(0, 10))

        self.btn_reset = ttk.Button(
            action_bar,
            text="Reset Baseline",
            command=self._on_reset_baseline
        )
        self.btn_reset.pack(side=tk.RIGHT)

        # 4. Summary Counters Dashboard
        summary_group = ttk.LabelFrame(main_frame, text=" File Integrity Summary ", padding=10)
        summary_group.pack(fill=tk.X, pady=(0, 12))

        summary_box = ttk.Frame(summary_group)
        summary_box.pack(fill=tk.X)

        self.card_total = self._create_stat_card(summary_box, "Files Scanned", "0", "#334155")
        self.card_unchanged = self._create_stat_card(summary_box, "✓ Unchanged", "0", "#16A34A")
        self.card_modified = self._create_stat_card(summary_box, "⚠ Modified", "0", "#D97706")
        self.card_new = self._create_stat_card(summary_box, "+ New", "0", "#2563EB")
        self.card_deleted = self._create_stat_card(summary_box, "✕ Deleted", "0", "#DC2626")

        # 5. File Integrity Report Table (Treeview)
        table_group = ttk.LabelFrame(main_frame, text=" File Integrity Report (Double-click any row to inspect complete SHA-512 hashes) ", padding=8)
        table_group.pack(fill=tk.BOTH, expand=True, pady=(0, 10))

        columns = ("filename", "path", "status", "curr_hash", "base_hash", "size", "modified")
        self.tree = ttk.Treeview(table_group, columns=columns, show="headings", selectmode="browse")

        self.tree.heading("filename", text="File Name")
        self.tree.heading("path", text="Relative Path")
        self.tree.heading("status", text="Integrity Status")
        self.tree.heading("curr_hash", text="Current Hash (Prefix)")
        self.tree.heading("base_hash", text="Baseline Hash (Prefix)")
        self.tree.heading("size", text="Size (Bytes)")
        self.tree.heading("modified", text="Last Modified")

        self.tree.column("filename", width=140, anchor="w")
        self.tree.column("path", width=180, anchor="w")
        self.tree.column("status", width=110, anchor="center")
        self.tree.column("curr_hash", width=160, anchor="w")
        self.tree.column("base_hash", width=160, anchor="w")
        self.tree.column("size", width=85, anchor="e")
        self.tree.column("modified", width=130, anchor="center")

        # Scrollbars
        v_scroll = ttk.Scrollbar(table_group, orient=tk.VERTICAL, command=self.tree.yview)
        h_scroll = ttk.Scrollbar(table_group, orient=tk.HORIZONTAL, command=self.tree.xview)
        self.tree.configure(yscrollcommand=v_scroll.set, xscrollcommand=h_scroll.set)

        self.tree.grid(row=0, column=0, sticky="nsew")
        v_scroll.grid(row=0, column=1, sticky="ns")
        h_scroll.grid(row=1, column=0, sticky="ew")

        table_group.grid_rowconfigure(0, weight=1)
        table_group.grid_columnconfigure(0, weight=1)

        # Tags for row highlighting
        self.tree.tag_configure(STATUS_UNCHANGED, background="#F0FDF4", foreground="#14532D")
        self.tree.tag_configure(STATUS_MODIFIED, background="#FEF3C7", foreground="#78350F")
        self.tree.tag_configure(STATUS_NEW, background="#EFF6FF", foreground="#1E3A8A")
        self.tree.tag_configure(STATUS_DELETED, background="#FEE2E2", foreground="#7F1D1D")

        self.tree.bind("<Double-1>", self._on_tree_row_double_click)

        # 6. Bottom Progress & Status Bar
        status_bar = ttk.Frame(self.root, padding=(18, 6, 18, 10))
        status_bar.pack(fill=tk.X, side=tk.BOTTOM)

        self.progress_bar = ttk.Progressbar(status_bar, mode="determinate")
        self.progress_bar.pack(fill=tk.X, pady=(0, 4))

        self.status_lbl = ttk.Label(status_bar, text="Ready. Select a folder to begin.", font=("Segoe UI", 9))
        self.status_lbl.pack(side=tk.LEFT)

        self.engine_tag = ttk.Label(
            status_bar,
            text="SHA-512 Engine: Custom NIST FIPS 180-4 (Pure Python)",
            font=("Segoe UI", 8, "italic"),
            foreground="#64748B"
        )
        self.engine_tag.pack(side=tk.RIGHT)

    def _create_stat_card(self, parent: ttk.Frame, label_text: str, default_val: str, color_hex: str):
        """Helper to create visually appealing metric summary cards."""
        card = tk.Frame(parent, bg="#FFFFFF", padx=14, pady=8, relief=tk.SOLID, bd=1)
        card.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=4)

        title = tk.Label(card, text=label_text, font=("Segoe UI", 9), fg="#64748B", bg="#FFFFFF")
        title.pack(anchor="w")

        val = tk.Label(card, text=default_val, font=("Segoe UI", 16, "bold"), fg=color_hex, bg="#FFFFFF")
        val.pack(anchor="w")

        return val

    def _update_baseline_status_indicator(self):
        """Updates baseline existence status text."""
        if self.baseline_mgr.baseline_exists():
            meta = self.baseline_mgr.get_metadata()
            count = meta.get("total_files", "?") if meta else "?"
            created = meta.get("created_at", "Unknown") if meta else "Unknown"
            self.baseline_info_lbl.config(
                text=f"Baseline active: {count} files stored on {created}",
                foreground="#059669"
            )
        else:
            self.baseline_info_lbl.config(
                text="No baseline stored yet. Click 'CREATE BASELINE' to initialize.",
                foreground="#D97706"
            )

    def _set_ui_busy(self, busy: bool):
        """Disable or enable buttons during active worker thread execution."""
        self.is_busy = busy
        state = tk.DISABLED if busy else tk.NORMAL
        self.btn_create_baseline.config(state=state)
        self.btn_scan_changes.config(state=state)
        self.browse_btn.config(state=state)
        self.btn_verify.config(state=state)
        self.btn_export.config(state=state)
        self.btn_reset.config(state=state)

    def _on_browse_folder(self):
        chosen = filedialog.askdirectory(parent=self.root, title="Select Folder to Monitor")
        if chosen:
            self.folder_path_var.set(chosen)
            self.status_lbl.config(text=f"Selected folder: {chosen}")

    def _validate_selected_folder(self) -> Optional[Path]:
        path_str = self.folder_path_var.get().strip()
        if not path_str:
            messagebox.showwarning("No Folder Selected", "Please select a folder to monitor first.", parent=self.root)
            return None
        folder_path = Path(path_str)
        if not folder_path.exists():
            messagebox.showerror("Folder Missing", f"The directory does not exist:\n{path_str}", parent=self.root)
            return None
        if not folder_path.is_dir():
            messagebox.showerror("Invalid Path", f"The path is not a directory:\n{path_str}", parent=self.root)
            return None
        return folder_path

    # -------------------------------------------------------------------------
    # Baseline Creation
    # -------------------------------------------------------------------------
    def _on_create_baseline(self):
        folder_path = self._validate_selected_folder()
        if not folder_path:
            return

        # Confirm if overwriting existing baseline
        if self.baseline_mgr.baseline_exists():
            confirm = messagebox.askyesno(
                "Overwrite Baseline?",
                "An existing baseline is already stored.\nDo you want to re-scan and create a new baseline?",
                parent=self.root
            )
            if not confirm:
                return

        self._set_ui_busy(True)
        self.progress_bar["value"] = 0
        self.status_lbl.config(text="Creating baseline using custom SHA-512... Please wait.")

        def worker():
            try:
                def progress(idx, total, rel_p):
                    pct = (idx / total) * 100 if total > 0 else 0
                    self.root.after(0, lambda: self._update_progress(pct, f"Hashing [{idx}/{total}]: {rel_p}"))

                summary = self.monitor.create_baseline(str(folder_path), progress_callback=progress)
                self.root.after(0, lambda: self._on_baseline_complete(summary))
            except Exception as e:
                self.root.after(0, lambda: self._on_worker_error("Baseline Creation Error", str(e)))

        threading.Thread(target=worker, daemon=True).start()

    def _on_baseline_complete(self, summary: dict):
        self._set_ui_busy(False)
        self.progress_bar["value"] = 100
        self._update_baseline_status_indicator()

        count = summary["hashed_files"]
        elapsed = summary["elapsed_seconds"]
        self.status_lbl.config(text=f"Baseline created successfully – {count} files hashed in {elapsed}s.")

        # Update counter cards to reflect baseline state
        self.card_total.config(text=str(count))
        self.card_unchanged.config(text=str(count))
        self.card_modified.config(text="0")
        self.card_new.config(text="0")
        self.card_deleted.config(text="0")

        # Clear tree and populate with newly baselined files
        for item in self.tree.get_children():
            self.tree.delete(item)

        try:
            baseline_data = self.baseline_mgr.load_baseline()
            for rel_path, info in baseline_data.get("files", {}).items():
                fname = Path(rel_path).name
                h = info.get("sha512", "")
                h_display = f"{h[:16]}...{h[-8:]}" if len(h) >= 24 else h
                self.tree.insert(
                    "",
                    tk.END,
                    values=(
                        fname,
                        rel_path,
                        STATUS_SYMBOLS[STATUS_UNCHANGED],
                        h_display,
                        h_display,
                        f"{info.get('size_bytes', 0):,}",
                        info.get("modified_time", "—")
                    ),
                    tags=(STATUS_UNCHANGED,)
                )
        except Exception:
            pass

        messagebox.showinfo(
            "Baseline Created",
            f"Baseline successfully created!\n\n"
            f"Folder: {summary['folder_path']}\n"
            f"Files Hashed: {count}\n"
            f"Duration: {elapsed} seconds\n"
            f"Engine: Custom SHA-512 (From Scratch)",
            parent=self.root
        )

    # -------------------------------------------------------------------------
    # Scan for Changes
    # -------------------------------------------------------------------------
    def _on_scan_changes(self):
        folder_path = self._validate_selected_folder()
        if not folder_path:
            return

        if not self.baseline_mgr.baseline_exists():
            messagebox.showwarning(
                "Baseline Required",
                "No baseline found!\nPlease click 'CREATE BASELINE' first before scanning for changes.",
                parent=self.root
            )
            return

        self._set_ui_busy(True)
        self.progress_bar["value"] = 0
        self.status_lbl.config(text="Scanning folder and comparing SHA-512 hashes...")

        def worker():
            try:
                def progress(idx, total, rel_p):
                    pct = (idx / total) * 100 if total > 0 else 0
                    self.root.after(0, lambda: self._update_progress(pct, f"Scanning [{idx}/{total}]: {rel_p}"))

                result = self.monitor.scan_for_changes(str(folder_path), progress_callback=progress)
                self.root.after(0, lambda: self._on_scan_complete(result))
            except Exception as e:
                self.root.after(0, lambda: self._on_worker_error("Scan Error", str(e)))

        threading.Thread(target=worker, daemon=True).start()

    def _on_scan_complete(self, result: ScanResult):
        self._set_ui_busy(False)
        self.progress_bar["value"] = 100
        self.latest_scan_result = result

        # Update metrics cards
        self.card_total.config(text=str(result.total_files_scanned))
        self.card_unchanged.config(text=str(result.count_unchanged))
        self.card_modified.config(text=str(result.count_modified))
        self.card_new.config(text=str(result.count_new))
        self.card_deleted.config(text=str(result.count_deleted))

        # Clear and repopulate treeview
        for item in self.tree.get_children():
            self.tree.delete(item)

        for rec in result.records:
            curr_display = f"{rec.current_hash[:14]}...{rec.current_hash[-8:]}" if rec.current_hash else "—"
            base_display = f"{rec.baseline_hash[:14]}...{rec.baseline_hash[-8:]}" if rec.baseline_hash else "—"
            size_display = f"{rec.size_bytes:,}" if rec.size_bytes is not None else "—"

            item_id = self.tree.insert(
                "",
                tk.END,
                values=(
                    rec.filename,
                    rec.relative_path,
                    rec.status_symbol,
                    curr_display,
                    base_display,
                    size_display,
                    rec.modified_time or "—"
                ),
                tags=(rec.status,)
            )

        summary_msg = (
            f"Scan completed in {result.elapsed_seconds}s: "
            f"{result.count_unchanged} Unchanged, "
            f"{result.count_modified} Modified, "
            f"{result.count_new} New, "
            f"{result.count_deleted} Deleted."
        )
        self.status_lbl.config(text=summary_msg)

    def _update_progress(self, percent: float, status_msg: str):
        self.progress_bar["value"] = percent
        self.status_lbl.config(text=status_msg)

    def _on_worker_error(self, title: str, error_msg: str):
        self._set_ui_busy(False)
        self.progress_bar["value"] = 0
        self.status_lbl.config(text="An error occurred.")
        messagebox.showerror(title, f"Error encountered:\n{error_msg}", parent=self.root)

    # -------------------------------------------------------------------------
    # Auxiliary Features (Verification, Export, Reset, Details)
    # -------------------------------------------------------------------------
    def _on_tree_row_double_click(self, event):
        """Open detailed hash viewer on row double click."""
        selected = self.tree.selection()
        if not selected or not self.latest_scan_result:
            return

        item_vals = self.tree.item(selected[0], "values")
        if not item_vals:
            return

        rel_path = item_vals[1]
        matching_record = next((r for r in self.latest_scan_result.records if r.relative_path == rel_path), None)
        if matching_record:
            FileDetailsDialog(self.root, matching_record)

    def _on_open_verify_window(self):
        """Open the dedicated SHA-512 dual verification window."""
        VerificationWindow(self.root)

    def _on_export_report(self):
        """Export latest scan result to TXT or CSV."""
        if not self.latest_scan_result:
            messagebox.showinfo(
                "No Scan Available",
                "Please run 'SCAN FOR CHANGES' first to generate a report.",
                parent=self.root
            )
            return

        chosen_file = filedialog.asksaveasfilename(
            parent=self.root,
            title="Export File Integrity Report",
            defaultextension=".txt",
            filetypes=[
                ("Text Report (*.txt)", "*.txt"),
                ("CSV Spreadsheet (*.csv)", "*.csv")
            ]
        )

        if not chosen_file:
            return

        try:
            dest_path = Path(chosen_file)
            if dest_path.suffix.lower() == ".csv":
                ReportGenerator.export_csv_report(self.latest_scan_result, dest_path)
            else:
                ReportGenerator.export_text_report(self.latest_scan_result, dest_path)

            messagebox.showinfo(
                "Report Exported",
                f"Report successfully saved to:\n{dest_path}",
                parent=self.root
            )
        except Exception as e:
            messagebox.showerror("Export Error", f"Failed to export report:\n{e}", parent=self.root)

    def _on_reset_baseline(self):
        """Safely delete baseline with confirmation."""
        if not self.baseline_mgr.baseline_exists():
            messagebox.showinfo("Reset Baseline", "No stored baseline exists.", parent=self.root)
            return

        confirm = messagebox.askyesno(
            "Confirm Baseline Reset",
            "Are you sure you want to delete the stored baseline?\n"
            "You will need to create a new baseline before scanning again.",
            parent=self.root
        )
        if confirm:
            try:
                self.baseline_mgr.reset_baseline()
                self._update_baseline_status_indicator()
                for item in self.tree.get_children():
                    self.tree.delete(item)
                self.card_total.config(text="0")
                self.card_unchanged.config(text="0")
                self.card_modified.config(text="0")
                self.card_new.config(text="0")
                self.card_deleted.config(text="0")
                self.status_lbl.config(text="Baseline successfully reset.")
                messagebox.showinfo("Baseline Reset", "Stored baseline has been deleted.", parent=self.root)
            except Exception as e:
                messagebox.showerror("Reset Error", f"Could not reset baseline:\n{e}", parent=self.root)


def main():
    root = tk.Tk()
    app = SecureWatchApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
