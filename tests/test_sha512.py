"""
================================================================================
Test Suite: Custom SHA-512 vs Python hashlib.sha512
================================================================================
Module: tests/test_sha512.py
Purpose: Thoroughly validates the scratch-built SHA-512 implementation
         against the reference NIST FIPS 180-4 and Python's standard
         hashlib.sha512 across empty, short, long, boundary, binary,
         chunked, and file inputs.
================================================================================
"""

import hashlib
import os
import sys
import tempfile
import unittest
from pathlib import Path

# Ensure root workspace directory is in sys.path
ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from sha512_custom import SHA512, sha512_bytes, sha512_string, sha512_file


class TestCustomSHA512(unittest.TestCase):
    """Rigorous comparison tests between custom SHA-512 and hashlib.sha512."""

    def _assert_matches_hashlib(self, data: bytes, description: str = ""):
        """Helper to assert exact match between custom and reference hashlib."""
        expected = hashlib.sha512(data).hexdigest()
        actual = sha512_bytes(data)
        self.assertEqual(
            actual,
            expected,
            f"MISMATCH for [{description}]!\nExpected (hashlib): {expected}\nActual (custom)   : {actual}"
        )

    def test_01_empty_input(self):
        """Test hash of empty string / 0 bytes (NIST standard vector)."""
        # NIST standard known digest for empty string:
        # cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e
        data = b""
        expected_known = (
            "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce"
            "47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"
        )
        actual = sha512_bytes(data)
        self.assertEqual(actual, expected_known)
        self._assert_matches_hashlib(data, "empty input")

    def test_02_short_strings(self):
        """Test classic standard test vectors."""
        # Vector 1: 'abc'
        self._assert_matches_hashlib(b"abc", "string 'abc'")

        # Vector 2: 'The quick brown fox jumps over the lazy dog'
        fox = b"The quick brown fox jumps over the lazy dog"
        self._assert_matches_hashlib(fox, "quick brown fox")

        # Vector 3: 'The quick brown fox jumps over the lazy dog.' (with period - avalanche check)
        fox_dot = b"The quick brown fox jumps over the lazy dog."
        self._assert_matches_hashlib(fox_dot, "quick brown fox with dot")
        self.assertNotEqual(sha512_bytes(fox), sha512_bytes(fox_dot))

    def test_03_block_boundary_lengths(self):
        """
        Test block boundary edges around 111, 112, 127, 128, 129, 239, 240, 256 bytes.
        In SHA-512, blocks are 128 bytes, with 16 bytes reserved for length.
        Boundary at (len % 128 == 112) is the exact padding boundary!
        """
        boundary_lengths = [
            1, 15, 16, 32, 64, 110, 111, 112, 113, 127, 128, 129,
            223, 224, 239, 240, 241, 255, 256, 257, 500, 1024
        ]
        for length in boundary_lengths:
            data = bytes([i % 256 for i in range(length)])
            self._assert_matches_hashlib(data, f"boundary length={length} bytes")

    def test_04_binary_and_random_data(self):
        """Test arbitrary binary bytes including all 0x00 to 0xFF."""
        # All 256 possible bytes
        all_bytes = bytes(range(256))
        self._assert_matches_hashlib(all_bytes, "all 256 byte values")

        # Repeated zeroes
        zeros = b"\x00" * 1000
        self._assert_matches_hashlib(zeros, "1000 null bytes")

        # Repeated 0xFF
        ones = b"\xFF" * 1000
        self._assert_matches_hashlib(ones, "1000 0xFF bytes")

    def test_05_streaming_chunk_sizes(self):
        """
        Verify that feeding bytes incrementally via .update() in arbitrary chunk sizes
        yields identical output to single-pass hashing.
        """
        payload = b"SecureWatch Incremental Streaming Test - " * 50  # ~2 KB
        expected = hashlib.sha512(payload).hexdigest()

        # Chunk sizes to test: 1 byte at a time, 3 bytes, 7 bytes, 64 bytes, 128 bytes, 256 bytes
        chunk_sizes = [1, 3, 7, 13, 64, 127, 128, 129, 256, 1000]
        for sz in chunk_sizes:
            hasher = SHA512()
            for i in range(0, len(payload), sz):
                hasher.update(payload[i : i + sz])
            actual = hasher.hexdigest()
            self.assertEqual(
                actual,
                expected,
                f"Streaming mismatch with chunk size {sz}"
            )

    def test_06_large_payload(self):
        """Test a larger payload (500 KB) to ensure accuracy and 64-bit counter behavior."""
        large_data = b"BTech_CNS_PBA_SHA512_LargeFile_Payload_Check_" * 11000  # ~506 KB
        self._assert_matches_hashlib(large_data, "500KB large payload")

    def test_07_file_hashing(self):
        """Test file hashing via temporary files of various sizes."""
        with tempfile.TemporaryDirectory() as tmpdir:
            tmppath = Path(tmpdir)

            # Test 1: Empty file
            empty_file = tmppath / "empty.bin"
            empty_file.write_bytes(b"")
            self.assertEqual(
                sha512_file(empty_file),
                hashlib.sha512(b"").hexdigest()
            )

            # Test 2: Text file
            txt_file = tmppath / "notes.txt"
            content = b"File Integrity Monitoring System - University Demonstration 2026."
            txt_file.write_bytes(content)
            self.assertEqual(
                sha512_file(txt_file),
                hashlib.sha512(content).hexdigest()
            )

            # Test 3: Binary pseudo-random file (100 KB)
            bin_file = tmppath / "sample.dat"
            bin_data = bytes((i * 37 + 13) % 256 for i in range(100_000))
            bin_file.write_bytes(bin_data)
            self.assertEqual(
                sha512_file(bin_file),
                hashlib.sha512(bin_data).hexdigest()
            )


if __name__ == "__main__":
    unittest.main(verbosity=2)
