"""
================================================================================
SecureWatch - SHA-512 Custom Implementation (From Scratch)
================================================================================
Module: sha512_custom.py
Purpose: Complete implementation of the SHA-512 cryptographic hash algorithm
         strictly according to the NIST FIPS PUB 180-4 standard specification.
Author: B.Tech Cryptography & Network Security Student Project

Features:
- Pure Python 3 implementation with ZERO use of hashlib.sha512.
- 64-bit unsigned arithmetic and bitwise rotations.
- 1024-bit (128-byte) block processing.
- 80-round compression with message schedule generation.
- Full streaming support (incremental updates with buffer) for memory-safe
  hashing of large files.
- Companion helper functions: sha512_bytes, sha512_string, and sha512_file.
================================================================================
"""

import struct
from pathlib import Path
from typing import Union, BinaryIO

# -----------------------------------------------------------------------------
# 64-bit Bitmask: Ensures all additions and operations strictly wrap at 2^64
# -----------------------------------------------------------------------------
MASK64 = 0xFFFFFFFFFFFFFFFF

# -----------------------------------------------------------------------------
# Initial Hash Values H(0) (NIST FIPS 180-4 Section 5.3.5)
# First 64 bits of the fractional parts of the square roots of the first 8 primes:
# 2, 3, 5, 7, 11, 13, 17, 19
# -----------------------------------------------------------------------------
INITIAL_H = (
    0x6A09E667F3BCC908,
    0xBB67AE8584CAA73B,
    0x3C6EF372FE94F82B,
    0xA54FF53A5F1D36F1,
    0x510E527FADE682D1,
    0x9B05688C2B3E6C1F,
    0x1F83D9ABFB41BD6B,
    0x5BE0CD19137E2179,
)

# -----------------------------------------------------------------------------
# SHA-512 Round Constants K_0 to K_79 (NIST FIPS 180-4 Section 4.2.3)
# First 64 bits of the fractional parts of the cube roots of the first 80 primes:
# 2 through 409
# -----------------------------------------------------------------------------
K = (
    0x428A2F98D728AE22, 0x7137449123EF65CD, 0xB5C0FBCFEC4D3B2F, 0xE9B5DBA58189DBBC,
    0x3956C25BF348B538, 0x59F111F1B605D019, 0x923F82A4AF194F9B, 0xAB1C5ED5DA6D8118,
    0xD807AA98A3030242, 0x12835B0145706FBE, 0x243185BE4EE4B28C, 0x550C7DC3D5FFB4E2,
    0x72BE5D74F27B896F, 0x80DEB1FE3B1696B1, 0x9BDC06A725C71235, 0xC19BF174CF692694,
    0xE49B69C19EF14AD2, 0xEFBE4786384F25E3, 0x0FC19DC68B8CD5B5, 0x240CA1CC77AC9C65,
    0x2DE92C6F592B0275, 0x4A7484AA6EA6E483, 0x5CB0A9DCBD41FBD4, 0x76F988DA831153B5,
    0x983E5152EE66DFAB, 0xA831C66D2DB43210, 0xB00327C898FB213F, 0xBF597FC7BEEF0EE4,
    0xC6E00BF33DA88FC2, 0xD5A79147930AA725, 0x06CA6351E003826F, 0x142929670A0E6E70,
    0x27B70A8546D22FFC, 0x2E1B21385C26C926, 0x4D2C6DFC5AC42AED, 0x53380D139D95B3DF,
    0x650A73548BAF63DE, 0x766A0ABB3C77B2A8, 0x81C2C92E47EDAEE6, 0x92722C851482353B,
    0xA2BFE8A14CF10364, 0xA81A664BBC423001, 0xC24B8B70D0F89791, 0xC76C51A30654BE30,
    0xD192E819D6EF5218, 0xD69906245565A910, 0xF40E35855771202A, 0x106AA07032BBD1B8,
    0x19A4C116B8D2D0C8, 0x1E376C085141AB53, 0x2748774CDF8EEB99, 0x34B0BCB5E19B48A8,
    0x391C0CB3C5C95A63, 0x4ED8AA4AE3418ACB, 0x5B9CCA4F7763E373, 0x682E6FF3D6B2B8A3,
    0x748F82EE5DEFB2FC, 0x78A5636F43172F60, 0x84C87814A1F0AB72, 0x8CC702081A6439EC,
    0x90BEFFFA23631E28, 0xA4506CEBDE82BDE9, 0xBEF9A3F7B2C67915, 0xC67178F2E372532B,
    0xCA273ECEEA26619C, 0xD186B8C721C0C207, 0xEADA7DD6CDE0EB1E, 0xF57D4F7FEE6ED178,
    0x06F067AA72176FBA, 0x0A637DC5A2C898A6, 0x113F9804BEF90DAE, 0x1B710B35131C471B,
    0x28DB77F523047D84, 0x32CAAB7B40C72493, 0x3C9EBE0A15C9BEBC, 0x431D67C49C100D4C,
    0x4CC5D4BECB3E42B6, 0x597F299CFC657E2A, 0x5FCB6FAB3AD6FAEC, 0x6C44198C4A475817,
)


# -----------------------------------------------------------------------------
# Bitwise Helper Operations (64-bit Rotations, Shifts, and Logical Functions)
# -----------------------------------------------------------------------------
def _rotr(x: int, n: int) -> int:
    """Circular right rotation of a 64-bit integer by n bits."""
    return ((x >> n) | (x << (64 - n))) & MASK64


def _shr(x: int, n: int) -> int:
    """Right shift of a 64-bit integer by n bits."""
    return (x >> n) & MASK64


def _ch(x: int, y: int, z: int) -> int:
    """Choice function: Ch(x, y, z) = (x AND y) XOR (NOT x AND z)"""
    return (x & y) ^ (~x & z)


def _maj(x: int, y: int, z: int) -> int:
    """Majority function: Maj(x, y, z) = (x AND y) XOR (x AND z) XOR (y AND z)"""
    return (x & y) ^ (x & z) ^ (y & z)


def _sigma0(x: int) -> int:
    """Upper Sigma 0 function for SHA-512."""
    return _rotr(x, 28) ^ _rotr(x, 34) ^ _rotr(x, 39)


def _sigma1(x: int) -> int:
    """Upper Sigma 1 function for SHA-512."""
    return _rotr(x, 14) ^ _rotr(x, 18) ^ _rotr(x, 41)


def _gamma0(x: int) -> int:
    """Lower sigma 0 function for SHA-512 message schedule expansion."""
    return _rotr(x, 1) ^ _rotr(x, 8) ^ _shr(x, 7)


def _gamma1(x: int) -> int:
    """Lower sigma 1 function for SHA-512 message schedule expansion."""
    return _rotr(x, 19) ^ _rotr(x, 61) ^ _shr(x, 6)


# -----------------------------------------------------------------------------
# SHA512 Core Class (Incremental/Streaming Object)
# -----------------------------------------------------------------------------
class SHA512:
    """
    A pure Python implementation of SHA-512 with support for streaming/chunking.
    
    Usage:
        hasher = SHA512()
        hasher.update(b"Hello, world!")
        digest = hasher.hexdigest()
    """

    def __init__(self, data: bytes = b""):
        # Working hash values initialized to standard H(0)
        self._h = list(INITIAL_H)
        # Buffer for incoming bytes smaller than one 1024-bit block (128 bytes)
        self._buffer = bytearray()
        # Total message length in bytes processed so far
        self._total_bytes = 0

        if data:
            self.update(data)

    def update(self, data: Union[bytes, bytearray, memoryview]) -> "SHA512":
        """
        Incrementally feed data bytes into the SHA-512 engine.
        Processes complete 128-byte (1024-bit) blocks as soon as they are available.
        """
        if isinstance(data, str):
            raise TypeError("SHA512.update() requires bytes-like object, not str.")

        self._total_bytes += len(data)
        self._buffer.extend(data)

        # Process all fully accumulated 128-byte blocks
        while len(self._buffer) >= 128:
            block = bytes(self._buffer[:128])
            self._process_block(block, self._h)
            del self._buffer[:128]

        return self

    @staticmethod
    def _process_block(block: bytes, h_state: list[int]) -> None:
        """
        Processes a single 128-byte (1024-bit) block through the 80 compression rounds.
        Updates the h_state in place.
        """
        # 1. Unpack the 128-byte block into 16 64-bit big-endian words (W_0 to W_15)
        w = list(struct.unpack(">16Q", block)) + [0] * 64

        # 2. Expand into 80 words for the message schedule
        # For t = 16 to 79:
        # W_t = gamma1(W_{t-2}) + W_{t-7} + gamma0(W_{t-15}) + W_{t-16}
        for t in range(16, 80):
            val = (
                _gamma1(w[t - 2])
                + w[t - 7]
                + _gamma0(w[t - 15])
                + w[t - 16]
            ) & MASK64
            w[t] = val

        # 3. Initialize working variables with current hash values
        a, b, c, d, e, f, g, h = h_state

        # 4. Perform the 80 compression rounds
        for t in range(80):
            t1 = (h + _sigma1(e) + _ch(e, f, g) + K[t] + w[t]) & MASK64
            t2 = (_sigma0(a) + _maj(a, b, c)) & MASK64

            h = g
            g = f
            f = e
            e = (d + t1) & MASK64
            d = c
            c = b
            b = a
            a = (t1 + t2) & MASK64

        # 5. Compute the new intermediate hash values
        h_state[0] = (h_state[0] + a) & MASK64
        h_state[1] = (h_state[1] + b) & MASK64
        h_state[2] = (h_state[2] + c) & MASK64
        h_state[3] = (h_state[3] + d) & MASK64
        h_state[4] = (h_state[4] + e) & MASK64
        h_state[5] = (h_state[5] + f) & MASK64
        h_state[6] = (h_state[6] + g) & MASK64
        h_state[7] = (h_state[7] + h) & MASK64

    def copy(self) -> "SHA512":
        """Return a copy of the current SHA-512 state."""
        clone = SHA512()
        clone._h = list(self._h)
        clone._buffer = bytearray(self._buffer)
        clone._total_bytes = self._total_bytes
        return clone

    def digest(self) -> bytes:
        """
        Produce the final 64-byte (512-bit) binary digest.
        Does not mutate the internal state of the hasher (can be called repeatedly
        or followed by further updates).
        """
        # Create a working copy of state to finalize
        h_state = list(self._h)
        final_buffer = bytearray(self._buffer)
        total_bits = self._total_bytes * 8

        # 1. Append the '1' bit as byte 0x80
        final_buffer.append(0x80)

        # 2. Append zero bytes until length in bytes is congruent to 112 mod 128
        # In SHA-512, length field is 128 bits (16 bytes). 128 - 16 = 112.
        rem = len(final_buffer) % 128
        if rem <= 112:
            pad_len = 112 - rem
        else:
            pad_len = (128 + 112) - rem
        final_buffer.extend(b"\x00" * pad_len)

        # 3. Append the 128-bit big-endian original message length in bits
        # High 64 bits and low 64 bits
        high_64 = (total_bits >> 64) & MASK64
        low_64 = total_bits & MASK64
        final_buffer.extend(struct.pack(">QQ", high_64, low_64))

        # 4. Process the final 1 or 2 padded blocks
        for offset in range(0, len(final_buffer), 128):
            block = bytes(final_buffer[offset : offset + 128])
            self._process_block(block, h_state)

        # 5. Pack the 8 64-bit words into 64 bytes (512 bits)
        return struct.pack(">8Q", *h_state)

    def hexdigest(self) -> str:
        """Produce the final 128-character lowercase hexadecimal hash string."""
        return self.digest().hex()


# -----------------------------------------------------------------------------
# Convenient Helper Functions
# -----------------------------------------------------------------------------
def sha512_bytes(data: bytes) -> str:
    """Compute SHA-512 hex digest of a byte sequence."""
    hasher = SHA512()
    hasher.update(data)
    return hasher.hexdigest()


def sha512_string(text: str, encoding: str = "utf-8") -> str:
    """Compute SHA-512 hex digest of a text string."""
    return sha512_bytes(text.encode(encoding))


def sha512_file(filepath: Union[str, Path], chunk_size: int = 65536) -> str:
    """
    Compute SHA-512 hex digest of a file in chunks (default 64 KB).
    Memory efficient: safe for any file size from 0 bytes to multi-gigabytes.
    """
    path = Path(filepath)
    if not path.is_file():
        raise FileNotFoundError(f"File not found: {path}")

    hasher = SHA512()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(chunk_size)
            if not chunk:
                break
            hasher.update(chunk)

    return hasher.hexdigest()


if __name__ == "__main__":
    # Quick self-test demonstration
    test_msg = b"SecureWatch"
    digest = sha512_bytes(test_msg)
    print(f"Message: {test_msg}")
    print(f"Custom SHA-512: {digest}")
    print(f"Digest length : {len(digest)} characters (512 bits / 64 bytes)")
