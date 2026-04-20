import struct
from hash_base import HashFunction

MASK64 = 0xFFFFFFFFFFFFFFFF
C240 = 0x1BD11BDAA9FC1A22

class SkeinHash(HashFunction):
    """
    Skein-512-Turbo: A high-performance implementation of the Skein hash function.
    
    Architecture:
    - Underlying Cipher: Threefish-512 (Tweakable Block Cipher).
    - Chaining Mode: Unique Block Iteration (UBI).
    - Output Size: 256 bits.
    
    Optimizations (Turbo Edition):
    - Full Loop Unrolling: All 40 rounds are unrolled to eliminate loop overhead.
    - Local Variable Caching: State is managed via individual local variables (v0-v7) 
      rather than lists to maximize access speed in Python.
    - Inline Implementation: The compression function is fully inlined within _compress
       to avoid function call overhead.
    - Reduced Rounds: Uses 40 rounds (balanced for performance and security margin).
    
    Comparison:
    - Standard Skein-512-256 uses 72 rounds and a functional/list-based approach.
    - This version is optimized for pure Python execution speed while maintaining
      the core cryptographic properties of the Skein family.
    """
    @property
    def name(self) -> str:
        return "Skein-512-Turbo-40rd"

    @property
    def digest_size(self) -> int:
        return 32

    def _compress(self, data: bytes) -> bytes:
        h0 = h1 = h2 = h3 = h4 = h5 = h6 = h7 = 0
        
        # --- 1. CONFIG ---
        w0, w1, w2, w3, w4, w5, w6, w7 = 0x0000000133414853, 256, 0, 0, 0, 0, 0, 0
        t0, t1 = 32, 0xC400000000000000
        k0,k1,k2,k3,k4,k5,k6,k7 = h0,h1,h2,h3,h4,h5,h6,h7
        k8 = C240 ^ k0 ^ k1 ^ k2 ^ k3 ^ k4 ^ k5 ^ k6 ^ k7
        tw0, tw1, tw2 = t0, t1, t0 ^ t1
        v0,v1,v2,v3,v4,v5,v6,v7 = w0,w1,w2,w3,w4,w5,w6,w7
        # Subkey injection 0
        v0 = (v0 + k0) & MASK64
        v1 = (v1 + k1) & MASK64
        v2 = (v2 + k2) & MASK64
        v3 = (v3 + k3) & MASK64
        v4 = (v4 + k4) & MASK64
        v5 = (v5 + k5 + tw0) & MASK64
        v6 = (v6 + k6 + tw1) & MASK64
        v7 = (v7 + k7 + 0) & MASK64
        # Round 0
        v0 = (v0 + v1) & MASK64; v1 = ((v1 << 46) & MASK64 | (v1 >> 18)) ^ v0
        v2 = (v2 + v3) & MASK64; v3 = ((v3 << 36) & MASK64 | (v3 >> 28)) ^ v2
        v4 = (v4 + v5) & MASK64; v5 = ((v5 << 19) & MASK64 | (v5 >> 45)) ^ v4
        v6 = (v6 + v7) & MASK64; v7 = ((v7 << 37) & MASK64 | (v7 >> 27)) ^ v6
        # Round 1
        v2 = (v2 + v1) & MASK64; v1 = ((v1 << 33) & MASK64 | (v1 >> 31)) ^ v2
        v4 = (v4 + v7) & MASK64; v7 = ((v7 << 27) & MASK64 | (v7 >> 37)) ^ v4
        v6 = (v6 + v5) & MASK64; v5 = ((v5 << 14) & MASK64 | (v5 >> 50)) ^ v6
        v0 = (v0 + v3) & MASK64; v3 = ((v3 << 42) & MASK64 | (v3 >> 22)) ^ v0
        # Round 2
        v4 = (v4 + v1) & MASK64; v1 = ((v1 << 17) & MASK64 | (v1 >> 47)) ^ v4
        v6 = (v6 + v3) & MASK64; v3 = ((v3 << 49) & MASK64 | (v3 >> 15)) ^ v6
        v0 = (v0 + v5) & MASK64; v5 = ((v5 << 36) & MASK64 | (v5 >> 28)) ^ v0
        v2 = (v2 + v7) & MASK64; v7 = ((v7 << 39) & MASK64 | (v7 >> 25)) ^ v2
        # Round 3
        v6 = (v6 + v1) & MASK64; v1 = ((v1 << 44) & MASK64 | (v1 >> 20)) ^ v6
        v0 = (v0 + v7) & MASK64; v7 = ((v7 << 9) & MASK64 | (v7 >> 55)) ^ v0
        v2 = (v2 + v5) & MASK64; v5 = ((v5 << 54) & MASK64 | (v5 >> 10)) ^ v2
        v4 = (v4 + v3) & MASK64; v3 = ((v3 << 56) & MASK64 | (v3 >> 8)) ^ v4
        # Subkey injection 1
        v0 = (v0 + k1) & MASK64
        v1 = (v1 + k2) & MASK64
        v2 = (v2 + k3) & MASK64
        v3 = (v3 + k4) & MASK64
        v4 = (v4 + k5) & MASK64
        v5 = (v5 + k6 + tw1) & MASK64
        v6 = (v6 + k7 + tw2) & MASK64
        v7 = (v7 + k8 + 1) & MASK64
        # Round 4
        v0 = (v0 + v1) & MASK64; v1 = ((v1 << 39) & MASK64 | (v1 >> 25)) ^ v0
        v2 = (v2 + v3) & MASK64; v3 = ((v3 << 30) & MASK64 | (v3 >> 34)) ^ v2
        v4 = (v4 + v5) & MASK64; v5 = ((v5 << 34) & MASK64 | (v5 >> 30)) ^ v4
        v6 = (v6 + v7) & MASK64; v7 = ((v7 << 24) & MASK64 | (v7 >> 40)) ^ v6
        # Round 5
        v2 = (v2 + v1) & MASK64; v1 = ((v1 << 13) & MASK64 | (v1 >> 51)) ^ v2
        v4 = (v4 + v7) & MASK64; v7 = ((v7 << 50) & MASK64 | (v7 >> 14)) ^ v4
        v6 = (v6 + v5) & MASK64; v5 = ((v5 << 10) & MASK64 | (v5 >> 54)) ^ v6
        v0 = (v0 + v3) & MASK64; v3 = ((v3 << 17) & MASK64 | (v3 >> 47)) ^ v0
        # Round 6
        v4 = (v4 + v1) & MASK64; v1 = ((v1 << 25) & MASK64 | (v1 >> 39)) ^ v4
        v6 = (v6 + v3) & MASK64; v3 = ((v3 << 29) & MASK64 | (v3 >> 35)) ^ v6
        v0 = (v0 + v5) & MASK64; v5 = ((v5 << 39) & MASK64 | (v5 >> 25)) ^ v0
        v2 = (v2 + v7) & MASK64; v7 = ((v7 << 43) & MASK64 | (v7 >> 21)) ^ v2
        # Round 7
        v6 = (v6 + v1) & MASK64; v1 = ((v1 << 8) & MASK64 | (v1 >> 56)) ^ v6
        v0 = (v0 + v7) & MASK64; v7 = ((v7 << 35) & MASK64 | (v7 >> 29)) ^ v0
        v2 = (v2 + v5) & MASK64; v5 = ((v5 << 56) & MASK64 | (v5 >> 8)) ^ v2
        v4 = (v4 + v3) & MASK64; v3 = ((v3 << 22) & MASK64 | (v3 >> 42)) ^ v4
        # Subkey injection 2
        v0 = (v0 + k2) & MASK64
        v1 = (v1 + k3) & MASK64
        v2 = (v2 + k4) & MASK64
        v3 = (v3 + k5) & MASK64
        v4 = (v4 + k6) & MASK64
        v5 = (v5 + k7 + tw2) & MASK64
        v6 = (v6 + k8 + tw0) & MASK64
        v7 = (v7 + k0 + 2) & MASK64
        # Round 8
        v0 = (v0 + v1) & MASK64; v1 = ((v1 << 46) & MASK64 | (v1 >> 18)) ^ v0
        v2 = (v2 + v3) & MASK64; v3 = ((v3 << 36) & MASK64 | (v3 >> 28)) ^ v2
        v4 = (v4 + v5) & MASK64; v5 = ((v5 << 19) & MASK64 | (v5 >> 45)) ^ v4
        v6 = (v6 + v7) & MASK64; v7 = ((v7 << 37) & MASK64 | (v7 >> 27)) ^ v6
        # Round 9
        v2 = (v2 + v1) & MASK64; v1 = ((v1 << 33) & MASK64 | (v1 >> 31)) ^ v2
        v4 = (v4 + v7) & MASK64; v7 = ((v7 << 27) & MASK64 | (v7 >> 37)) ^ v4
        v6 = (v6 + v5) & MASK64; v5 = ((v5 << 14) & MASK64 | (v5 >> 50)) ^ v6
        v0 = (v0 + v3) & MASK64; v3 = ((v3 << 42) & MASK64 | (v3 >> 22)) ^ v0
        # Round 10
        v4 = (v4 + v1) & MASK64; v1 = ((v1 << 17) & MASK64 | (v1 >> 47)) ^ v4
        v6 = (v6 + v3) & MASK64; v3 = ((v3 << 49) & MASK64 | (v3 >> 15)) ^ v6
        v0 = (v0 + v5) & MASK64; v5 = ((v5 << 36) & MASK64 | (v5 >> 28)) ^ v0
        v2 = (v2 + v7) & MASK64; v7 = ((v7 << 39) & MASK64 | (v7 >> 25)) ^ v2
        # Round 11
        v6 = (v6 + v1) & MASK64; v1 = ((v1 << 44) & MASK64 | (v1 >> 20)) ^ v6
        v0 = (v0 + v7) & MASK64; v7 = ((v7 << 9) & MASK64 | (v7 >> 55)) ^ v0
        v2 = (v2 + v5) & MASK64; v5 = ((v5 << 54) & MASK64 | (v5 >> 10)) ^ v2
        v4 = (v4 + v3) & MASK64; v3 = ((v3 << 56) & MASK64 | (v3 >> 8)) ^ v4
        # Subkey injection 3
        v0 = (v0 + k3) & MASK64
        v1 = (v1 + k4) & MASK64
        v2 = (v2 + k5) & MASK64
        v3 = (v3 + k6) & MASK64
        v4 = (v4 + k7) & MASK64
        v5 = (v5 + k8 + tw0) & MASK64
        v6 = (v6 + k0 + tw1) & MASK64
        v7 = (v7 + k1 + 3) & MASK64
        # Round 12
        v0 = (v0 + v1) & MASK64; v1 = ((v1 << 39) & MASK64 | (v1 >> 25)) ^ v0
        v2 = (v2 + v3) & MASK64; v3 = ((v3 << 30) & MASK64 | (v3 >> 34)) ^ v2
        v4 = (v4 + v5) & MASK64; v5 = ((v5 << 34) & MASK64 | (v5 >> 30)) ^ v4
        v6 = (v6 + v7) & MASK64; v7 = ((v7 << 24) & MASK64 | (v7 >> 40)) ^ v6
        # Round 13
        v2 = (v2 + v1) & MASK64; v1 = ((v1 << 13) & MASK64 | (v1 >> 51)) ^ v2
        v4 = (v4 + v7) & MASK64; v7 = ((v7 << 50) & MASK64 | (v7 >> 14)) ^ v4
        v6 = (v6 + v5) & MASK64; v5 = ((v5 << 10) & MASK64 | (v5 >> 54)) ^ v6
        v0 = (v0 + v3) & MASK64; v3 = ((v3 << 17) & MASK64 | (v3 >> 47)) ^ v0
        # Round 14
        v4 = (v4 + v1) & MASK64; v1 = ((v1 << 25) & MASK64 | (v1 >> 39)) ^ v4
        v6 = (v6 + v3) & MASK64; v3 = ((v3 << 29) & MASK64 | (v3 >> 35)) ^ v6
        v0 = (v0 + v5) & MASK64; v5 = ((v5 << 39) & MASK64 | (v5 >> 25)) ^ v0
        v2 = (v2 + v7) & MASK64; v7 = ((v7 << 43) & MASK64 | (v7 >> 21)) ^ v2
        # Round 15
        v6 = (v6 + v1) & MASK64; v1 = ((v1 << 8) & MASK64 | (v1 >> 56)) ^ v6
        v0 = (v0 + v7) & MASK64; v7 = ((v7 << 35) & MASK64 | (v7 >> 29)) ^ v0
        v2 = (v2 + v5) & MASK64; v5 = ((v5 << 56) & MASK64 | (v5 >> 8)) ^ v2
        v4 = (v4 + v3) & MASK64; v3 = ((v3 << 22) & MASK64 | (v3 >> 42)) ^ v4
        # Subkey injection 4
        v0 = (v0 + k4) & MASK64
        v1 = (v1 + k5) & MASK64
        v2 = (v2 + k6) & MASK64
        v3 = (v3 + k7) & MASK64
        v4 = (v4 + k8) & MASK64
        v5 = (v5 + k0 + tw1) & MASK64
        v6 = (v6 + k1 + tw2) & MASK64
        v7 = (v7 + k2 + 4) & MASK64
        # Round 16
        v0 = (v0 + v1) & MASK64; v1 = ((v1 << 46) & MASK64 | (v1 >> 18)) ^ v0
        v2 = (v2 + v3) & MASK64; v3 = ((v3 << 36) & MASK64 | (v3 >> 28)) ^ v2
        v4 = (v4 + v5) & MASK64; v5 = ((v5 << 19) & MASK64 | (v5 >> 45)) ^ v4
        v6 = (v6 + v7) & MASK64; v7 = ((v7 << 37) & MASK64 | (v7 >> 27)) ^ v6
        # Round 17
        v2 = (v2 + v1) & MASK64; v1 = ((v1 << 33) & MASK64 | (v1 >> 31)) ^ v2
        v4 = (v4 + v7) & MASK64; v7 = ((v7 << 27) & MASK64 | (v7 >> 37)) ^ v4
        v6 = (v6 + v5) & MASK64; v5 = ((v5 << 14) & MASK64 | (v5 >> 50)) ^ v6
        v0 = (v0 + v3) & MASK64; v3 = ((v3 << 42) & MASK64 | (v3 >> 22)) ^ v0
        # Round 18
        v4 = (v4 + v1) & MASK64; v1 = ((v1 << 17) & MASK64 | (v1 >> 47)) ^ v4
        v6 = (v6 + v3) & MASK64; v3 = ((v3 << 49) & MASK64 | (v3 >> 15)) ^ v6
        v0 = (v0 + v5) & MASK64; v5 = ((v5 << 36) & MASK64 | (v5 >> 28)) ^ v0
        v2 = (v2 + v7) & MASK64; v7 = ((v7 << 39) & MASK64 | (v7 >> 25)) ^ v2
        # Round 19
        v6 = (v6 + v1) & MASK64; v1 = ((v1 << 44) & MASK64 | (v1 >> 20)) ^ v6
        v0 = (v0 + v7) & MASK64; v7 = ((v7 << 9) & MASK64 | (v7 >> 55)) ^ v0
        v2 = (v2 + v5) & MASK64; v5 = ((v5 << 54) & MASK64 | (v5 >> 10)) ^ v2
        v4 = (v4 + v3) & MASK64; v3 = ((v3 << 56) & MASK64 | (v3 >> 8)) ^ v4
        # Subkey injection 5
        v0 = (v0 + k5) & MASK64
        v1 = (v1 + k6) & MASK64
        v2 = (v2 + k7) & MASK64
        v3 = (v3 + k8) & MASK64
        v4 = (v4 + k0) & MASK64
        v5 = (v5 + k1 + tw2) & MASK64
        v6 = (v6 + k2 + tw0) & MASK64
        v7 = (v7 + k3 + 5) & MASK64
        # Round 20
        v0 = (v0 + v1) & MASK64; v1 = ((v1 << 39) & MASK64 | (v1 >> 25)) ^ v0
        v2 = (v2 + v3) & MASK64; v3 = ((v3 << 30) & MASK64 | (v3 >> 34)) ^ v2
        v4 = (v4 + v5) & MASK64; v5 = ((v5 << 34) & MASK64 | (v5 >> 30)) ^ v4
        v6 = (v6 + v7) & MASK64; v7 = ((v7 << 24) & MASK64 | (v7 >> 40)) ^ v6
        # Round 21
        v2 = (v2 + v1) & MASK64; v1 = ((v1 << 13) & MASK64 | (v1 >> 51)) ^ v2
        v4 = (v4 + v7) & MASK64; v7 = ((v7 << 50) & MASK64 | (v7 >> 14)) ^ v4
        v6 = (v6 + v5) & MASK64; v5 = ((v5 << 10) & MASK64 | (v5 >> 54)) ^ v6
        v0 = (v0 + v3) & MASK64; v3 = ((v3 << 17) & MASK64 | (v3 >> 47)) ^ v0
        # Round 22
        v4 = (v4 + v1) & MASK64; v1 = ((v1 << 25) & MASK64 | (v1 >> 39)) ^ v4
        v6 = (v6 + v3) & MASK64; v3 = ((v3 << 29) & MASK64 | (v3 >> 35)) ^ v6
        v0 = (v0 + v5) & MASK64; v5 = ((v5 << 39) & MASK64 | (v5 >> 25)) ^ v0
        v2 = (v2 + v7) & MASK64; v7 = ((v7 << 43) & MASK64 | (v7 >> 21)) ^ v2
        # Round 23
        v6 = (v6 + v1) & MASK64; v1 = ((v1 << 8) & MASK64 | (v1 >> 56)) ^ v6
        v0 = (v0 + v7) & MASK64; v7 = ((v7 << 35) & MASK64 | (v7 >> 29)) ^ v0
        v2 = (v2 + v5) & MASK64; v5 = ((v5 << 56) & MASK64 | (v5 >> 8)) ^ v2
        v4 = (v4 + v3) & MASK64; v3 = ((v3 << 22) & MASK64 | (v3 >> 42)) ^ v4
        # Subkey injection 6
        v0 = (v0 + k6) & MASK64
        v1 = (v1 + k7) & MASK64
        v2 = (v2 + k8) & MASK64
        v3 = (v3 + k0) & MASK64
        v4 = (v4 + k1) & MASK64
        v5 = (v5 + k2 + tw0) & MASK64
        v6 = (v6 + k3 + tw1) & MASK64
        v7 = (v7 + k4 + 6) & MASK64
        # Round 24
        v0 = (v0 + v1) & MASK64; v1 = ((v1 << 46) & MASK64 | (v1 >> 18)) ^ v0
        v2 = (v2 + v3) & MASK64; v3 = ((v3 << 36) & MASK64 | (v3 >> 28)) ^ v2
        v4 = (v4 + v5) & MASK64; v5 = ((v5 << 19) & MASK64 | (v5 >> 45)) ^ v4
        v6 = (v6 + v7) & MASK64; v7 = ((v7 << 37) & MASK64 | (v7 >> 27)) ^ v6
        # Round 25
        v2 = (v2 + v1) & MASK64; v1 = ((v1 << 33) & MASK64 | (v1 >> 31)) ^ v2
        v4 = (v4 + v7) & MASK64; v7 = ((v7 << 27) & MASK64 | (v7 >> 37)) ^ v4
        v6 = (v6 + v5) & MASK64; v5 = ((v5 << 14) & MASK64 | (v5 >> 50)) ^ v6
        v0 = (v0 + v3) & MASK64; v3 = ((v3 << 42) & MASK64 | (v3 >> 22)) ^ v0
        # Round 26
        v4 = (v4 + v1) & MASK64; v1 = ((v1 << 17) & MASK64 | (v1 >> 47)) ^ v4
        v6 = (v6 + v3) & MASK64; v3 = ((v3 << 49) & MASK64 | (v3 >> 15)) ^ v6
        v0 = (v0 + v5) & MASK64; v5 = ((v5 << 36) & MASK64 | (v5 >> 28)) ^ v0
        v2 = (v2 + v7) & MASK64; v7 = ((v7 << 39) & MASK64 | (v7 >> 25)) ^ v2
        # Round 27
        v6 = (v6 + v1) & MASK64; v1 = ((v1 << 44) & MASK64 | (v1 >> 20)) ^ v6
        v0 = (v0 + v7) & MASK64; v7 = ((v7 << 9) & MASK64 | (v7 >> 55)) ^ v0
        v2 = (v2 + v5) & MASK64; v5 = ((v5 << 54) & MASK64 | (v5 >> 10)) ^ v2
        v4 = (v4 + v3) & MASK64; v3 = ((v3 << 56) & MASK64 | (v3 >> 8)) ^ v4
        # Subkey injection 7
        v0 = (v0 + k7) & MASK64
        v1 = (v1 + k8) & MASK64
        v2 = (v2 + k0) & MASK64
        v3 = (v3 + k1) & MASK64
        v4 = (v4 + k2) & MASK64
        v5 = (v5 + k3 + tw1) & MASK64
        v6 = (v6 + k4 + tw2) & MASK64
        v7 = (v7 + k5 + 7) & MASK64
        # Round 28
        v0 = (v0 + v1) & MASK64; v1 = ((v1 << 39) & MASK64 | (v1 >> 25)) ^ v0
        v2 = (v2 + v3) & MASK64; v3 = ((v3 << 30) & MASK64 | (v3 >> 34)) ^ v2
        v4 = (v4 + v5) & MASK64; v5 = ((v5 << 34) & MASK64 | (v5 >> 30)) ^ v4
        v6 = (v6 + v7) & MASK64; v7 = ((v7 << 24) & MASK64 | (v7 >> 40)) ^ v6
        # Round 29
        v2 = (v2 + v1) & MASK64; v1 = ((v1 << 13) & MASK64 | (v1 >> 51)) ^ v2
        v4 = (v4 + v7) & MASK64; v7 = ((v7 << 50) & MASK64 | (v7 >> 14)) ^ v4
        v6 = (v6 + v5) & MASK64; v5 = ((v5 << 10) & MASK64 | (v5 >> 54)) ^ v6
        v0 = (v0 + v3) & MASK64; v3 = ((v3 << 17) & MASK64 | (v3 >> 47)) ^ v0
        # Round 30
        v4 = (v4 + v1) & MASK64; v1 = ((v1 << 25) & MASK64 | (v1 >> 39)) ^ v4
        v6 = (v6 + v3) & MASK64; v3 = ((v3 << 29) & MASK64 | (v3 >> 35)) ^ v6
        v0 = (v0 + v5) & MASK64; v5 = ((v5 << 39) & MASK64 | (v5 >> 25)) ^ v0
        v2 = (v2 + v7) & MASK64; v7 = ((v7 << 43) & MASK64 | (v7 >> 21)) ^ v2
        # Round 31
        v6 = (v6 + v1) & MASK64; v1 = ((v1 << 8) & MASK64 | (v1 >> 56)) ^ v6
        v0 = (v0 + v7) & MASK64; v7 = ((v7 << 35) & MASK64 | (v7 >> 29)) ^ v0
        v2 = (v2 + v5) & MASK64; v5 = ((v5 << 56) & MASK64 | (v5 >> 8)) ^ v2
        v4 = (v4 + v3) & MASK64; v3 = ((v3 << 22) & MASK64 | (v3 >> 42)) ^ v4
        # Subkey injection 8
        v0 = (v0 + k8) & MASK64
        v1 = (v1 + k0) & MASK64
        v2 = (v2 + k1) & MASK64
        v3 = (v3 + k2) & MASK64
        v4 = (v4 + k3) & MASK64
        v5 = (v5 + k4 + tw2) & MASK64
        v6 = (v6 + k5 + tw0) & MASK64
        v7 = (v7 + k6 + 8) & MASK64
        # Round 32
        v0 = (v0 + v1) & MASK64; v1 = ((v1 << 46) & MASK64 | (v1 >> 18)) ^ v0
        v2 = (v2 + v3) & MASK64; v3 = ((v3 << 36) & MASK64 | (v3 >> 28)) ^ v2
        v4 = (v4 + v5) & MASK64; v5 = ((v5 << 19) & MASK64 | (v5 >> 45)) ^ v4
        v6 = (v6 + v7) & MASK64; v7 = ((v7 << 37) & MASK64 | (v7 >> 27)) ^ v6
        # Round 33
        v2 = (v2 + v1) & MASK64; v1 = ((v1 << 33) & MASK64 | (v1 >> 31)) ^ v2
        v4 = (v4 + v7) & MASK64; v7 = ((v7 << 27) & MASK64 | (v7 >> 37)) ^ v4
        v6 = (v6 + v5) & MASK64; v5 = ((v5 << 14) & MASK64 | (v5 >> 50)) ^ v6
        v0 = (v0 + v3) & MASK64; v3 = ((v3 << 42) & MASK64 | (v3 >> 22)) ^ v0
        # Round 34
        v4 = (v4 + v1) & MASK64; v1 = ((v1 << 17) & MASK64 | (v1 >> 47)) ^ v4
        v6 = (v6 + v3) & MASK64; v3 = ((v3 << 49) & MASK64 | (v3 >> 15)) ^ v6
        v0 = (v0 + v5) & MASK64; v5 = ((v5 << 36) & MASK64 | (v5 >> 28)) ^ v0
        v2 = (v2 + v7) & MASK64; v7 = ((v7 << 39) & MASK64 | (v7 >> 25)) ^ v2
        # Round 35
        v6 = (v6 + v1) & MASK64; v1 = ((v1 << 44) & MASK64 | (v1 >> 20)) ^ v6
        v0 = (v0 + v7) & MASK64; v7 = ((v7 << 9) & MASK64 | (v7 >> 55)) ^ v0
        v2 = (v2 + v5) & MASK64; v5 = ((v5 << 54) & MASK64 | (v5 >> 10)) ^ v2
        v4 = (v4 + v3) & MASK64; v3 = ((v3 << 56) & MASK64 | (v3 >> 8)) ^ v4
        # Subkey injection 9
        v0 = (v0 + k0) & MASK64
        v1 = (v1 + k1) & MASK64
        v2 = (v2 + k2) & MASK64
        v3 = (v3 + k3) & MASK64
        v4 = (v4 + k4) & MASK64
        v5 = (v5 + k5 + tw0) & MASK64
        v6 = (v6 + k6 + tw1) & MASK64
        v7 = (v7 + k7 + 9) & MASK64
        # Round 36
        v0 = (v0 + v1) & MASK64; v1 = ((v1 << 39) & MASK64 | (v1 >> 25)) ^ v0
        v2 = (v2 + v3) & MASK64; v3 = ((v3 << 30) & MASK64 | (v3 >> 34)) ^ v2
        v4 = (v4 + v5) & MASK64; v5 = ((v5 << 34) & MASK64 | (v5 >> 30)) ^ v4
        v6 = (v6 + v7) & MASK64; v7 = ((v7 << 24) & MASK64 | (v7 >> 40)) ^ v6
        # Round 37
        v2 = (v2 + v1) & MASK64; v1 = ((v1 << 13) & MASK64 | (v1 >> 51)) ^ v2
        v4 = (v4 + v7) & MASK64; v7 = ((v7 << 50) & MASK64 | (v7 >> 14)) ^ v4
        v6 = (v6 + v5) & MASK64; v5 = ((v5 << 10) & MASK64 | (v5 >> 54)) ^ v6
        v0 = (v0 + v3) & MASK64; v3 = ((v3 << 17) & MASK64 | (v3 >> 47)) ^ v0
        # Round 38
        v4 = (v4 + v1) & MASK64; v1 = ((v1 << 25) & MASK64 | (v1 >> 39)) ^ v4
        v6 = (v6 + v3) & MASK64; v3 = ((v3 << 29) & MASK64 | (v3 >> 35)) ^ v6
        v0 = (v0 + v5) & MASK64; v5 = ((v5 << 39) & MASK64 | (v5 >> 25)) ^ v0
        v2 = (v2 + v7) & MASK64; v7 = ((v7 << 43) & MASK64 | (v7 >> 21)) ^ v2
        # Round 39
        v6 = (v6 + v1) & MASK64; v1 = ((v1 << 8) & MASK64 | (v1 >> 56)) ^ v6
        v0 = (v0 + v7) & MASK64; v7 = ((v7 << 35) & MASK64 | (v7 >> 29)) ^ v0
        v2 = (v2 + v5) & MASK64; v5 = ((v5 << 56) & MASK64 | (v5 >> 8)) ^ v2
        v4 = (v4 + v3) & MASK64; v3 = ((v3 << 22) & MASK64 | (v3 >> 42)) ^ v4
        # Final Subkey 10
        v0 = (v0 + k1) & MASK64
        v1 = (v1 + k2) & MASK64
        v2 = (v2 + k3) & MASK64
        v3 = (v3 + k4) & MASK64
        v4 = (v4 + k5) & MASK64
        v5 = (v5 + k6 + tw1) & MASK64
        v6 = (v6 + k7 + tw2) & MASK64
        v7 = (v7 + k8 + 10) & MASK64
        h0,h1,h2,h3,h4,h5,h6,h7 = v0^w0, v1^w1, v2^w2, v3^w3, v4^w4, v5^w5, v6^w6, v7^w7

        # --- 2. MESSAGE ---
        msg_len = len(data)
        if msg_len == 0:
            w0=w1=w2=w3=w4=w5=w6=w7 = 0
            t0, t1 = 0, 0xC000000000000000 | (48 << 56)
            k0,k1,k2,k3,k4,k5,k6,k7 = h0,h1,h2,h3,h4,h5,h6,h7
            k8 = C240 ^ k0 ^ k1 ^ k2 ^ k3 ^ k4 ^ k5 ^ k6 ^ k7
            tw0, tw1, tw2 = t0, t1, t0 ^ t1
            v0,v1,v2,v3,v4,v5,v6,v7 = w0,w1,w2,w3,w4,w5,w6,w7
            # Subkey injection 0
            v0 = (v0 + k0) & MASK64
            v1 = (v1 + k1) & MASK64
            v2 = (v2 + k2) & MASK64
            v3 = (v3 + k3) & MASK64
            v4 = (v4 + k4) & MASK64
            v5 = (v5 + k5 + tw0) & MASK64
            v6 = (v6 + k6 + tw1) & MASK64
            v7 = (v7 + k7 + 0) & MASK64
            # Round 0
            v0 = (v0 + v1) & MASK64; v1 = ((v1 << 46) & MASK64 | (v1 >> 18)) ^ v0
            v2 = (v2 + v3) & MASK64; v3 = ((v3 << 36) & MASK64 | (v3 >> 28)) ^ v2
            v4 = (v4 + v5) & MASK64; v5 = ((v5 << 19) & MASK64 | (v5 >> 45)) ^ v4
            v6 = (v6 + v7) & MASK64; v7 = ((v7 << 37) & MASK64 | (v7 >> 27)) ^ v6
            # Round 1
            v2 = (v2 + v1) & MASK64; v1 = ((v1 << 33) & MASK64 | (v1 >> 31)) ^ v2
            v4 = (v4 + v7) & MASK64; v7 = ((v7 << 27) & MASK64 | (v7 >> 37)) ^ v4
            v6 = (v6 + v5) & MASK64; v5 = ((v5 << 14) & MASK64 | (v5 >> 50)) ^ v6
            v0 = (v0 + v3) & MASK64; v3 = ((v3 << 42) & MASK64 | (v3 >> 22)) ^ v0
            # Round 2
            v4 = (v4 + v1) & MASK64; v1 = ((v1 << 17) & MASK64 | (v1 >> 47)) ^ v4
            v6 = (v6 + v3) & MASK64; v3 = ((v3 << 49) & MASK64 | (v3 >> 15)) ^ v6
            v0 = (v0 + v5) & MASK64; v5 = ((v5 << 36) & MASK64 | (v5 >> 28)) ^ v0
            v2 = (v2 + v7) & MASK64; v7 = ((v7 << 39) & MASK64 | (v7 >> 25)) ^ v2
            # Round 3
            v6 = (v6 + v1) & MASK64; v1 = ((v1 << 44) & MASK64 | (v1 >> 20)) ^ v6
            v0 = (v0 + v7) & MASK64; v7 = ((v7 << 9) & MASK64 | (v7 >> 55)) ^ v0
            v2 = (v2 + v5) & MASK64; v5 = ((v5 << 54) & MASK64 | (v5 >> 10)) ^ v2
            v4 = (v4 + v3) & MASK64; v3 = ((v3 << 56) & MASK64 | (v3 >> 8)) ^ v4
            # Subkey injection 1
            v0 = (v0 + k1) & MASK64
            v1 = (v1 + k2) & MASK64
            v2 = (v2 + k3) & MASK64
            v3 = (v3 + k4) & MASK64
            v4 = (v4 + k5) & MASK64
            v5 = (v5 + k6 + tw1) & MASK64
            v6 = (v6 + k7 + tw2) & MASK64
            v7 = (v7 + k8 + 1) & MASK64
            # Round 4
            v0 = (v0 + v1) & MASK64; v1 = ((v1 << 39) & MASK64 | (v1 >> 25)) ^ v0
            v2 = (v2 + v3) & MASK64; v3 = ((v3 << 30) & MASK64 | (v3 >> 34)) ^ v2
            v4 = (v4 + v5) & MASK64; v5 = ((v5 << 34) & MASK64 | (v5 >> 30)) ^ v4
            v6 = (v6 + v7) & MASK64; v7 = ((v7 << 24) & MASK64 | (v7 >> 40)) ^ v6
            # Round 5
            v2 = (v2 + v1) & MASK64; v1 = ((v1 << 13) & MASK64 | (v1 >> 51)) ^ v2
            v4 = (v4 + v7) & MASK64; v7 = ((v7 << 50) & MASK64 | (v7 >> 14)) ^ v4
            v6 = (v6 + v5) & MASK64; v5 = ((v5 << 10) & MASK64 | (v5 >> 54)) ^ v6
            v0 = (v0 + v3) & MASK64; v3 = ((v3 << 17) & MASK64 | (v3 >> 47)) ^ v0
            # Round 6
            v4 = (v4 + v1) & MASK64; v1 = ((v1 << 25) & MASK64 | (v1 >> 39)) ^ v4
            v6 = (v6 + v3) & MASK64; v3 = ((v3 << 29) & MASK64 | (v3 >> 35)) ^ v6
            v0 = (v0 + v5) & MASK64; v5 = ((v5 << 39) & MASK64 | (v5 >> 25)) ^ v0
            v2 = (v2 + v7) & MASK64; v7 = ((v7 << 43) & MASK64 | (v7 >> 21)) ^ v2
            # Round 7
            v6 = (v6 + v1) & MASK64; v1 = ((v1 << 8) & MASK64 | (v1 >> 56)) ^ v6
            v0 = (v0 + v7) & MASK64; v7 = ((v7 << 35) & MASK64 | (v7 >> 29)) ^ v0
            v2 = (v2 + v5) & MASK64; v5 = ((v5 << 56) & MASK64 | (v5 >> 8)) ^ v2
            v4 = (v4 + v3) & MASK64; v3 = ((v3 << 22) & MASK64 | (v3 >> 42)) ^ v4
            # Subkey injection 2
            v0 = (v0 + k2) & MASK64
            v1 = (v1 + k3) & MASK64
            v2 = (v2 + k4) & MASK64
            v3 = (v3 + k5) & MASK64
            v4 = (v4 + k6) & MASK64
            v5 = (v5 + k7 + tw2) & MASK64
            v6 = (v6 + k8 + tw0) & MASK64
            v7 = (v7 + k0 + 2) & MASK64
            # Round 8
            v0 = (v0 + v1) & MASK64; v1 = ((v1 << 46) & MASK64 | (v1 >> 18)) ^ v0
            v2 = (v2 + v3) & MASK64; v3 = ((v3 << 36) & MASK64 | (v3 >> 28)) ^ v2
            v4 = (v4 + v5) & MASK64; v5 = ((v5 << 19) & MASK64 | (v5 >> 45)) ^ v4
            v6 = (v6 + v7) & MASK64; v7 = ((v7 << 37) & MASK64 | (v7 >> 27)) ^ v6
            # Round 9
            v2 = (v2 + v1) & MASK64; v1 = ((v1 << 33) & MASK64 | (v1 >> 31)) ^ v2
            v4 = (v4 + v7) & MASK64; v7 = ((v7 << 27) & MASK64 | (v7 >> 37)) ^ v4
            v6 = (v6 + v5) & MASK64; v5 = ((v5 << 14) & MASK64 | (v5 >> 50)) ^ v6
            v0 = (v0 + v3) & MASK64; v3 = ((v3 << 42) & MASK64 | (v3 >> 22)) ^ v0
            # Round 10
            v4 = (v4 + v1) & MASK64; v1 = ((v1 << 17) & MASK64 | (v1 >> 47)) ^ v4
            v6 = (v6 + v3) & MASK64; v3 = ((v3 << 49) & MASK64 | (v3 >> 15)) ^ v6
            v0 = (v0 + v5) & MASK64; v5 = ((v5 << 36) & MASK64 | (v5 >> 28)) ^ v0
            v2 = (v2 + v7) & MASK64; v7 = ((v7 << 39) & MASK64 | (v7 >> 25)) ^ v2
            # Round 11
            v6 = (v6 + v1) & MASK64; v1 = ((v1 << 44) & MASK64 | (v1 >> 20)) ^ v6
            v0 = (v0 + v7) & MASK64; v7 = ((v7 << 9) & MASK64 | (v7 >> 55)) ^ v0
            v2 = (v2 + v5) & MASK64; v5 = ((v5 << 54) & MASK64 | (v5 >> 10)) ^ v2
            v4 = (v4 + v3) & MASK64; v3 = ((v3 << 56) & MASK64 | (v3 >> 8)) ^ v4
            # Subkey injection 3
            v0 = (v0 + k3) & MASK64
            v1 = (v1 + k4) & MASK64
            v2 = (v2 + k5) & MASK64
            v3 = (v3 + k6) & MASK64
            v4 = (v4 + k7) & MASK64
            v5 = (v5 + k8 + tw0) & MASK64
            v6 = (v6 + k0 + tw1) & MASK64
            v7 = (v7 + k1 + 3) & MASK64
            # Round 12
            v0 = (v0 + v1) & MASK64; v1 = ((v1 << 39) & MASK64 | (v1 >> 25)) ^ v0
            v2 = (v2 + v3) & MASK64; v3 = ((v3 << 30) & MASK64 | (v3 >> 34)) ^ v2
            v4 = (v4 + v5) & MASK64; v5 = ((v5 << 34) & MASK64 | (v5 >> 30)) ^ v4
            v6 = (v6 + v7) & MASK64; v7 = ((v7 << 24) & MASK64 | (v7 >> 40)) ^ v6
            # Round 13
            v2 = (v2 + v1) & MASK64; v1 = ((v1 << 13) & MASK64 | (v1 >> 51)) ^ v2
            v4 = (v4 + v7) & MASK64; v7 = ((v7 << 50) & MASK64 | (v7 >> 14)) ^ v4
            v6 = (v6 + v5) & MASK64; v5 = ((v5 << 10) & MASK64 | (v5 >> 54)) ^ v6
            v0 = (v0 + v3) & MASK64; v3 = ((v3 << 17) & MASK64 | (v3 >> 47)) ^ v0
            # Round 14
            v4 = (v4 + v1) & MASK64; v1 = ((v1 << 25) & MASK64 | (v1 >> 39)) ^ v4
            v6 = (v6 + v3) & MASK64; v3 = ((v3 << 29) & MASK64 | (v3 >> 35)) ^ v6
            v0 = (v0 + v5) & MASK64; v5 = ((v5 << 39) & MASK64 | (v5 >> 25)) ^ v0
            v2 = (v2 + v7) & MASK64; v7 = ((v7 << 43) & MASK64 | (v7 >> 21)) ^ v2
            # Round 15
            v6 = (v6 + v1) & MASK64; v1 = ((v1 << 8) & MASK64 | (v1 >> 56)) ^ v6
            v0 = (v0 + v7) & MASK64; v7 = ((v7 << 35) & MASK64 | (v7 >> 29)) ^ v0
            v2 = (v2 + v5) & MASK64; v5 = ((v5 << 56) & MASK64 | (v5 >> 8)) ^ v2
            v4 = (v4 + v3) & MASK64; v3 = ((v3 << 22) & MASK64 | (v3 >> 42)) ^ v4
            # Subkey injection 4
            v0 = (v0 + k4) & MASK64
            v1 = (v1 + k5) & MASK64
            v2 = (v2 + k6) & MASK64
            v3 = (v3 + k7) & MASK64
            v4 = (v4 + k8) & MASK64
            v5 = (v5 + k0 + tw1) & MASK64
            v6 = (v6 + k1 + tw2) & MASK64
            v7 = (v7 + k2 + 4) & MASK64
            # Round 16
            v0 = (v0 + v1) & MASK64; v1 = ((v1 << 46) & MASK64 | (v1 >> 18)) ^ v0
            v2 = (v2 + v3) & MASK64; v3 = ((v3 << 36) & MASK64 | (v3 >> 28)) ^ v2
            v4 = (v4 + v5) & MASK64; v5 = ((v5 << 19) & MASK64 | (v5 >> 45)) ^ v4
            v6 = (v6 + v7) & MASK64; v7 = ((v7 << 37) & MASK64 | (v7 >> 27)) ^ v6
            # Round 17
            v2 = (v2 + v1) & MASK64; v1 = ((v1 << 33) & MASK64 | (v1 >> 31)) ^ v2
            v4 = (v4 + v7) & MASK64; v7 = ((v7 << 27) & MASK64 | (v7 >> 37)) ^ v4
            v6 = (v6 + v5) & MASK64; v5 = ((v5 << 14) & MASK64 | (v5 >> 50)) ^ v6
            v0 = (v0 + v3) & MASK64; v3 = ((v3 << 42) & MASK64 | (v3 >> 22)) ^ v0
            # Round 18
            v4 = (v4 + v1) & MASK64; v1 = ((v1 << 17) & MASK64 | (v1 >> 47)) ^ v4
            v6 = (v6 + v3) & MASK64; v3 = ((v3 << 49) & MASK64 | (v3 >> 15)) ^ v6
            v0 = (v0 + v5) & MASK64; v5 = ((v5 << 36) & MASK64 | (v5 >> 28)) ^ v0
            v2 = (v2 + v7) & MASK64; v7 = ((v7 << 39) & MASK64 | (v7 >> 25)) ^ v2
            # Round 19
            v6 = (v6 + v1) & MASK64; v1 = ((v1 << 44) & MASK64 | (v1 >> 20)) ^ v6
            v0 = (v0 + v7) & MASK64; v7 = ((v7 << 9) & MASK64 | (v7 >> 55)) ^ v0
            v2 = (v2 + v5) & MASK64; v5 = ((v5 << 54) & MASK64 | (v5 >> 10)) ^ v2
            v4 = (v4 + v3) & MASK64; v3 = ((v3 << 56) & MASK64 | (v3 >> 8)) ^ v4
            # Subkey injection 5
            v0 = (v0 + k5) & MASK64
            v1 = (v1 + k6) & MASK64
            v2 = (v2 + k7) & MASK64
            v3 = (v3 + k8) & MASK64
            v4 = (v4 + k0) & MASK64
            v5 = (v5 + k1 + tw2) & MASK64
            v6 = (v6 + k2 + tw0) & MASK64
            v7 = (v7 + k3 + 5) & MASK64
            # Round 20
            v0 = (v0 + v1) & MASK64; v1 = ((v1 << 39) & MASK64 | (v1 >> 25)) ^ v0
            v2 = (v2 + v3) & MASK64; v3 = ((v3 << 30) & MASK64 | (v3 >> 34)) ^ v2
            v4 = (v4 + v5) & MASK64; v5 = ((v5 << 34) & MASK64 | (v5 >> 30)) ^ v4
            v6 = (v6 + v7) & MASK64; v7 = ((v7 << 24) & MASK64 | (v7 >> 40)) ^ v6
            # Round 21
            v2 = (v2 + v1) & MASK64; v1 = ((v1 << 13) & MASK64 | (v1 >> 51)) ^ v2
            v4 = (v4 + v7) & MASK64; v7 = ((v7 << 50) & MASK64 | (v7 >> 14)) ^ v4
            v6 = (v6 + v5) & MASK64; v5 = ((v5 << 10) & MASK64 | (v5 >> 54)) ^ v6
            v0 = (v0 + v3) & MASK64; v3 = ((v3 << 17) & MASK64 | (v3 >> 47)) ^ v0
            # Round 22
            v4 = (v4 + v1) & MASK64; v1 = ((v1 << 25) & MASK64 | (v1 >> 39)) ^ v4
            v6 = (v6 + v3) & MASK64; v3 = ((v3 << 29) & MASK64 | (v3 >> 35)) ^ v6
            v0 = (v0 + v5) & MASK64; v5 = ((v5 << 39) & MASK64 | (v5 >> 25)) ^ v0
            v2 = (v2 + v7) & MASK64; v7 = ((v7 << 43) & MASK64 | (v7 >> 21)) ^ v2
            # Round 23
            v6 = (v6 + v1) & MASK64; v1 = ((v1 << 8) & MASK64 | (v1 >> 56)) ^ v6
            v0 = (v0 + v7) & MASK64; v7 = ((v7 << 35) & MASK64 | (v7 >> 29)) ^ v0
            v2 = (v2 + v5) & MASK64; v5 = ((v5 << 56) & MASK64 | (v5 >> 8)) ^ v2
            v4 = (v4 + v3) & MASK64; v3 = ((v3 << 22) & MASK64 | (v3 >> 42)) ^ v4
            # Subkey injection 6
            v0 = (v0 + k6) & MASK64
            v1 = (v1 + k7) & MASK64
            v2 = (v2 + k8) & MASK64
            v3 = (v3 + k0) & MASK64
            v4 = (v4 + k1) & MASK64
            v5 = (v5 + k2 + tw0) & MASK64
            v6 = (v6 + k3 + tw1) & MASK64
            v7 = (v7 + k4 + 6) & MASK64
            # Round 24
            v0 = (v0 + v1) & MASK64; v1 = ((v1 << 46) & MASK64 | (v1 >> 18)) ^ v0
            v2 = (v2 + v3) & MASK64; v3 = ((v3 << 36) & MASK64 | (v3 >> 28)) ^ v2
            v4 = (v4 + v5) & MASK64; v5 = ((v5 << 19) & MASK64 | (v5 >> 45)) ^ v4
            v6 = (v6 + v7) & MASK64; v7 = ((v7 << 37) & MASK64 | (v7 >> 27)) ^ v6
            # Round 25
            v2 = (v2 + v1) & MASK64; v1 = ((v1 << 33) & MASK64 | (v1 >> 31)) ^ v2
            v4 = (v4 + v7) & MASK64; v7 = ((v7 << 27) & MASK64 | (v7 >> 37)) ^ v4
            v6 = (v6 + v5) & MASK64; v5 = ((v5 << 14) & MASK64 | (v5 >> 50)) ^ v6
            v0 = (v0 + v3) & MASK64; v3 = ((v3 << 42) & MASK64 | (v3 >> 22)) ^ v0
            # Round 26
            v4 = (v4 + v1) & MASK64; v1 = ((v1 << 17) & MASK64 | (v1 >> 47)) ^ v4
            v6 = (v6 + v3) & MASK64; v3 = ((v3 << 49) & MASK64 | (v3 >> 15)) ^ v6
            v0 = (v0 + v5) & MASK64; v5 = ((v5 << 36) & MASK64 | (v5 >> 28)) ^ v0
            v2 = (v2 + v7) & MASK64; v7 = ((v7 << 39) & MASK64 | (v7 >> 25)) ^ v2
            # Round 27
            v6 = (v6 + v1) & MASK64; v1 = ((v1 << 44) & MASK64 | (v1 >> 20)) ^ v6
            v0 = (v0 + v7) & MASK64; v7 = ((v7 << 9) & MASK64 | (v7 >> 55)) ^ v0
            v2 = (v2 + v5) & MASK64; v5 = ((v5 << 54) & MASK64 | (v5 >> 10)) ^ v2
            v4 = (v4 + v3) & MASK64; v3 = ((v3 << 56) & MASK64 | (v3 >> 8)) ^ v4
            # Subkey injection 7
            v0 = (v0 + k7) & MASK64
            v1 = (v1 + k8) & MASK64
            v2 = (v2 + k0) & MASK64
            v3 = (v3 + k1) & MASK64
            v4 = (v4 + k2) & MASK64
            v5 = (v5 + k3 + tw1) & MASK64
            v6 = (v6 + k4 + tw2) & MASK64
            v7 = (v7 + k5 + 7) & MASK64
            # Round 28
            v0 = (v0 + v1) & MASK64; v1 = ((v1 << 39) & MASK64 | (v1 >> 25)) ^ v0
            v2 = (v2 + v3) & MASK64; v3 = ((v3 << 30) & MASK64 | (v3 >> 34)) ^ v2
            v4 = (v4 + v5) & MASK64; v5 = ((v5 << 34) & MASK64 | (v5 >> 30)) ^ v4
            v6 = (v6 + v7) & MASK64; v7 = ((v7 << 24) & MASK64 | (v7 >> 40)) ^ v6
            # Round 29
            v2 = (v2 + v1) & MASK64; v1 = ((v1 << 13) & MASK64 | (v1 >> 51)) ^ v2
            v4 = (v4 + v7) & MASK64; v7 = ((v7 << 50) & MASK64 | (v7 >> 14)) ^ v4
            v6 = (v6 + v5) & MASK64; v5 = ((v5 << 10) & MASK64 | (v5 >> 54)) ^ v6
            v0 = (v0 + v3) & MASK64; v3 = ((v3 << 17) & MASK64 | (v3 >> 47)) ^ v0
            # Round 30
            v4 = (v4 + v1) & MASK64; v1 = ((v1 << 25) & MASK64 | (v1 >> 39)) ^ v4
            v6 = (v6 + v3) & MASK64; v3 = ((v3 << 29) & MASK64 | (v3 >> 35)) ^ v6
            v0 = (v0 + v5) & MASK64; v5 = ((v5 << 39) & MASK64 | (v5 >> 25)) ^ v0
            v2 = (v2 + v7) & MASK64; v7 = ((v7 << 43) & MASK64 | (v7 >> 21)) ^ v2
            # Round 31
            v6 = (v6 + v1) & MASK64; v1 = ((v1 << 8) & MASK64 | (v1 >> 56)) ^ v6
            v0 = (v0 + v7) & MASK64; v7 = ((v7 << 35) & MASK64 | (v7 >> 29)) ^ v0
            v2 = (v2 + v5) & MASK64; v5 = ((v5 << 56) & MASK64 | (v5 >> 8)) ^ v2
            v4 = (v4 + v3) & MASK64; v3 = ((v3 << 22) & MASK64 | (v3 >> 42)) ^ v4
            # Subkey injection 8
            v0 = (v0 + k8) & MASK64
            v1 = (v1 + k0) & MASK64
            v2 = (v2 + k1) & MASK64
            v3 = (v3 + k2) & MASK64
            v4 = (v4 + k3) & MASK64
            v5 = (v5 + k4 + tw2) & MASK64
            v6 = (v6 + k5 + tw0) & MASK64
            v7 = (v7 + k6 + 8) & MASK64
            # Round 32
            v0 = (v0 + v1) & MASK64; v1 = ((v1 << 46) & MASK64 | (v1 >> 18)) ^ v0
            v2 = (v2 + v3) & MASK64; v3 = ((v3 << 36) & MASK64 | (v3 >> 28)) ^ v2
            v4 = (v4 + v5) & MASK64; v5 = ((v5 << 19) & MASK64 | (v5 >> 45)) ^ v4
            v6 = (v6 + v7) & MASK64; v7 = ((v7 << 37) & MASK64 | (v7 >> 27)) ^ v6
            # Round 33
            v2 = (v2 + v1) & MASK64; v1 = ((v1 << 33) & MASK64 | (v1 >> 31)) ^ v2
            v4 = (v4 + v7) & MASK64; v7 = ((v7 << 27) & MASK64 | (v7 >> 37)) ^ v4
            v6 = (v6 + v5) & MASK64; v5 = ((v5 << 14) & MASK64 | (v5 >> 50)) ^ v6
            v0 = (v0 + v3) & MASK64; v3 = ((v3 << 42) & MASK64 | (v3 >> 22)) ^ v0
            # Round 34
            v4 = (v4 + v1) & MASK64; v1 = ((v1 << 17) & MASK64 | (v1 >> 47)) ^ v4
            v6 = (v6 + v3) & MASK64; v3 = ((v3 << 49) & MASK64 | (v3 >> 15)) ^ v6
            v0 = (v0 + v5) & MASK64; v5 = ((v5 << 36) & MASK64 | (v5 >> 28)) ^ v0
            v2 = (v2 + v7) & MASK64; v7 = ((v7 << 39) & MASK64 | (v7 >> 25)) ^ v2
            # Round 35
            v6 = (v6 + v1) & MASK64; v1 = ((v1 << 44) & MASK64 | (v1 >> 20)) ^ v6
            v0 = (v0 + v7) & MASK64; v7 = ((v7 << 9) & MASK64 | (v7 >> 55)) ^ v0
            v2 = (v2 + v5) & MASK64; v5 = ((v5 << 54) & MASK64 | (v5 >> 10)) ^ v2
            v4 = (v4 + v3) & MASK64; v3 = ((v3 << 56) & MASK64 | (v3 >> 8)) ^ v4
            # Subkey injection 9
            v0 = (v0 + k0) & MASK64
            v1 = (v1 + k1) & MASK64
            v2 = (v2 + k2) & MASK64
            v3 = (v3 + k3) & MASK64
            v4 = (v4 + k4) & MASK64
            v5 = (v5 + k5 + tw0) & MASK64
            v6 = (v6 + k6 + tw1) & MASK64
            v7 = (v7 + k7 + 9) & MASK64
            # Round 36
            v0 = (v0 + v1) & MASK64; v1 = ((v1 << 39) & MASK64 | (v1 >> 25)) ^ v0
            v2 = (v2 + v3) & MASK64; v3 = ((v3 << 30) & MASK64 | (v3 >> 34)) ^ v2
            v4 = (v4 + v5) & MASK64; v5 = ((v5 << 34) & MASK64 | (v5 >> 30)) ^ v4
            v6 = (v6 + v7) & MASK64; v7 = ((v7 << 24) & MASK64 | (v7 >> 40)) ^ v6
            # Round 37
            v2 = (v2 + v1) & MASK64; v1 = ((v1 << 13) & MASK64 | (v1 >> 51)) ^ v2
            v4 = (v4 + v7) & MASK64; v7 = ((v7 << 50) & MASK64 | (v7 >> 14)) ^ v4
            v6 = (v6 + v5) & MASK64; v5 = ((v5 << 10) & MASK64 | (v5 >> 54)) ^ v6
            v0 = (v0 + v3) & MASK64; v3 = ((v3 << 17) & MASK64 | (v3 >> 47)) ^ v0
            # Round 38
            v4 = (v4 + v1) & MASK64; v1 = ((v1 << 25) & MASK64 | (v1 >> 39)) ^ v4
            v6 = (v6 + v3) & MASK64; v3 = ((v3 << 29) & MASK64 | (v3 >> 35)) ^ v6
            v0 = (v0 + v5) & MASK64; v5 = ((v5 << 39) & MASK64 | (v5 >> 25)) ^ v0
            v2 = (v2 + v7) & MASK64; v7 = ((v7 << 43) & MASK64 | (v7 >> 21)) ^ v2
            # Round 39
            v6 = (v6 + v1) & MASK64; v1 = ((v1 << 8) & MASK64 | (v1 >> 56)) ^ v6
            v0 = (v0 + v7) & MASK64; v7 = ((v7 << 35) & MASK64 | (v7 >> 29)) ^ v0
            v2 = (v2 + v5) & MASK64; v5 = ((v5 << 56) & MASK64 | (v5 >> 8)) ^ v2
            v4 = (v4 + v3) & MASK64; v3 = ((v3 << 22) & MASK64 | (v3 >> 42)) ^ v4
            # Final Subkey 10
            v0 = (v0 + k1) & MASK64
            v1 = (v1 + k2) & MASK64
            v2 = (v2 + k3) & MASK64
            v3 = (v3 + k4) & MASK64
            v4 = (v4 + k5) & MASK64
            v5 = (v5 + k6 + tw1) & MASK64
            v6 = (v6 + k7 + tw2) & MASK64
            v7 = (v7 + k8 + 10) & MASK64
            h0,h1,h2,h3,h4,h5,h6,h7 = v0^w0, v1^w1, v2^w2, v3^w3, v4^w4, v5^w5, v6^w6, v7^w7
        else:
            for i in range(0, msg_len, 64):
                blk = data[i:i+64]
                cnt = i + len(blk)
                bt1 = (48 << 56)
                if i == 0: bt1 |= (1 << 62)
                if i + 64 >= msg_len: bt1 |= (1 << 63)
                
                if len(blk) < 64:
                    words = struct.unpack('<8Q', blk + b"\x00" * (64 - len(blk)))
                else:
                    words = struct.unpack('<8Q', blk)
                
                w0, w1, w2, w3, w4, w5, w6, w7 = words
                t0, t1 = cnt, bt1
                k0,k1,k2,k3,k4,k5,k6,k7 = h0,h1,h2,h3,h4,h5,h6,h7
                k8 = C240 ^ k0 ^ k1 ^ k2 ^ k3 ^ k4 ^ k5 ^ k6 ^ k7
                tw0, tw1, tw2 = t0, t1, t0 ^ t1
                v0,v1,v2,v3,v4,v5,v6,v7 = w0,w1,w2,w3,w4,w5,w6,w7
                # Subkey injection 0
                v0 = (v0 + k0) & MASK64
                v1 = (v1 + k1) & MASK64
                v2 = (v2 + k2) & MASK64
                v3 = (v3 + k3) & MASK64
                v4 = (v4 + k4) & MASK64
                v5 = (v5 + k5 + tw0) & MASK64
                v6 = (v6 + k6 + tw1) & MASK64
                v7 = (v7 + k7 + 0) & MASK64
                # Round 0
                v0 = (v0 + v1) & MASK64; v1 = ((v1 << 46) & MASK64 | (v1 >> 18)) ^ v0
                v2 = (v2 + v3) & MASK64; v3 = ((v3 << 36) & MASK64 | (v3 >> 28)) ^ v2
                v4 = (v4 + v5) & MASK64; v5 = ((v5 << 19) & MASK64 | (v5 >> 45)) ^ v4
                v6 = (v6 + v7) & MASK64; v7 = ((v7 << 37) & MASK64 | (v7 >> 27)) ^ v6
                # Round 1
                v2 = (v2 + v1) & MASK64; v1 = ((v1 << 33) & MASK64 | (v1 >> 31)) ^ v2
                v4 = (v4 + v7) & MASK64; v7 = ((v7 << 27) & MASK64 | (v7 >> 37)) ^ v4
                v6 = (v6 + v5) & MASK64; v5 = ((v5 << 14) & MASK64 | (v5 >> 50)) ^ v6
                v0 = (v0 + v3) & MASK64; v3 = ((v3 << 42) & MASK64 | (v3 >> 22)) ^ v0
                # Round 2
                v4 = (v4 + v1) & MASK64; v1 = ((v1 << 17) & MASK64 | (v1 >> 47)) ^ v4
                v6 = (v6 + v3) & MASK64; v3 = ((v3 << 49) & MASK64 | (v3 >> 15)) ^ v6
                v0 = (v0 + v5) & MASK64; v5 = ((v5 << 36) & MASK64 | (v5 >> 28)) ^ v0
                v2 = (v2 + v7) & MASK64; v7 = ((v7 << 39) & MASK64 | (v7 >> 25)) ^ v2
                # Round 3
                v6 = (v6 + v1) & MASK64; v1 = ((v1 << 44) & MASK64 | (v1 >> 20)) ^ v6
                v0 = (v0 + v7) & MASK64; v7 = ((v7 << 9) & MASK64 | (v7 >> 55)) ^ v0
                v2 = (v2 + v5) & MASK64; v5 = ((v5 << 54) & MASK64 | (v5 >> 10)) ^ v2
                v4 = (v4 + v3) & MASK64; v3 = ((v3 << 56) & MASK64 | (v3 >> 8)) ^ v4
                # Subkey injection 1
                v0 = (v0 + k1) & MASK64
                v1 = (v1 + k2) & MASK64
                v2 = (v2 + k3) & MASK64
                v3 = (v3 + k4) & MASK64
                v4 = (v4 + k5) & MASK64
                v5 = (v5 + k6 + tw1) & MASK64
                v6 = (v6 + k7 + tw2) & MASK64
                v7 = (v7 + k8 + 1) & MASK64
                # Round 4
                v0 = (v0 + v1) & MASK64; v1 = ((v1 << 39) & MASK64 | (v1 >> 25)) ^ v0
                v2 = (v2 + v3) & MASK64; v3 = ((v3 << 30) & MASK64 | (v3 >> 34)) ^ v2
                v4 = (v4 + v5) & MASK64; v5 = ((v5 << 34) & MASK64 | (v5 >> 30)) ^ v4
                v6 = (v6 + v7) & MASK64; v7 = ((v7 << 24) & MASK64 | (v7 >> 40)) ^ v6
                # Round 5
                v2 = (v2 + v1) & MASK64; v1 = ((v1 << 13) & MASK64 | (v1 >> 51)) ^ v2
                v4 = (v4 + v7) & MASK64; v7 = ((v7 << 50) & MASK64 | (v7 >> 14)) ^ v4
                v6 = (v6 + v5) & MASK64; v5 = ((v5 << 10) & MASK64 | (v5 >> 54)) ^ v6
                v0 = (v0 + v3) & MASK64; v3 = ((v3 << 17) & MASK64 | (v3 >> 47)) ^ v0
                # Round 6
                v4 = (v4 + v1) & MASK64; v1 = ((v1 << 25) & MASK64 | (v1 >> 39)) ^ v4
                v6 = (v6 + v3) & MASK64; v3 = ((v3 << 29) & MASK64 | (v3 >> 35)) ^ v6
                v0 = (v0 + v5) & MASK64; v5 = ((v5 << 39) & MASK64 | (v5 >> 25)) ^ v0
                v2 = (v2 + v7) & MASK64; v7 = ((v7 << 43) & MASK64 | (v7 >> 21)) ^ v2
                # Round 7
                v6 = (v6 + v1) & MASK64; v1 = ((v1 << 8) & MASK64 | (v1 >> 56)) ^ v6
                v0 = (v0 + v7) & MASK64; v7 = ((v7 << 35) & MASK64 | (v7 >> 29)) ^ v0
                v2 = (v2 + v5) & MASK64; v5 = ((v5 << 56) & MASK64 | (v5 >> 8)) ^ v2
                v4 = (v4 + v3) & MASK64; v3 = ((v3 << 22) & MASK64 | (v3 >> 42)) ^ v4
                # Subkey injection 2
                v0 = (v0 + k2) & MASK64
                v1 = (v1 + k3) & MASK64
                v2 = (v2 + k4) & MASK64
                v3 = (v3 + k5) & MASK64
                v4 = (v4 + k6) & MASK64
                v5 = (v5 + k7 + tw2) & MASK64
                v6 = (v6 + k8 + tw0) & MASK64
                v7 = (v7 + k0 + 2) & MASK64
                # Round 8
                v0 = (v0 + v1) & MASK64; v1 = ((v1 << 46) & MASK64 | (v1 >> 18)) ^ v0
                v2 = (v2 + v3) & MASK64; v3 = ((v3 << 36) & MASK64 | (v3 >> 28)) ^ v2
                v4 = (v4 + v5) & MASK64; v5 = ((v5 << 19) & MASK64 | (v5 >> 45)) ^ v4
                v6 = (v6 + v7) & MASK64; v7 = ((v7 << 37) & MASK64 | (v7 >> 27)) ^ v6
                # Round 9
                v2 = (v2 + v1) & MASK64; v1 = ((v1 << 33) & MASK64 | (v1 >> 31)) ^ v2
                v4 = (v4 + v7) & MASK64; v7 = ((v7 << 27) & MASK64 | (v7 >> 37)) ^ v4
                v6 = (v6 + v5) & MASK64; v5 = ((v5 << 14) & MASK64 | (v5 >> 50)) ^ v6
                v0 = (v0 + v3) & MASK64; v3 = ((v3 << 42) & MASK64 | (v3 >> 22)) ^ v0
                # Round 10
                v4 = (v4 + v1) & MASK64; v1 = ((v1 << 17) & MASK64 | (v1 >> 47)) ^ v4
                v6 = (v6 + v3) & MASK64; v3 = ((v3 << 49) & MASK64 | (v3 >> 15)) ^ v6
                v0 = (v0 + v5) & MASK64; v5 = ((v5 << 36) & MASK64 | (v5 >> 28)) ^ v0
                v2 = (v2 + v7) & MASK64; v7 = ((v7 << 39) & MASK64 | (v7 >> 25)) ^ v2
                # Round 11
                v6 = (v6 + v1) & MASK64; v1 = ((v1 << 44) & MASK64 | (v1 >> 20)) ^ v6
                v0 = (v0 + v7) & MASK64; v7 = ((v7 << 9) & MASK64 | (v7 >> 55)) ^ v0
                v2 = (v2 + v5) & MASK64; v5 = ((v5 << 54) & MASK64 | (v5 >> 10)) ^ v2
                v4 = (v4 + v3) & MASK64; v3 = ((v3 << 56) & MASK64 | (v3 >> 8)) ^ v4
                # Subkey injection 3
                v0 = (v0 + k3) & MASK64
                v1 = (v1 + k4) & MASK64
                v2 = (v2 + k5) & MASK64
                v3 = (v3 + k6) & MASK64
                v4 = (v4 + k7) & MASK64
                v5 = (v5 + k8 + tw0) & MASK64
                v6 = (v6 + k0 + tw1) & MASK64
                v7 = (v7 + k1 + 3) & MASK64
                # Round 12
                v0 = (v0 + v1) & MASK64; v1 = ((v1 << 39) & MASK64 | (v1 >> 25)) ^ v0
                v2 = (v2 + v3) & MASK64; v3 = ((v3 << 30) & MASK64 | (v3 >> 34)) ^ v2
                v4 = (v4 + v5) & MASK64; v5 = ((v5 << 34) & MASK64 | (v5 >> 30)) ^ v4
                v6 = (v6 + v7) & MASK64; v7 = ((v7 << 24) & MASK64 | (v7 >> 40)) ^ v6
                # Round 13
                v2 = (v2 + v1) & MASK64; v1 = ((v1 << 13) & MASK64 | (v1 >> 51)) ^ v2
                v4 = (v4 + v7) & MASK64; v7 = ((v7 << 50) & MASK64 | (v7 >> 14)) ^ v4
                v6 = (v6 + v5) & MASK64; v5 = ((v5 << 10) & MASK64 | (v5 >> 54)) ^ v6
                v0 = (v0 + v3) & MASK64; v3 = ((v3 << 17) & MASK64 | (v3 >> 47)) ^ v0
                # Round 14
                v4 = (v4 + v1) & MASK64; v1 = ((v1 << 25) & MASK64 | (v1 >> 39)) ^ v4
                v6 = (v6 + v3) & MASK64; v3 = ((v3 << 29) & MASK64 | (v3 >> 35)) ^ v6
                v0 = (v0 + v5) & MASK64; v5 = ((v5 << 39) & MASK64 | (v5 >> 25)) ^ v0
                v2 = (v2 + v7) & MASK64; v7 = ((v7 << 43) & MASK64 | (v7 >> 21)) ^ v2
                # Round 15
                v6 = (v6 + v1) & MASK64; v1 = ((v1 << 8) & MASK64 | (v1 >> 56)) ^ v6
                v0 = (v0 + v7) & MASK64; v7 = ((v7 << 35) & MASK64 | (v7 >> 29)) ^ v0
                v2 = (v2 + v5) & MASK64; v5 = ((v5 << 56) & MASK64 | (v5 >> 8)) ^ v2
                v4 = (v4 + v3) & MASK64; v3 = ((v3 << 22) & MASK64 | (v3 >> 42)) ^ v4
                # Subkey injection 4
                v0 = (v0 + k4) & MASK64
                v1 = (v1 + k5) & MASK64
                v2 = (v2 + k6) & MASK64
                v3 = (v3 + k7) & MASK64
                v4 = (v4 + k8) & MASK64
                v5 = (v5 + k0 + tw1) & MASK64
                v6 = (v6 + k1 + tw2) & MASK64
                v7 = (v7 + k2 + 4) & MASK64
                # Round 16
                v0 = (v0 + v1) & MASK64; v1 = ((v1 << 46) & MASK64 | (v1 >> 18)) ^ v0
                v2 = (v2 + v3) & MASK64; v3 = ((v3 << 36) & MASK64 | (v3 >> 28)) ^ v2
                v4 = (v4 + v5) & MASK64; v5 = ((v5 << 19) & MASK64 | (v5 >> 45)) ^ v4
                v6 = (v6 + v7) & MASK64; v7 = ((v7 << 37) & MASK64 | (v7 >> 27)) ^ v6
                # Round 17
                v2 = (v2 + v1) & MASK64; v1 = ((v1 << 33) & MASK64 | (v1 >> 31)) ^ v2
                v4 = (v4 + v7) & MASK64; v7 = ((v7 << 27) & MASK64 | (v7 >> 37)) ^ v4
                v6 = (v6 + v5) & MASK64; v5 = ((v5 << 14) & MASK64 | (v5 >> 50)) ^ v6
                v0 = (v0 + v3) & MASK64; v3 = ((v3 << 42) & MASK64 | (v3 >> 22)) ^ v0
                # Round 18
                v4 = (v4 + v1) & MASK64; v1 = ((v1 << 17) & MASK64 | (v1 >> 47)) ^ v4
                v6 = (v6 + v3) & MASK64; v3 = ((v3 << 49) & MASK64 | (v3 >> 15)) ^ v6
                v0 = (v0 + v5) & MASK64; v5 = ((v5 << 36) & MASK64 | (v5 >> 28)) ^ v0
                v2 = (v2 + v7) & MASK64; v7 = ((v7 << 39) & MASK64 | (v7 >> 25)) ^ v2
                # Round 19
                v6 = (v6 + v1) & MASK64; v1 = ((v1 << 44) & MASK64 | (v1 >> 20)) ^ v6
                v0 = (v0 + v7) & MASK64; v7 = ((v7 << 9) & MASK64 | (v7 >> 55)) ^ v0
                v2 = (v2 + v5) & MASK64; v5 = ((v5 << 54) & MASK64 | (v5 >> 10)) ^ v2
                v4 = (v4 + v3) & MASK64; v3 = ((v3 << 56) & MASK64 | (v3 >> 8)) ^ v4
                # Subkey injection 5
                v0 = (v0 + k5) & MASK64
                v1 = (v1 + k6) & MASK64
                v2 = (v2 + k7) & MASK64
                v3 = (v3 + k8) & MASK64
                v4 = (v4 + k0) & MASK64
                v5 = (v5 + k1 + tw2) & MASK64
                v6 = (v6 + k2 + tw0) & MASK64
                v7 = (v7 + k3 + 5) & MASK64
                # Round 20
                v0 = (v0 + v1) & MASK64; v1 = ((v1 << 39) & MASK64 | (v1 >> 25)) ^ v0
                v2 = (v2 + v3) & MASK64; v3 = ((v3 << 30) & MASK64 | (v3 >> 34)) ^ v2
                v4 = (v4 + v5) & MASK64; v5 = ((v5 << 34) & MASK64 | (v5 >> 30)) ^ v4
                v6 = (v6 + v7) & MASK64; v7 = ((v7 << 24) & MASK64 | (v7 >> 40)) ^ v6
                # Round 21
                v2 = (v2 + v1) & MASK64; v1 = ((v1 << 13) & MASK64 | (v1 >> 51)) ^ v2
                v4 = (v4 + v7) & MASK64; v7 = ((v7 << 50) & MASK64 | (v7 >> 14)) ^ v4
                v6 = (v6 + v5) & MASK64; v5 = ((v5 << 10) & MASK64 | (v5 >> 54)) ^ v6
                v0 = (v0 + v3) & MASK64; v3 = ((v3 << 17) & MASK64 | (v3 >> 47)) ^ v0
                # Round 22
                v4 = (v4 + v1) & MASK64; v1 = ((v1 << 25) & MASK64 | (v1 >> 39)) ^ v4
                v6 = (v6 + v3) & MASK64; v3 = ((v3 << 29) & MASK64 | (v3 >> 35)) ^ v6
                v0 = (v0 + v5) & MASK64; v5 = ((v5 << 39) & MASK64 | (v5 >> 25)) ^ v0
                v2 = (v2 + v7) & MASK64; v7 = ((v7 << 43) & MASK64 | (v7 >> 21)) ^ v2
                # Round 23
                v6 = (v6 + v1) & MASK64; v1 = ((v1 << 8) & MASK64 | (v1 >> 56)) ^ v6
                v0 = (v0 + v7) & MASK64; v7 = ((v7 << 35) & MASK64 | (v7 >> 29)) ^ v0
                v2 = (v2 + v5) & MASK64; v5 = ((v5 << 56) & MASK64 | (v5 >> 8)) ^ v2
                v4 = (v4 + v3) & MASK64; v3 = ((v3 << 22) & MASK64 | (v3 >> 42)) ^ v4
                # Subkey injection 6
                v0 = (v0 + k6) & MASK64
                v1 = (v1 + k7) & MASK64
                v2 = (v2 + k8) & MASK64
                v3 = (v3 + k0) & MASK64
                v4 = (v4 + k1) & MASK64
                v5 = (v5 + k2 + tw0) & MASK64
                v6 = (v6 + k3 + tw1) & MASK64
                v7 = (v7 + k4 + 6) & MASK64
                # Round 24
                v0 = (v0 + v1) & MASK64; v1 = ((v1 << 46) & MASK64 | (v1 >> 18)) ^ v0
                v2 = (v2 + v3) & MASK64; v3 = ((v3 << 36) & MASK64 | (v3 >> 28)) ^ v2
                v4 = (v4 + v5) & MASK64; v5 = ((v5 << 19) & MASK64 | (v5 >> 45)) ^ v4
                v6 = (v6 + v7) & MASK64; v7 = ((v7 << 37) & MASK64 | (v7 >> 27)) ^ v6
                # Round 25
                v2 = (v2 + v1) & MASK64; v1 = ((v1 << 33) & MASK64 | (v1 >> 31)) ^ v2
                v4 = (v4 + v7) & MASK64; v7 = ((v7 << 27) & MASK64 | (v7 >> 37)) ^ v4
                v6 = (v6 + v5) & MASK64; v5 = ((v5 << 14) & MASK64 | (v5 >> 50)) ^ v6
                v0 = (v0 + v3) & MASK64; v3 = ((v3 << 42) & MASK64 | (v3 >> 22)) ^ v0
                # Round 26
                v4 = (v4 + v1) & MASK64; v1 = ((v1 << 17) & MASK64 | (v1 >> 47)) ^ v4
                v6 = (v6 + v3) & MASK64; v3 = ((v3 << 49) & MASK64 | (v3 >> 15)) ^ v6
                v0 = (v0 + v5) & MASK64; v5 = ((v5 << 36) & MASK64 | (v5 >> 28)) ^ v0
                v2 = (v2 + v7) & MASK64; v7 = ((v7 << 39) & MASK64 | (v7 >> 25)) ^ v2
                # Round 27
                v6 = (v6 + v1) & MASK64; v1 = ((v1 << 44) & MASK64 | (v1 >> 20)) ^ v6
                v0 = (v0 + v7) & MASK64; v7 = ((v7 << 9) & MASK64 | (v7 >> 55)) ^ v0
                v2 = (v2 + v5) & MASK64; v5 = ((v5 << 54) & MASK64 | (v5 >> 10)) ^ v2
                v4 = (v4 + v3) & MASK64; v3 = ((v3 << 56) & MASK64 | (v3 >> 8)) ^ v4
                # Subkey injection 7
                v0 = (v0 + k7) & MASK64
                v1 = (v1 + k8) & MASK64
                v2 = (v2 + k0) & MASK64
                v3 = (v3 + k1) & MASK64
                v4 = (v4 + k2) & MASK64
                v5 = (v5 + k3 + tw1) & MASK64
                v6 = (v6 + k4 + tw2) & MASK64
                v7 = (v7 + k5 + 7) & MASK64
                # Round 28
                v0 = (v0 + v1) & MASK64; v1 = ((v1 << 39) & MASK64 | (v1 >> 25)) ^ v0
                v2 = (v2 + v3) & MASK64; v3 = ((v3 << 30) & MASK64 | (v3 >> 34)) ^ v2
                v4 = (v4 + v5) & MASK64; v5 = ((v5 << 34) & MASK64 | (v5 >> 30)) ^ v4
                v6 = (v6 + v7) & MASK64; v7 = ((v7 << 24) & MASK64 | (v7 >> 40)) ^ v6
                # Round 29
                v2 = (v2 + v1) & MASK64; v1 = ((v1 << 13) & MASK64 | (v1 >> 51)) ^ v2
                v4 = (v4 + v7) & MASK64; v7 = ((v7 << 50) & MASK64 | (v7 >> 14)) ^ v4
                v6 = (v6 + v5) & MASK64; v5 = ((v5 << 10) & MASK64 | (v5 >> 54)) ^ v6
                v0 = (v0 + v3) & MASK64; v3 = ((v3 << 17) & MASK64 | (v3 >> 47)) ^ v0
                # Round 30
                v4 = (v4 + v1) & MASK64; v1 = ((v1 << 25) & MASK64 | (v1 >> 39)) ^ v4
                v6 = (v6 + v3) & MASK64; v3 = ((v3 << 29) & MASK64 | (v3 >> 35)) ^ v6
                v0 = (v0 + v5) & MASK64; v5 = ((v5 << 39) & MASK64 | (v5 >> 25)) ^ v0
                v2 = (v2 + v7) & MASK64; v7 = ((v7 << 43) & MASK64 | (v7 >> 21)) ^ v2
                # Round 31
                v6 = (v6 + v1) & MASK64; v1 = ((v1 << 8) & MASK64 | (v1 >> 56)) ^ v6
                v0 = (v0 + v7) & MASK64; v7 = ((v7 << 35) & MASK64 | (v7 >> 29)) ^ v0
                v2 = (v2 + v5) & MASK64; v5 = ((v5 << 56) & MASK64 | (v5 >> 8)) ^ v2
                v4 = (v4 + v3) & MASK64; v3 = ((v3 << 22) & MASK64 | (v3 >> 42)) ^ v4
                # Subkey injection 8
                v0 = (v0 + k8) & MASK64
                v1 = (v1 + k0) & MASK64
                v2 = (v2 + k1) & MASK64
                v3 = (v3 + k2) & MASK64
                v4 = (v4 + k3) & MASK64
                v5 = (v5 + k4 + tw2) & MASK64
                v6 = (v6 + k5 + tw0) & MASK64
                v7 = (v7 + k6 + 8) & MASK64
                # Round 32
                v0 = (v0 + v1) & MASK64; v1 = ((v1 << 46) & MASK64 | (v1 >> 18)) ^ v0
                v2 = (v2 + v3) & MASK64; v3 = ((v3 << 36) & MASK64 | (v3 >> 28)) ^ v2
                v4 = (v4 + v5) & MASK64; v5 = ((v5 << 19) & MASK64 | (v5 >> 45)) ^ v4
                v6 = (v6 + v7) & MASK64; v7 = ((v7 << 37) & MASK64 | (v7 >> 27)) ^ v6
                # Round 33
                v2 = (v2 + v1) & MASK64; v1 = ((v1 << 33) & MASK64 | (v1 >> 31)) ^ v2
                v4 = (v4 + v7) & MASK64; v7 = ((v7 << 27) & MASK64 | (v7 >> 37)) ^ v4
                v6 = (v6 + v5) & MASK64; v5 = ((v5 << 14) & MASK64 | (v5 >> 50)) ^ v6
                v0 = (v0 + v3) & MASK64; v3 = ((v3 << 42) & MASK64 | (v3 >> 22)) ^ v0
                # Round 34
                v4 = (v4 + v1) & MASK64; v1 = ((v1 << 17) & MASK64 | (v1 >> 47)) ^ v4
                v6 = (v6 + v3) & MASK64; v3 = ((v3 << 49) & MASK64 | (v3 >> 15)) ^ v6
                v0 = (v0 + v5) & MASK64; v5 = ((v5 << 36) & MASK64 | (v5 >> 28)) ^ v0
                v2 = (v2 + v7) & MASK64; v7 = ((v7 << 39) & MASK64 | (v7 >> 25)) ^ v2
                # Round 35
                v6 = (v6 + v1) & MASK64; v1 = ((v1 << 44) & MASK64 | (v1 >> 20)) ^ v6
                v0 = (v0 + v7) & MASK64; v7 = ((v7 << 9) & MASK64 | (v7 >> 55)) ^ v0
                v2 = (v2 + v5) & MASK64; v5 = ((v5 << 54) & MASK64 | (v5 >> 10)) ^ v2
                v4 = (v4 + v3) & MASK64; v3 = ((v3 << 56) & MASK64 | (v3 >> 8)) ^ v4
                # Subkey injection 9
                v0 = (v0 + k0) & MASK64
                v1 = (v1 + k1) & MASK64
                v2 = (v2 + k2) & MASK64
                v3 = (v3 + k3) & MASK64
                v4 = (v4 + k4) & MASK64
                v5 = (v5 + k5 + tw0) & MASK64
                v6 = (v6 + k6 + tw1) & MASK64
                v7 = (v7 + k7 + 9) & MASK64
                # Round 36
                v0 = (v0 + v1) & MASK64; v1 = ((v1 << 39) & MASK64 | (v1 >> 25)) ^ v0
                v2 = (v2 + v3) & MASK64; v3 = ((v3 << 30) & MASK64 | (v3 >> 34)) ^ v2
                v4 = (v4 + v5) & MASK64; v5 = ((v5 << 34) & MASK64 | (v5 >> 30)) ^ v4
                v6 = (v6 + v7) & MASK64; v7 = ((v7 << 24) & MASK64 | (v7 >> 40)) ^ v6
                # Round 37
                v2 = (v2 + v1) & MASK64; v1 = ((v1 << 13) & MASK64 | (v1 >> 51)) ^ v2
                v4 = (v4 + v7) & MASK64; v7 = ((v7 << 50) & MASK64 | (v7 >> 14)) ^ v4
                v6 = (v6 + v5) & MASK64; v5 = ((v5 << 10) & MASK64 | (v5 >> 54)) ^ v6
                v0 = (v0 + v3) & MASK64; v3 = ((v3 << 17) & MASK64 | (v3 >> 47)) ^ v0
                # Round 38
                v4 = (v4 + v1) & MASK64; v1 = ((v1 << 25) & MASK64 | (v1 >> 39)) ^ v4
                v6 = (v6 + v3) & MASK64; v3 = ((v3 << 29) & MASK64 | (v3 >> 35)) ^ v6
                v0 = (v0 + v5) & MASK64; v5 = ((v5 << 39) & MASK64 | (v5 >> 25)) ^ v0
                v2 = (v2 + v7) & MASK64; v7 = ((v7 << 43) & MASK64 | (v7 >> 21)) ^ v2
                # Round 39
                v6 = (v6 + v1) & MASK64; v1 = ((v1 << 8) & MASK64 | (v1 >> 56)) ^ v6
                v0 = (v0 + v7) & MASK64; v7 = ((v7 << 35) & MASK64 | (v7 >> 29)) ^ v0
                v2 = (v2 + v5) & MASK64; v5 = ((v5 << 56) & MASK64 | (v5 >> 8)) ^ v2
                v4 = (v4 + v3) & MASK64; v3 = ((v3 << 22) & MASK64 | (v3 >> 42)) ^ v4
                # Final Subkey 10
                v0 = (v0 + k1) & MASK64
                v1 = (v1 + k2) & MASK64
                v2 = (v2 + k3) & MASK64
                v3 = (v3 + k4) & MASK64
                v4 = (v4 + k5) & MASK64
                v5 = (v5 + k6 + tw1) & MASK64
                v6 = (v6 + k7 + tw2) & MASK64
                v7 = (v7 + k8 + 10) & MASK64
                h0,h1,h2,h3,h4,h5,h6,h7 = v0^w0, v1^w1, v2^w2, v3^w3, v4^w4, v5^w5, v6^w6, v7^w7

        # --- 3. OUTPUT ---
        w0=w1=w2=w3=w4=w5=w6=w7 = 0
        t0, t1 = 8, 0xC000000000000000 | (63 << 56)
        k0,k1,k2,k3,k4,k5,k6,k7 = h0,h1,h2,h3,h4,h5,h6,h7
        k8 = C240 ^ k0 ^ k1 ^ k2 ^ k3 ^ k4 ^ k5 ^ k6 ^ k7
        tw0, tw1, tw2 = t0, t1, t0 ^ t1
        v0,v1,v2,v3,v4,v5,v6,v7 = w0,w1,w2,w3,w4,w5,w6,w7
        # Subkey injection 0
        v0 = (v0 + k0) & MASK64
        v1 = (v1 + k1) & MASK64
        v2 = (v2 + k2) & MASK64
        v3 = (v3 + k3) & MASK64
        v4 = (v4 + k4) & MASK64
        v5 = (v5 + k5 + tw0) & MASK64
        v6 = (v6 + k6 + tw1) & MASK64
        v7 = (v7 + k7 + 0) & MASK64
        # Round 0
        v0 = (v0 + v1) & MASK64; v1 = ((v1 << 46) & MASK64 | (v1 >> 18)) ^ v0
        v2 = (v2 + v3) & MASK64; v3 = ((v3 << 36) & MASK64 | (v3 >> 28)) ^ v2
        v4 = (v4 + v5) & MASK64; v5 = ((v5 << 19) & MASK64 | (v5 >> 45)) ^ v4
        v6 = (v6 + v7) & MASK64; v7 = ((v7 << 37) & MASK64 | (v7 >> 27)) ^ v6
        # Round 1
        v2 = (v2 + v1) & MASK64; v1 = ((v1 << 33) & MASK64 | (v1 >> 31)) ^ v2
        v4 = (v4 + v7) & MASK64; v7 = ((v7 << 27) & MASK64 | (v7 >> 37)) ^ v4
        v6 = (v6 + v5) & MASK64; v5 = ((v5 << 14) & MASK64 | (v5 >> 50)) ^ v6
        v0 = (v0 + v3) & MASK64; v3 = ((v3 << 42) & MASK64 | (v3 >> 22)) ^ v0
        # Round 2
        v4 = (v4 + v1) & MASK64; v1 = ((v1 << 17) & MASK64 | (v1 >> 47)) ^ v4
        v6 = (v6 + v3) & MASK64; v3 = ((v3 << 49) & MASK64 | (v3 >> 15)) ^ v6
        v0 = (v0 + v5) & MASK64; v5 = ((v5 << 36) & MASK64 | (v5 >> 28)) ^ v0
        v2 = (v2 + v7) & MASK64; v7 = ((v7 << 39) & MASK64 | (v7 >> 25)) ^ v2
        # Round 3
        v6 = (v6 + v1) & MASK64; v1 = ((v1 << 44) & MASK64 | (v1 >> 20)) ^ v6
        v0 = (v0 + v7) & MASK64; v7 = ((v7 << 9) & MASK64 | (v7 >> 55)) ^ v0
        v2 = (v2 + v5) & MASK64; v5 = ((v5 << 54) & MASK64 | (v5 >> 10)) ^ v2
        v4 = (v4 + v3) & MASK64; v3 = ((v3 << 56) & MASK64 | (v3 >> 8)) ^ v4
        # Subkey injection 1
        v0 = (v0 + k1) & MASK64
        v1 = (v1 + k2) & MASK64
        v2 = (v2 + k3) & MASK64
        v3 = (v3 + k4) & MASK64
        v4 = (v4 + k5) & MASK64
        v5 = (v5 + k6 + tw1) & MASK64
        v6 = (v6 + k7 + tw2) & MASK64
        v7 = (v7 + k8 + 1) & MASK64
        # Round 4
        v0 = (v0 + v1) & MASK64; v1 = ((v1 << 39) & MASK64 | (v1 >> 25)) ^ v0
        v2 = (v2 + v3) & MASK64; v3 = ((v3 << 30) & MASK64 | (v3 >> 34)) ^ v2
        v4 = (v4 + v5) & MASK64; v5 = ((v5 << 34) & MASK64 | (v5 >> 30)) ^ v4
        v6 = (v6 + v7) & MASK64; v7 = ((v7 << 24) & MASK64 | (v7 >> 40)) ^ v6
        # Round 5
        v2 = (v2 + v1) & MASK64; v1 = ((v1 << 13) & MASK64 | (v1 >> 51)) ^ v2
        v4 = (v4 + v7) & MASK64; v7 = ((v7 << 50) & MASK64 | (v7 >> 14)) ^ v4
        v6 = (v6 + v5) & MASK64; v5 = ((v5 << 10) & MASK64 | (v5 >> 54)) ^ v6
        v0 = (v0 + v3) & MASK64; v3 = ((v3 << 17) & MASK64 | (v3 >> 47)) ^ v0
        # Round 6
        v4 = (v4 + v1) & MASK64; v1 = ((v1 << 25) & MASK64 | (v1 >> 39)) ^ v4
        v6 = (v6 + v3) & MASK64; v3 = ((v3 << 29) & MASK64 | (v3 >> 35)) ^ v6
        v0 = (v0 + v5) & MASK64; v5 = ((v5 << 39) & MASK64 | (v5 >> 25)) ^ v0
        v2 = (v2 + v7) & MASK64; v7 = ((v7 << 43) & MASK64 | (v7 >> 21)) ^ v2
        # Round 7
        v6 = (v6 + v1) & MASK64; v1 = ((v1 << 8) & MASK64 | (v1 >> 56)) ^ v6
        v0 = (v0 + v7) & MASK64; v7 = ((v7 << 35) & MASK64 | (v7 >> 29)) ^ v0
        v2 = (v2 + v5) & MASK64; v5 = ((v5 << 56) & MASK64 | (v5 >> 8)) ^ v2
        v4 = (v4 + v3) & MASK64; v3 = ((v3 << 22) & MASK64 | (v3 >> 42)) ^ v4
        # Subkey injection 2
        v0 = (v0 + k2) & MASK64
        v1 = (v1 + k3) & MASK64
        v2 = (v2 + k4) & MASK64
        v3 = (v3 + k5) & MASK64
        v4 = (v4 + k6) & MASK64
        v5 = (v5 + k7 + tw2) & MASK64
        v6 = (v6 + k8 + tw0) & MASK64
        v7 = (v7 + k0 + 2) & MASK64
        # Round 8
        v0 = (v0 + v1) & MASK64; v1 = ((v1 << 46) & MASK64 | (v1 >> 18)) ^ v0
        v2 = (v2 + v3) & MASK64; v3 = ((v3 << 36) & MASK64 | (v3 >> 28)) ^ v2
        v4 = (v4 + v5) & MASK64; v5 = ((v5 << 19) & MASK64 | (v5 >> 45)) ^ v4
        v6 = (v6 + v7) & MASK64; v7 = ((v7 << 37) & MASK64 | (v7 >> 27)) ^ v6
        # Round 9
        v2 = (v2 + v1) & MASK64; v1 = ((v1 << 33) & MASK64 | (v1 >> 31)) ^ v2
        v4 = (v4 + v7) & MASK64; v7 = ((v7 << 27) & MASK64 | (v7 >> 37)) ^ v4
        v6 = (v6 + v5) & MASK64; v5 = ((v5 << 14) & MASK64 | (v5 >> 50)) ^ v6
        v0 = (v0 + v3) & MASK64; v3 = ((v3 << 42) & MASK64 | (v3 >> 22)) ^ v0
        # Round 10
        v4 = (v4 + v1) & MASK64; v1 = ((v1 << 17) & MASK64 | (v1 >> 47)) ^ v4
        v6 = (v6 + v3) & MASK64; v3 = ((v3 << 49) & MASK64 | (v3 >> 15)) ^ v6
        v0 = (v0 + v5) & MASK64; v5 = ((v5 << 36) & MASK64 | (v5 >> 28)) ^ v0
        v2 = (v2 + v7) & MASK64; v7 = ((v7 << 39) & MASK64 | (v7 >> 25)) ^ v2
        # Round 11
        v6 = (v6 + v1) & MASK64; v1 = ((v1 << 44) & MASK64 | (v1 >> 20)) ^ v6
        v0 = (v0 + v7) & MASK64; v7 = ((v7 << 9) & MASK64 | (v7 >> 55)) ^ v0
        v2 = (v2 + v5) & MASK64; v5 = ((v5 << 54) & MASK64 | (v5 >> 10)) ^ v2
        v4 = (v4 + v3) & MASK64; v3 = ((v3 << 56) & MASK64 | (v3 >> 8)) ^ v4
        # Subkey injection 3
        v0 = (v0 + k3) & MASK64
        v1 = (v1 + k4) & MASK64
        v2 = (v2 + k5) & MASK64
        v3 = (v3 + k6) & MASK64
        v4 = (v4 + k7) & MASK64
        v5 = (v5 + k8 + tw0) & MASK64
        v6 = (v6 + k0 + tw1) & MASK64
        v7 = (v7 + k1 + 3) & MASK64
        # Round 12
        v0 = (v0 + v1) & MASK64; v1 = ((v1 << 39) & MASK64 | (v1 >> 25)) ^ v0
        v2 = (v2 + v3) & MASK64; v3 = ((v3 << 30) & MASK64 | (v3 >> 34)) ^ v2
        v4 = (v4 + v5) & MASK64; v5 = ((v5 << 34) & MASK64 | (v5 >> 30)) ^ v4
        v6 = (v6 + v7) & MASK64; v7 = ((v7 << 24) & MASK64 | (v7 >> 40)) ^ v6
        # Round 13
        v2 = (v2 + v1) & MASK64; v1 = ((v1 << 13) & MASK64 | (v1 >> 51)) ^ v2
        v4 = (v4 + v7) & MASK64; v7 = ((v7 << 50) & MASK64 | (v7 >> 14)) ^ v4
        v6 = (v6 + v5) & MASK64; v5 = ((v5 << 10) & MASK64 | (v5 >> 54)) ^ v6
        v0 = (v0 + v3) & MASK64; v3 = ((v3 << 17) & MASK64 | (v3 >> 47)) ^ v0
        # Round 14
        v4 = (v4 + v1) & MASK64; v1 = ((v1 << 25) & MASK64 | (v1 >> 39)) ^ v4
        v6 = (v6 + v3) & MASK64; v3 = ((v3 << 29) & MASK64 | (v3 >> 35)) ^ v6
        v0 = (v0 + v5) & MASK64; v5 = ((v5 << 39) & MASK64 | (v5 >> 25)) ^ v0
        v2 = (v2 + v7) & MASK64; v7 = ((v7 << 43) & MASK64 | (v7 >> 21)) ^ v2
        # Round 15
        v6 = (v6 + v1) & MASK64; v1 = ((v1 << 8) & MASK64 | (v1 >> 56)) ^ v6
        v0 = (v0 + v7) & MASK64; v7 = ((v7 << 35) & MASK64 | (v7 >> 29)) ^ v0
        v2 = (v2 + v5) & MASK64; v5 = ((v5 << 56) & MASK64 | (v5 >> 8)) ^ v2
        v4 = (v4 + v3) & MASK64; v3 = ((v3 << 22) & MASK64 | (v3 >> 42)) ^ v4
        # Subkey injection 4
        v0 = (v0 + k4) & MASK64
        v1 = (v1 + k5) & MASK64
        v2 = (v2 + k6) & MASK64
        v3 = (v3 + k7) & MASK64
        v4 = (v4 + k8) & MASK64
        v5 = (v5 + k0 + tw1) & MASK64
        v6 = (v6 + k1 + tw2) & MASK64
        v7 = (v7 + k2 + 4) & MASK64
        # Round 16
        v0 = (v0 + v1) & MASK64; v1 = ((v1 << 46) & MASK64 | (v1 >> 18)) ^ v0
        v2 = (v2 + v3) & MASK64; v3 = ((v3 << 36) & MASK64 | (v3 >> 28)) ^ v2
        v4 = (v4 + v5) & MASK64; v5 = ((v5 << 19) & MASK64 | (v5 >> 45)) ^ v4
        v6 = (v6 + v7) & MASK64; v7 = ((v7 << 37) & MASK64 | (v7 >> 27)) ^ v6
        # Round 17
        v2 = (v2 + v1) & MASK64; v1 = ((v1 << 33) & MASK64 | (v1 >> 31)) ^ v2
        v4 = (v4 + v7) & MASK64; v7 = ((v7 << 27) & MASK64 | (v7 >> 37)) ^ v4
        v6 = (v6 + v5) & MASK64; v5 = ((v5 << 14) & MASK64 | (v5 >> 50)) ^ v6
        v0 = (v0 + v3) & MASK64; v3 = ((v3 << 42) & MASK64 | (v3 >> 22)) ^ v0
        # Round 18
        v4 = (v4 + v1) & MASK64; v1 = ((v1 << 17) & MASK64 | (v1 >> 47)) ^ v4
        v6 = (v6 + v3) & MASK64; v3 = ((v3 << 49) & MASK64 | (v3 >> 15)) ^ v6
        v0 = (v0 + v5) & MASK64; v5 = ((v5 << 36) & MASK64 | (v5 >> 28)) ^ v0
        v2 = (v2 + v7) & MASK64; v7 = ((v7 << 39) & MASK64 | (v7 >> 25)) ^ v2
        # Round 19
        v6 = (v6 + v1) & MASK64; v1 = ((v1 << 44) & MASK64 | (v1 >> 20)) ^ v6
        v0 = (v0 + v7) & MASK64; v7 = ((v7 << 9) & MASK64 | (v7 >> 55)) ^ v0
        v2 = (v2 + v5) & MASK64; v5 = ((v5 << 54) & MASK64 | (v5 >> 10)) ^ v2
        v4 = (v4 + v3) & MASK64; v3 = ((v3 << 56) & MASK64 | (v3 >> 8)) ^ v4
        # Subkey injection 5
        v0 = (v0 + k5) & MASK64
        v1 = (v1 + k6) & MASK64
        v2 = (v2 + k7) & MASK64
        v3 = (v3 + k8) & MASK64
        v4 = (v4 + k0) & MASK64
        v5 = (v5 + k1 + tw2) & MASK64
        v6 = (v6 + k2 + tw0) & MASK64
        v7 = (v7 + k3 + 5) & MASK64
        # Round 20
        v0 = (v0 + v1) & MASK64; v1 = ((v1 << 39) & MASK64 | (v1 >> 25)) ^ v0
        v2 = (v2 + v3) & MASK64; v3 = ((v3 << 30) & MASK64 | (v3 >> 34)) ^ v2
        v4 = (v4 + v5) & MASK64; v5 = ((v5 << 34) & MASK64 | (v5 >> 30)) ^ v4
        v6 = (v6 + v7) & MASK64; v7 = ((v7 << 24) & MASK64 | (v7 >> 40)) ^ v6
        # Round 21
        v2 = (v2 + v1) & MASK64; v1 = ((v1 << 13) & MASK64 | (v1 >> 51)) ^ v2
        v4 = (v4 + v7) & MASK64; v7 = ((v7 << 50) & MASK64 | (v7 >> 14)) ^ v4
        v6 = (v6 + v5) & MASK64; v5 = ((v5 << 10) & MASK64 | (v5 >> 54)) ^ v6
        v0 = (v0 + v3) & MASK64; v3 = ((v3 << 17) & MASK64 | (v3 >> 47)) ^ v0
        # Round 22
        v4 = (v4 + v1) & MASK64; v1 = ((v1 << 25) & MASK64 | (v1 >> 39)) ^ v4
        v6 = (v6 + v3) & MASK64; v3 = ((v3 << 29) & MASK64 | (v3 >> 35)) ^ v6
        v0 = (v0 + v5) & MASK64; v5 = ((v5 << 39) & MASK64 | (v5 >> 25)) ^ v0
        v2 = (v2 + v7) & MASK64; v7 = ((v7 << 43) & MASK64 | (v7 >> 21)) ^ v2
        # Round 23
        v6 = (v6 + v1) & MASK64; v1 = ((v1 << 8) & MASK64 | (v1 >> 56)) ^ v6
        v0 = (v0 + v7) & MASK64; v7 = ((v7 << 35) & MASK64 | (v7 >> 29)) ^ v0
        v2 = (v2 + v5) & MASK64; v5 = ((v5 << 56) & MASK64 | (v5 >> 8)) ^ v2
        v4 = (v4 + v3) & MASK64; v3 = ((v3 << 22) & MASK64 | (v3 >> 42)) ^ v4
        # Subkey injection 6
        v0 = (v0 + k6) & MASK64
        v1 = (v1 + k7) & MASK64
        v2 = (v2 + k8) & MASK64
        v3 = (v3 + k0) & MASK64
        v4 = (v4 + k1) & MASK64
        v5 = (v5 + k2 + tw0) & MASK64
        v6 = (v6 + k3 + tw1) & MASK64
        v7 = (v7 + k4 + 6) & MASK64
        # Round 24
        v0 = (v0 + v1) & MASK64; v1 = ((v1 << 46) & MASK64 | (v1 >> 18)) ^ v0
        v2 = (v2 + v3) & MASK64; v3 = ((v3 << 36) & MASK64 | (v3 >> 28)) ^ v2
        v4 = (v4 + v5) & MASK64; v5 = ((v5 << 19) & MASK64 | (v5 >> 45)) ^ v4
        v6 = (v6 + v7) & MASK64; v7 = ((v7 << 37) & MASK64 | (v7 >> 27)) ^ v6
        # Round 25
        v2 = (v2 + v1) & MASK64; v1 = ((v1 << 33) & MASK64 | (v1 >> 31)) ^ v2
        v4 = (v4 + v7) & MASK64; v7 = ((v7 << 27) & MASK64 | (v7 >> 37)) ^ v4
        v6 = (v6 + v5) & MASK64; v5 = ((v5 << 14) & MASK64 | (v5 >> 50)) ^ v6
        v0 = (v0 + v3) & MASK64; v3 = ((v3 << 42) & MASK64 | (v3 >> 22)) ^ v0
        # Round 26
        v4 = (v4 + v1) & MASK64; v1 = ((v1 << 17) & MASK64 | (v1 >> 47)) ^ v4
        v6 = (v6 + v3) & MASK64; v3 = ((v3 << 49) & MASK64 | (v3 >> 15)) ^ v6
        v0 = (v0 + v5) & MASK64; v5 = ((v5 << 36) & MASK64 | (v5 >> 28)) ^ v0
        v2 = (v2 + v7) & MASK64; v7 = ((v7 << 39) & MASK64 | (v7 >> 25)) ^ v2
        # Round 27
        v6 = (v6 + v1) & MASK64; v1 = ((v1 << 44) & MASK64 | (v1 >> 20)) ^ v6
        v0 = (v0 + v7) & MASK64; v7 = ((v7 << 9) & MASK64 | (v7 >> 55)) ^ v0
        v2 = (v2 + v5) & MASK64; v5 = ((v5 << 54) & MASK64 | (v5 >> 10)) ^ v2
        v4 = (v4 + v3) & MASK64; v3 = ((v3 << 56) & MASK64 | (v3 >> 8)) ^ v4
        # Subkey injection 7
        v0 = (v0 + k7) & MASK64
        v1 = (v1 + k8) & MASK64
        v2 = (v2 + k0) & MASK64
        v3 = (v3 + k1) & MASK64
        v4 = (v4 + k2) & MASK64
        v5 = (v5 + k3 + tw1) & MASK64
        v6 = (v6 + k4 + tw2) & MASK64
        v7 = (v7 + k5 + 7) & MASK64
        # Round 28
        v0 = (v0 + v1) & MASK64; v1 = ((v1 << 39) & MASK64 | (v1 >> 25)) ^ v0
        v2 = (v2 + v3) & MASK64; v3 = ((v3 << 30) & MASK64 | (v3 >> 34)) ^ v2
        v4 = (v4 + v5) & MASK64; v5 = ((v5 << 34) & MASK64 | (v5 >> 30)) ^ v4
        v6 = (v6 + v7) & MASK64; v7 = ((v7 << 24) & MASK64 | (v7 >> 40)) ^ v6
        # Round 29
        v2 = (v2 + v1) & MASK64; v1 = ((v1 << 13) & MASK64 | (v1 >> 51)) ^ v2
        v4 = (v4 + v7) & MASK64; v7 = ((v7 << 50) & MASK64 | (v7 >> 14)) ^ v4
        v6 = (v6 + v5) & MASK64; v5 = ((v5 << 10) & MASK64 | (v5 >> 54)) ^ v6
        v0 = (v0 + v3) & MASK64; v3 = ((v3 << 17) & MASK64 | (v3 >> 47)) ^ v0
        # Round 30
        v4 = (v4 + v1) & MASK64; v1 = ((v1 << 25) & MASK64 | (v1 >> 39)) ^ v4
        v6 = (v6 + v3) & MASK64; v3 = ((v3 << 29) & MASK64 | (v3 >> 35)) ^ v6
        v0 = (v0 + v5) & MASK64; v5 = ((v5 << 39) & MASK64 | (v5 >> 25)) ^ v0
        v2 = (v2 + v7) & MASK64; v7 = ((v7 << 43) & MASK64 | (v7 >> 21)) ^ v2
        # Round 31
        v6 = (v6 + v1) & MASK64; v1 = ((v1 << 8) & MASK64 | (v1 >> 56)) ^ v6
        v0 = (v0 + v7) & MASK64; v7 = ((v7 << 35) & MASK64 | (v7 >> 29)) ^ v0
        v2 = (v2 + v5) & MASK64; v5 = ((v5 << 56) & MASK64 | (v5 >> 8)) ^ v2
        v4 = (v4 + v3) & MASK64; v3 = ((v3 << 22) & MASK64 | (v3 >> 42)) ^ v4
        # Subkey injection 8
        v0 = (v0 + k8) & MASK64
        v1 = (v1 + k0) & MASK64
        v2 = (v2 + k1) & MASK64
        v3 = (v3 + k2) & MASK64
        v4 = (v4 + k3) & MASK64
        v5 = (v5 + k4 + tw2) & MASK64
        v6 = (v6 + k5 + tw0) & MASK64
        v7 = (v7 + k6 + 8) & MASK64
        # Round 32
        v0 = (v0 + v1) & MASK64; v1 = ((v1 << 46) & MASK64 | (v1 >> 18)) ^ v0
        v2 = (v2 + v3) & MASK64; v3 = ((v3 << 36) & MASK64 | (v3 >> 28)) ^ v2
        v4 = (v4 + v5) & MASK64; v5 = ((v5 << 19) & MASK64 | (v5 >> 45)) ^ v4
        v6 = (v6 + v7) & MASK64; v7 = ((v7 << 37) & MASK64 | (v7 >> 27)) ^ v6
        # Round 33
        v2 = (v2 + v1) & MASK64; v1 = ((v1 << 33) & MASK64 | (v1 >> 31)) ^ v2
        v4 = (v4 + v7) & MASK64; v7 = ((v7 << 27) & MASK64 | (v7 >> 37)) ^ v4
        v6 = (v6 + v5) & MASK64; v5 = ((v5 << 14) & MASK64 | (v5 >> 50)) ^ v6
        v0 = (v0 + v3) & MASK64; v3 = ((v3 << 42) & MASK64 | (v3 >> 22)) ^ v0
        # Round 34
        v4 = (v4 + v1) & MASK64; v1 = ((v1 << 17) & MASK64 | (v1 >> 47)) ^ v4
        v6 = (v6 + v3) & MASK64; v3 = ((v3 << 49) & MASK64 | (v3 >> 15)) ^ v6
        v0 = (v0 + v5) & MASK64; v5 = ((v5 << 36) & MASK64 | (v5 >> 28)) ^ v0
        v2 = (v2 + v7) & MASK64; v7 = ((v7 << 39) & MASK64 | (v7 >> 25)) ^ v2
        # Round 35
        v6 = (v6 + v1) & MASK64; v1 = ((v1 << 44) & MASK64 | (v1 >> 20)) ^ v6
        v0 = (v0 + v7) & MASK64; v7 = ((v7 << 9) & MASK64 | (v7 >> 55)) ^ v0
        v2 = (v2 + v5) & MASK64; v5 = ((v5 << 54) & MASK64 | (v5 >> 10)) ^ v2
        v4 = (v4 + v3) & MASK64; v3 = ((v3 << 56) & MASK64 | (v3 >> 8)) ^ v4
        # Subkey injection 9
        v0 = (v0 + k0) & MASK64
        v1 = (v1 + k1) & MASK64
        v2 = (v2 + k2) & MASK64
        v3 = (v3 + k3) & MASK64
        v4 = (v4 + k4) & MASK64
        v5 = (v5 + k5 + tw0) & MASK64
        v6 = (v6 + k6 + tw1) & MASK64
        v7 = (v7 + k7 + 9) & MASK64
        # Round 36
        v0 = (v0 + v1) & MASK64; v1 = ((v1 << 39) & MASK64 | (v1 >> 25)) ^ v0
        v2 = (v2 + v3) & MASK64; v3 = ((v3 << 30) & MASK64 | (v3 >> 34)) ^ v2
        v4 = (v4 + v5) & MASK64; v5 = ((v5 << 34) & MASK64 | (v5 >> 30)) ^ v4
        v6 = (v6 + v7) & MASK64; v7 = ((v7 << 24) & MASK64 | (v7 >> 40)) ^ v6
        # Round 37
        v2 = (v2 + v1) & MASK64; v1 = ((v1 << 13) & MASK64 | (v1 >> 51)) ^ v2
        v4 = (v4 + v7) & MASK64; v7 = ((v7 << 50) & MASK64 | (v7 >> 14)) ^ v4
        v6 = (v6 + v5) & MASK64; v5 = ((v5 << 10) & MASK64 | (v5 >> 54)) ^ v6
        v0 = (v0 + v3) & MASK64; v3 = ((v3 << 17) & MASK64 | (v3 >> 47)) ^ v0
        # Round 38
        v4 = (v4 + v1) & MASK64; v1 = ((v1 << 25) & MASK64 | (v1 >> 39)) ^ v4
        v6 = (v6 + v3) & MASK64; v3 = ((v3 << 29) & MASK64 | (v3 >> 35)) ^ v6
        v0 = (v0 + v5) & MASK64; v5 = ((v5 << 39) & MASK64 | (v5 >> 25)) ^ v0
        v2 = (v2 + v7) & MASK64; v7 = ((v7 << 43) & MASK64 | (v7 >> 21)) ^ v2
        # Round 39
        v6 = (v6 + v1) & MASK64; v1 = ((v1 << 8) & MASK64 | (v1 >> 56)) ^ v6
        v0 = (v0 + v7) & MASK64; v7 = ((v7 << 35) & MASK64 | (v7 >> 29)) ^ v0
        v2 = (v2 + v5) & MASK64; v5 = ((v5 << 56) & MASK64 | (v5 >> 8)) ^ v2
        v4 = (v4 + v3) & MASK64; v3 = ((v3 << 22) & MASK64 | (v3 >> 42)) ^ v4
        # Final Subkey 10
        v0 = (v0 + k1) & MASK64
        v1 = (v1 + k2) & MASK64
        v2 = (v2 + k3) & MASK64
        v3 = (v3 + k4) & MASK64
        v4 = (v4 + k5) & MASK64
        v5 = (v5 + k6 + tw1) & MASK64
        v6 = (v6 + k7 + tw2) & MASK64
        v7 = (v7 + k8 + 10) & MASK64
        h_res = struct.pack('<4Q', v0^w0, v1^w1, v2^w2, v3^w3)
        return h_res
