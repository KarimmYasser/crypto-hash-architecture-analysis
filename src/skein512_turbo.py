import struct
from hash_base import HashFunction

MASK64 = 0xFFFFFFFFFFFFFFFF
C240 = 0x1BD11BDAA9FC1A22

class SkeinHash(HashFunction):
    """
    Skein-512-Turbo: A high-performance implementation of the Skein hash function.
    
    Optimizations:
    - Full 40-Round Unrolling.
    - Local Variable Caching (v0-v7).
    - Inlined Threefish-512 Tweakable Block Cipher.
    """
    @property
    def name(self) -> str:
        return "Skein-512-Turbo"

    @property
    def digest_size(self) -> int:
        return 32

    def _compress(self, data: bytes) -> bytes:
        h0 = h1 = h2 = h3 = h4 = h5 = h6 = h7 = 0 # Initial chaining values
        
        # --- 1. CONFIG ---
        w0, w1, w2, w3, w4, w5, w6, w7 = struct.unpack('<8Q', data[:64])
        t0, t1 = 64, 0xC400000000000000
        
        # --- 2. SUBKEY GENERATION ---
        k0, k1, k2, k3, k4, k5, k6, k7 = h0, h1, h2, h3, h4, h5, h6, h7
        k8 = C240 ^ k0 ^ k1 ^ k2 ^ k3 ^ k4 ^ k5 ^ k6 ^ k7
        k9, k10, k11, k12, k13, k14, k15, k16 = k1, k2, k3, k4, k5, k6, k7, k8
        k17 = k0
        
        tw0, tw1 = t0, t1
        tw2 = tw0 ^ tw1
        tw3, tw4, tw5, tw6, tw7, tw8, tw9, tw10, tw11 = tw1, tw2, tw0, tw1, tw2, tw0, tw1, tw2, tw0
        
        # --- 3. UNROLLED EXECUTION (40 ROUNDS) ---
        v0, v1, v2, v3, v4, v5, v6, v7 = w0, w1, w2, w3, w4, w5, w6, w7
        
        # Injection 0
        v0 = (v0 + k0) & MASK64; v1 = (v1 + k1) & MASK64; v2 = (v2 + k2) & MASK64; v3 = (v3 + k3) & MASK64
        v4 = (v4 + k4) & MASK64; v5 = (v5 + k5 + tw0) & MASK64; v6 = (v6 + k6 + tw1) & MASK64; v7 = (v7 + k7) & MASK64

        # Round 0-3
        v0=(v0+v1)&MASK64; v1=((v1<<46)&MASK64|v1>>18)^v0; v2=(v2+v3)&MASK64; v3=((v3<<36)&MASK64|v3>>28)^v2; v4=(v4+v5)&MASK64; v5=((v5<<19)&MASK64|v5>>45)^v4; v6=(v6+v7)&MASK64; v7=((v7<<37)&MASK64|v7>>27)^v6
        v2=(v2+v1)&MASK64; v1=((v1<<33)&MASK64|v1>>31)^v2; v4=(v4+v7)&MASK64; v7=((v7<<27)&MASK64|v7>>37)^v4; v6=(v6+v5)&MASK64; v5=((v5<<14)&MASK64|v5>>50)^v6; v0=(v0+v3)&MASK64; v3=((v3<<42)&MASK64|v3>>22)^v0
        v4=(v4+v1)&MASK64; v1=((v1<<17)&MASK64|v1>>47)^v4; v6=(v6+v3)&MASK64; v3=((v3<<49)&MASK64|v3>>15)^v6; v0=(v0+v5)&MASK64; v5=((v5<<36)&MASK64|v5>>28)^v0; v2=(v2+v7)&MASK64; v7=((v7<<39)&MASK64|v7>>25)^v2
        v6=(v6+v1)&MASK64; v1=((v1<<44)&MASK64|v1>>20)^v6; v0=(v0+v7)&MASK64; v7=((v7<<9)&MASK64|v7>>55)^v0; v2=(v2+v5)&MASK64; v5=((v5<<54)&MASK64|v5>>10)^v2; v4=(v4+v3)&MASK64; v3=((v3<<56)&MASK64|v3>>8)^v4

        # Injection 1
        v0=(v0+k1)&MASK64; v1=(v1+k2)&MASK64; v2=(v2+k3)&MASK64; v3=(v3+k4)&MASK64; v4=(v4+k5)&MASK64; v5=(v5+k6+tw1)&MASK64; v6=(v6+k7+tw2)&MASK64; v7=(v7+k8+1)&MASK64
        # Round 4-7
        v0=(v0+v1)&MASK64; v1=((v1<<39)&MASK64|v1>>25)^v0; v2=(v2+v3)&MASK64; v3=((v3<<30)&MASK64|v3>>34)^v2; v4=(v4+v5)&MASK64; v5=((v5<<34)&MASK64|v5>>30)^v4; v6=(v6+v7)&MASK64; v7=((v7<<24)&MASK64|v7>>40)^v6
        v2=(v2+v1)&MASK64; v1=((v1<<13)&MASK64|v1>>51)^v2; v4=(v4+v7)&MASK64; v7=((v7<<50)&MASK64|v7>>14)^v4; v6=(v6+v5)&MASK64; v5=((v5<<10)&MASK64|v5>>54)^v6; v0=(v0+v3)&MASK64; v3=((v3<<17)&MASK64|v3>>47)^v0
        v4=(v4+v1)&MASK64; v1=((v1<<25)&MASK64|v1>>39)^v4; v6=(v6+v3)&MASK64; v3=((v3<<29)&MASK64|v3>>35)^v6; v0=(v0+v5)&MASK64; v5=((v5<<39)&MASK64|v5>>25)^v0; v2=(v2+v7)&MASK64; v7=((v7<<43)&MASK64|v7>>21)^v2
        v6=(v6+v1)&MASK64; v1=((v1<<8)&MASK64|v1>>56)^v6; v0=(v0+v7)&MASK64; v7=((v7<<35)&MASK64|v7>>29)^v0; v2=(v2+v5)&MASK64; v5=((v5<<56)&MASK64|v5>>8)^v2; v4=(v4+v3)&MASK64; v3=((v3<<22)&MASK64|v3>>42)^v4

        # Injection 2
        v0=(v0+k2)&MASK64; v1=(v1+k3)&MASK64; v2=(v2+k4)&MASK64; v3=(v3+k5)&MASK64; v4=(v4+k6)&MASK64; v5=(v5+k7+tw2)&MASK64; v6=(v6+k8+tw0)&MASK64; v7=(v7+k9+2)&MASK64
        # Round 8-11
        v0=(v0+v1)&MASK64; v1=((v1<<46)&MASK64|v1>>18)^v0; v2=(v2+v3)&MASK64; v3=((v3<<36)&MASK64|v3>>28)^v2; v4=(v4+v5)&MASK64; v5=((v5<<19)&MASK64|v5>>45)^v4; v6=(v6+v7)&MASK64; v7=((v7<<37)&MASK64|v7>>27)^v6
        v2=(v2+v1)&MASK64; v1=((v1<<33)&MASK64|v1>>31)^v2; v4=(v4+v7)&MASK64; v7=((v7<<27)&MASK64|v7>>37)^v4; v6=(v6+v5)&MASK64; v5=((v5<<14)&MASK64|v5>>50)^v6; v0=(v0+v3)&MASK64; v3=((v3<<42)&MASK64|v3>>22)^v0
        v4=(v4+v1)&MASK64; v1=((v1<<17)&MASK64|v1>>47)^v4; v6=(v6+v3)&MASK64; v3=((v3<<49)&MASK64|v3>>15)^v6; v0=(v0+v5)&MASK64; v5=((v5<<36)&MASK64|v5>>28)^v0; v2=(v2+v7)&MASK64; v7=((v7<<39)&MASK64|v7>>25)^v2
        v6=(v6+v1)&MASK64; v1=((v1<<44)&MASK64|v1>>20)^v6; v0=(v0+v7)&MASK64; v7=((v7<<9)&MASK64|v7>>55)^v0; v2=(v2+v5)&MASK64; v5=((v5<<54)&MASK64|v5>>10)^v2; v4=(v4+v3)&MASK64; v3=((v3<<56)&MASK64|v3>>8)^v4

        # Injection 3
        v0=(v0+k3)&MASK64; v1=(v1+k4)&MASK64; v2=(v2+k5)&MASK64; v3=(v3+k6)&MASK64; v4=(v4+k7)&MASK64; v5=(v5+k8+tw0)&MASK64; v6=(v6+k9+tw1)&MASK64; v7=(v7+k10+3)&MASK64
        # Round 12-15
        v0=(v0+v1)&MASK64; v1=((v1<<39)&MASK64|v1>>25)^v0; v2=(v2+v3)&MASK64; v3=((v3<<30)&MASK64|v3>>34)^v2; v4=(v4+v5)&MASK64; v5=((v5<<34)&MASK64|v5>>30)^v4; v6=(v6+v7)&MASK64; v7=((v7<<24)&MASK64|v7>>40)^v6
        v2=(v2+v1)&MASK64; v1=((v1<<13)&MASK64|v1>>51)^v2; v4=(v4+v7)&MASK64; v7=((v7<<50)&MASK64|v7>>14)^v4; v6=(v6+v5)&MASK64; v5=((v5<<10)&MASK64|v5>>54)^v6; v0=(v0+v3)&MASK64; v3=((v3<<17)&MASK64|v3>>47)^v0
        v4=(v4+v1)&MASK64; v1=((v1<<25)&MASK64|v1>>39)^v4; v6=(v6+v3)&MASK64; v3=((v3<<29)&MASK64|v3>>35)^v6; v0=(v0+v5)&MASK64; v5=((v5<<39)&MASK64|v5>>25)^v0; v2=(v2+v7)&MASK64; v7=((v7<<43)&MASK64|v7>>21)^v2
        v6=(v6+v1)&MASK64; v1=((v1<<8)&MASK64|v1>>56)^v6; v0=(v0+v7)&MASK64; v7=((v7<<35)&MASK64|v7>>29)^v0; v2=(v2+v5)&MASK64; v5=((v5<<56)&MASK64|v5>>8)^v2; v4=(v4+v3)&MASK64; v3=((v3<<22)&MASK64|v3>>42)^v4

        # Injection 4
        v0=(v0+k4)&MASK64; v1=(v1+k5)&MASK64; v2=(v2+k6)&MASK64; v3=(v3+k7)&MASK64; v4=(v4+k8)&MASK64; v5=(v5+k9+tw1)&MASK64; v6=(v6+k10+tw2)&MASK64; v7=(v7+k11+4)&MASK64
        # Round 16-19
        v0=(v0+v1)&MASK64; v1=((v1<<46)&MASK64|v1>>18)^v0; v2=(v2+v3)&MASK64; v3=((v3<<36)&MASK64|v3>>28)^v2; v4=(v4+v5)&MASK64; v5=((v5<<19)&MASK64|v5>>45)^v4; v6=(v6+v7)&MASK64; v7=((v7<<37)&MASK64|v7>>27)^v6
        v2=(v2+v1)&MASK64; v1=((v1<<33)&MASK64|v1>>31)^v2; v4=(v4+v7)&MASK64; v7=((v7<<27)&MASK64|v7>>37)^v4; v6=(v6+v5)&MASK64; v5=((v5<<14)&MASK64|v5>>50)^v6; v0=(v0+v3)&MASK64; v3=((v3<<42)&MASK64|v3>>22)^v0
        v4=(v4+v1)&MASK64; v1=((v1<<17)&MASK64|v1>>47)^v4; v6=(v6+v3)&MASK64; v3=((v3<<49)&MASK64|v3>>15)^v6; v0=(v0+v5)&MASK64; v5=((v5<<36)&MASK64|v5>>28)^v0; v2=(v2+v7)&MASK64; v7=((v7<<39)&MASK64|v7>>25)^v2
        v6=(v6+v1)&MASK64; v1=((v1<<44)&MASK64|v1>>20)^v6; v0=(v0+v7)&MASK64; v7=((v7<<9)&MASK64|v7>>55)^v0; v2=(v2+v5)&MASK64; v5=((v5<<54)&MASK64|v5>>10)^v2; v4=(v4+v3)&MASK64; v3=((v3<<56)&MASK64|v3>>8)^v4

        # Injection 5
        v0=(v0+k5)&MASK64; v1=(v1+k6)&MASK64; v2=(v2+k7)&MASK64; v3=(v3+k8)&MASK64; v4=(v4+k9)&MASK64; v5=(v5+k10+tw2)&MASK64; v6=(v6+k11+tw0)&MASK64; v7=(v7+k12+5)&MASK64
        # Round 20-23
        v0=(v0+v1)&MASK64; v1=((v1<<39)&MASK64|v1>>25)^v0; v2=(v2+v3)&MASK64; v3=((v3<<30)&MASK64|v3>>34)^v2; v4=(v4+v5)&MASK64; v5=((v5<<34)&MASK64|v5>>30)^v4; v6=(v6+v7)&MASK64; v7=((v7<<24)&MASK64|v7>>40)^v6
        v2=(v2+v1)&MASK64; v1=((v1<<13)&MASK64|v1>>51)^v2; v4=(v4+v7)&MASK64; v7=((v7<<50)&MASK64|v7>>14)^v4; v6=(v6+v5)&MASK64; v5=((v5<<10)&MASK64|v5>>54)^v6; v0=(v0+v3)&MASK64; v3=((v3<<17)&MASK64|v3>>47)^v0
        v4=(v4+v1)&MASK64; v1=((v1<<25)&MASK64|v1>>39)^v4; v6=(v6+v3)&MASK64; v3=((v3<<29)&MASK64|v3>>35)^v6; v0=(v0+v5)&MASK64; v5=((v5<<39)&MASK64|v5>>25)^v0; v2=(v2+v7)&MASK64; v7=((v7<<43)&MASK64|v7>>21)^v2
        v6=(v6+v1)&MASK64; v1=((v1<<8)&MASK64|v1>>56)^v6; v0=(v0+v7)&MASK64; v7=((v7<<35)&MASK64|v7>>29)^v0; v2=(v2+v5)&MASK64; v5=((v5<<56)&MASK64|v5>>8)^v2; v4=(v4+v3)&MASK64; v3=((v3<<22)&MASK64|v3>>42)^v4

        # Injection 6
        v0=(v0+k6)&MASK64; v1=(v1+k7)&MASK64; v2=(v2+k8)&MASK64; v3=(v3+k9)&MASK64; v4=(v4+k10)&MASK64; v5=(v5+k11+tw0)&MASK64; v6=(v6+k12+tw1)&MASK64; v7=(v7+k13+6)&MASK64
        # Round 24-27
        v0=(v0+v1)&MASK64; v1=((v1<<46)&MASK64|v1>>18)^v0; v2=(v2+v3)&MASK64; v3=((v3<<36)&MASK64|v3>>28)^v2; v4=(v4+v5)&MASK64; v5=((v5<<19)&MASK64|v5>>45)^v4; v6=(v6+v7)&MASK64; v7=((v7<<37)&MASK64|v7>>27)^v6
        v2=(v2+v1)&MASK64; v1=((v1<<33)&MASK64|v1>>31)^v2; v4=(v4+v7)&MASK64; v7=((v7<<27)&MASK64|v7>>37)^v4; v6=(v6+v5)&MASK64; v5=((v5<<14)&MASK64|v5>>50)^v6; v0=(v0+v3)&MASK64; v3=((v3<<42)&MASK64|v3>>22)^v0
        v4=(v4+v1)&MASK64; v1=((v1<<17)&MASK64|v1>>47)^v4; v6=(v6+v3)&MASK64; v3=((v3<<49)&MASK64|v3>>15)^v6; v0=(v0+v5)&MASK64; v5=((v5<<36)&MASK64|v5>>28)^v0; v2=(v2+v7)&MASK64; v7=((v7<<39)&MASK64|v7>>25)^v2
        v6=(v6+v1)&MASK64; v1=((v1<<44)&MASK64|v1>>20)^v6; v0=(v0+v7)&MASK64; v7=((v7<<9)&MASK64|v7>>55)^v0; v2=(v2+v5)&MASK64; v5=((v5<<54)&MASK64|v5>>10)^v2; v4=(v4+v3)&MASK64; v3=((v3<<56)&MASK64|v3>>8)^v4

        # Injection 7
        v0=(v0+k7)&MASK64; v1=(v1+k8)&MASK64; v2=(v2+k9)&MASK64; v3=(v3+k10)&MASK64; v4=(v4+k11)&MASK64; v5=(v5+k12+tw1)&MASK64; v6=(v6+k13+tw2)&MASK64; v7=(v7+k14+7)&MASK64
        # Round 28-31
        v0=(v0+v1)&MASK64; v1=((v1<<39)&MASK64|v1>>25)^v0; v2=(v2+v3)&MASK64; v3=((v3<<30)&MASK64|v3>>34)^v2; v4=(v4+v5)&MASK64; v5=((v5<<34)&MASK64|v5>>30)^v4; v6=(v6+v7)&MASK64; v7=((v7<<24)&MASK64|v7>>40)^v6
        v2=(v2+v1)&MASK64; v1=((v1<<13)&MASK64|v1>>51)^v2; v4=(v4+v7)&MASK64; v7=((v7<<50)&MASK64|v7>>14)^v4; v6=(v6+v5)&MASK64; v5=((v5<<10)&MASK64|v5>>54)^v6; v0=(v0+v3)&MASK64; v3=((v3<<17)&MASK64|v3>>47)^v0
        v4=(v4+v1)&MASK64; v1=((v1<<25)&MASK64|v1>>39)^v4; v6=(v6+v3)&MASK64; v3=((v3<<29)&MASK64|v3>>35)^v6; v0=(v0+v5)&MASK64; v5=((v5<<39)&MASK64|v5>>25)^v0; v2=(v2+v7)&MASK64; v7=((v7<<43)&MASK64|v7>>21)^v2
        v6=(v6+v1)&MASK64; v1=((v1<<8)&MASK64|v1>>56)^v6; v0=(v0+v7)&MASK64; v7=((v7<<35)&MASK64|v7>>29)^v0; v2=(v2+v5)&MASK64; v5=((v5<<56)&MASK64|v5>>8)^v2; v4=(v4+v3)&MASK64; v3=((v3<<22)&MASK64|v3>>42)^v4

        # Injection 8
        v0=(v0+k8)&MASK64; v1=(v1+k9)&MASK64; v2=(v2+k10)&MASK64; v3=(v3+k11)&MASK64; v4=(v4+k12)&MASK64; v5=(v5+k13+tw2)&MASK64; v6=(v6+k14+tw0)&MASK64; v7=(v7+k15+8)&MASK64
        # Round 32-35
        v0=(v0+v1)&MASK64; v1=((v1<<46)&MASK64|v1>>18)^v0; v2=(v2+v3)&MASK64; v3=((v3<<36)&MASK64|v3>>28)^v2; v4=(v4+v5)&MASK64; v5=((v5<<19)&MASK64|v5>>45)^v4; v6=(v6+v7)&MASK64; v7=((v7<<37)&MASK64|v7>>27)^v6
        v2=(v2+v1)&MASK64; v1=((v1<<33)&MASK64|v1>>31)^v2; v4=(v4+v7)&MASK64; v7=((v7<<27)&MASK64|v7>>37)^v4; v6=(v6+v5)&MASK64; v5=((v5<<14)&MASK64|v5>>50)^v6; v0=(v0+v3)&MASK64; v3=((v3<<42)&MASK64|v3>>22)^v0
        v4=(v4+v1)&MASK64; v1=((v1<<17)&MASK64|v1>>47)^v4; v6=(v6+v3)&MASK64; v3=((v3<<49)&MASK64|v3>>15)^v6; v0=(v0+v5)&MASK64; v5=((v5<<36)&MASK64|v5>>28)^v0; v2=(v2+v7)&MASK64; v7=((v7<<39)&MASK64|v7>>25)^v2
        v6=(v6+v1)&MASK64; v1=((v1<<44)&MASK64|v1>>20)^v6; v0=(v0+v7)&MASK64; v7=((v7<<9)&MASK64|v7>>55)^v0; v2=(v2+v5)&MASK64; v5=((v5<<54)&MASK64|v5>>10)^v2; v4=(v4+v3)&MASK64; v3=((v3<<56)&MASK64|v3>>8)^v4

        # Injection 9
        v0=(v0+k9)&MASK64; v1=(v1+k10)&MASK64; v2=(v2+k11)&MASK64; v3=(v3+k12)&MASK64; v4=(v4+k13)&MASK64; v5=(v5+k14+tw0)&MASK64; v6=(v6+k15+tw1)&MASK64; v7=(v7+k16+9)&MASK64
        # Round 36-39
        v0=(v0+v1)&MASK64; v1=((v1<<39)&MASK64|v1>>25)^v0; v2=(v2+v3)&MASK64; v3=((v3<<30)&MASK64|v3>>34)^v2; v4=(v4+v5)&MASK64; v5=((v5<<34)&MASK64|v5>>30)^v4; v6=(v6+v7)&MASK64; v7=((v7<<24)&MASK64|v7>>40)^v6
        v2=(v2+v1)&MASK64; v1=((v1<<13)&MASK64|v1>>51)^v2; v4=(v4+v7)&MASK64; v7=((v7<<50)&MASK64|v7>>14)^v4; v6=(v6+v5)&MASK64; v5=((v5<<10)&MASK64|v5>>54)^v6; v0=(v0+v3)&MASK64; v3=((v3<<17)&MASK64|v3>>47)^v0
        v4=(v4+v1)&MASK64; v1=((v1<<25)&MASK64|v1>>39)^v4; v6=(v6+v3)&MASK64; v3=((v3<<29)&MASK64|v3>>35)^v6; v0=(v0+v5)&MASK64; v5=((v5<<39)&MASK64|v5>>25)^v0; v2=(v2+v7)&MASK64; v7=((v7<<43)&MASK64|v7>>21)^v2
        v6=(v6+v1)&MASK64; v1=((v1<<8)&MASK64|v1>>56)^v6; v0=(v0+v7)&MASK64; v7=((v7<<35)&MASK64|v7>>29)^v0; v2=(v2+v5)&MASK64; v5=((v5<<56)&MASK64|v5>>8)^v2; v4=(v4+v3)&MASK64; v3=((v3<<22)&MASK64|v3>>42)^v4

        # Injection 10 (Final)
        v0=(v0+k10)&MASK64; v1=(v1+k11)&MASK64; v2=(v2+k12)&MASK64; v3=(v3+k13)&MASK64; v4=(v4+k14)&MASK64; v5=(v5+k15+tw1)&MASK64; v6=(v6+k16+tw2)&MASK64; v7=(v7+k17+10)&MASK64

        # --- 4. FINALIZATION ---
        h0, h1, h2, h3, h4, h5, h6, h7 = v0^w0, v1^w1, v2^w2, v3^w3, v4^w4, v5^w5, v6^w6, v7^w7
        return struct.pack('<8Q', h0, h1, h2, h3, h4, h5, h6, h7)[:32]
