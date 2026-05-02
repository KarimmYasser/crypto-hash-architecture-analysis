import struct
from hash_base import HashFunction

MASK32 = 0xFFFFFFFF

def rol32(a, n):
    return ((a << n) & MASK32) | (a >> (32 - n))

IV = [
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19
]

C_CONST = [
    0x243F6A88, 0x85A308D3, 0x13198A2E, 0x03707344,
    0xA4093822, 0x299F31D0, 0x082EFA98, 0xEC4E6C89,
    0x452821E6, 0x38D01377, 0xBE5466CF, 0x34E90C6C,
    0xC0AC29B7, 0xC97C50DD, 0x3F84D5B5, 0xB5470917
]

SIGMA = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0]
]

class BlakeHash(HashFunction):
    """
    BLAKE-256 implementation.
    Selected as the champion for the Research Hash Competition due to its 
    exceptional structural security and performance balance.
    """
    @property
    def name(self) -> str:
        return "BLAKE-256"

    @property
    def digest_size(self) -> int:
        return 32

    def __init__(self):
        super().__init__()

    def _g(self, v, a, b, c, d, m, k):
        v[a] = (v[a] + v[b] + (m ^ k)) & MASK32
        v[d] = rol32(v[d] ^ v[a], 16)
        v[c] = (v[c] + v[d]) & MASK32
        v[b] = rol32(v[b] ^ v[c], 12)
        v[a] = (v[a] + v[b] + (m ^ k)) & MASK32
        v[d] = rol32(v[d] ^ v[a], 8)
        v[c] = (v[c] + v[d]) & MASK32
        v[b] = rol32(v[b] ^ v[c], 7)

    def _compress(self, data: bytes) -> bytes:
        bit_len = len(data) * 8
        padded = bytearray(data)
        padded.append(0x80)
        while (len(padded) % 64) != 55:
            padded.append(0x00)
        padded.append(0x01)
        padded.extend(struct.pack('>Q', bit_len))
        
        h = list(IV)
        counter = 0
        
        for i in range(0, len(padded), 64):
            block = padded[i:i+64]
            m = list(struct.unpack('>16I', block))
            counter += 512
            t0 = counter & MASK32
            t1 = (counter >> 32) & MASK32
            
            v = [0] * 16
            v[0:8] = h[0:8]
            v[8:12] = [IV[0] ^ 0, IV[1] ^ 0, IV[2] ^ 0, IV[3] ^ 0]
            v[12:16] = [IV[4] ^ t0, IV[5] ^ t0, IV[6] ^ t1, IV[7] ^ t1]
            
            for r in range(14):
                s = SIGMA[r % 10]
                self._g(v, 0, 4, 8, 12, m[s[0]], C_CONST[s[1]])
                self._g(v, 1, 5, 9, 13, m[s[2]], C_CONST[s[3]])
                self._g(v, 2, 6, 10, 14, m[s[4]], C_CONST[s[5]])
                self._g(v, 3, 7, 11, 15, m[s[6]], C_CONST[s[7]])
                self._g(v, 0, 5, 10, 15, m[s[8]], C_CONST[s[9]])
                self._g(v, 1, 6, 11, 12, m[s[10]], C_CONST[s[11]])
                self._g(v, 2, 7, 8, 13, m[s[12]], C_CONST[s[13]])
                self._g(v, 3, 4, 9, 14, m[s[14]], C_CONST[s[15]])
                
            for j in range(8):
                h[j] ^= v[j] ^ v[j+8]
                
        return struct.pack('>8I', *h)
