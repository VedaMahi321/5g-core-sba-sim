"""AES-128 block encryption written from FIPS-197 (only the forward cipher is needed by
MILENAGE). Checked against the FIPS-197 Appendix C.1 example vector."""

def _xtime(a):
    a <<= 1
    return (a ^ 0x11B) & 0xFF if a & 0x100 else a

def _gmul(a, b):
    r = 0
    while b:
        if b & 1:
            r ^= a
        a = _xtime(a); b >>= 1
    return r

def _sbox():
    # multiplicative inverse in GF(2^8) followed by the affine transform (FIPS-197 5.1.1)
    inv = [0] * 256
    for x in range(1, 256):
        for y in range(1, 256):
            if _gmul(x, y) == 1:
                inv[x] = y; break
    s = []
    for x in range(256):
        b = inv[x]; v = 0x63
        for i in range(8):
            bit = ((b >> i) ^ (b >> ((i + 4) % 8)) ^ (b >> ((i + 5) % 8)) ^
                   (b >> ((i + 6) % 8)) ^ (b >> ((i + 7) % 8))) & 1
            v ^= bit << i
        s.append(v)
    return s

SBOX = _sbox()

def _expand(key):
    w = [list(key[4 * i:4 * i + 4]) for i in range(4)]
    rcon = 1
    for i in range(4, 44):
        t = list(w[i - 1])
        if i % 4 == 0:
            t = t[1:] + t[:1]
            t = [SBOX[b] for b in t]
            t[0] ^= rcon
            rcon = _xtime(rcon)
        w.append([a ^ b for a, b in zip(w[i - 4], t)])
    return [sum(w[4 * r:4 * r + 4], []) for r in range(11)]

def aes128_encrypt(key: bytes, block: bytes) -> bytes:
    assert len(key) == 16 and len(block) == 16
    rk = _expand(key)
    s = [b ^ k for b, k in zip(block, rk[0])]          # column-major state, as in FIPS-197
    for rnd in range(1, 11):
        s = [SBOX[b] for b in s]                        # SubBytes
        s = [s[(i + 4 * (i % 4)) % 16] for i in range(16)]   # ShiftRows
        if rnd != 10:                                   # MixColumns
            out = []
            for c in range(4):
                a = s[4 * c:4 * c + 4]
                out += [_gmul(a[0], 2) ^ _gmul(a[1], 3) ^ a[2] ^ a[3],
                        a[0] ^ _gmul(a[1], 2) ^ _gmul(a[2], 3) ^ a[3],
                        a[0] ^ a[1] ^ _gmul(a[2], 2) ^ _gmul(a[3], 3),
                        _gmul(a[0], 3) ^ a[1] ^ a[2] ^ _gmul(a[3], 2)]
            s = out
        s = [b ^ k for b, k in zip(s, rk[rnd])]          # AddRoundKey
    return bytes(s)
