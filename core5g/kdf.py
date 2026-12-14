"""5G key derivations (3GPP TS 33.501 Annex A) on the generic KDF of TS 33.220 Annex B.2.
KDF(Key, S) = HMAC-SHA-256(Key, S), S = FC || P0 || L0 || P1 || L1 || ..., Li = 2-byte length."""
import hashlib, hmac

def kdf(key: bytes, fc: int, *params: bytes) -> bytes:
    s = bytes([fc])
    for p in params:
        s += p + len(p).to_bytes(2, "big")
    return hmac.new(key, s, hashlib.sha256).digest()

def sn_name(mcc: str, mnc: str) -> bytes:
    """Serving network name, TS 24.501 9.12.1: '5G:mnc<MNC>.mcc<MCC>.3gppnetwork.org', MNC padded to 3 digits."""
    return f"5G:mnc{mnc.zfill(3)}.mcc{mcc}.3gppnetwork.org".encode()

def res_star(ck, ik, snn, rand, res):          # A.4, FC 0x6B, last 128 bits
    return kdf(ck + ik, 0x6B, snn, rand, res)[16:]

def hxres_star(rand, xres_star):                # A.5, last 128 bits of SHA-256
    return hashlib.sha256(rand + xres_star).digest()[16:]

def k_ausf(ck, ik, snn, sqn_xor_ak):            # A.2, FC 0x6A
    return kdf(ck + ik, 0x6A, snn, sqn_xor_ak)

def k_seaf(kausf, snn):                         # A.6, FC 0x6C
    return kdf(kausf, 0x6C, snn)

def k_amf(kseaf, supi: bytes, abba: bytes = b"\x00\x00"):   # A.7, FC 0x6D
    return kdf(kseaf, 0x6D, supi, abba)
