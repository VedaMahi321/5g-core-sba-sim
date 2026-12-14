"""MILENAGE authentication functions f1, f1*, f2, f3, f4, f5, f5* (3GPP TS 35.206),
built on the AES-128 in aes.py. Default constants c1..c5 and r1..r5 from TS 35.206 4.1."""
from .aes import aes128_encrypt as E

def _x(a, b):
    return bytes(i ^ j for i, j in zip(a, b))

def _rot(b, r_bits):
    n = r_bits // 8
    return b[n:] + b[:n]

C = [bytes(16)] + [bytes(15) + bytes([v]) for v in (1, 2, 4, 8)]
R = [64, 0, 32, 64, 96]

def opc(k, op):
    return _x(E(k, op), op)

def milenage(k, opc_, rand, sqn, amf):
    temp = E(k, _x(rand, opc_))
    in1 = sqn + amf + sqn + amf
    out1 = _x(E(k, _x(temp, _rot(_x(in1, opc_), R[0]))), opc_)
    # f1 and f1* use c1 = 0, so the XOR with C[0] is the identity.
    outs = {}
    for i in range(1, 5):
        outs[i + 1] = _x(E(k, _x(_rot(_x(temp, opc_), R[i]), C[i])), opc_)
    return {
        "MAC_A": out1[:8], "MAC_S": out1[8:],
        "RES": outs[2][8:], "AK": outs[2][:6],
        "CK": outs[3], "IK": outs[4], "AK_S": outs[5][:6],
    }
