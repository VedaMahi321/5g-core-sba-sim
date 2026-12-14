"""5G-AKA message flow between the home network (UDM/ARPF + AUSF), the serving network
(AMF/SEAF) and the UE (USIM), following TS 33.501 clause 6.1.3.2. A simulation of the
procedure logic only: no real transport, no SUCI concealment, SQN handling per TS 33.102 C."""
import os
from .milenage import milenage, opc as make_opc, _x
from . import kdf

AMF_SEP = 0x80  # AMF separation bit set for 5G (TS 33.501 6.1.3.2)

class HomeNetwork:
    """UDM/ARPF holds K, OPc and SQN; AUSF checks RES* and derives KSEAF."""
    def __init__(self, supi, k, op, sqn=0):
        self.supi, self.k, self.opc, self.sqn = supi, k, make_opc(k, op), sqn
        self._pending = {}

    def generate_av(self, snn, rand=None):
        rand = rand or os.urandom(16)
        self.sqn += 32                                   # SEQ step, IND = 0 for simplicity
        sqn = self.sqn.to_bytes(6, "big")
        amf = bytes([AMF_SEP, 0x00])
        o = milenage(self.k, self.opc, rand, sqn, amf)
        autn = _x(sqn, o["AK"]) + amf + o["MAC_A"]
        xres_star = kdf.res_star(o["CK"], o["IK"], snn, rand, o["RES"])
        kausf = kdf.k_ausf(o["CK"], o["IK"], snn, _x(sqn, o["AK"]))
        self._pending[rand] = (xres_star, kausf, snn)
        return {"RAND": rand, "AUTN": autn,
                "HXRES*": kdf.hxres_star(rand, xres_star)}       # SE AV sent to the SEAF

    def confirm(self, rand, res_star):
        xres_star, kausf, snn = self._pending.pop(rand)
        if res_star != xres_star:
            return None
        return kdf.k_seaf(kausf, snn)

    def resync(self, rand, auts):
        """TS 33.102 6.3.5: recover SQN_MS from AUTS (f5* for concealment, f1* for the MAC)."""
        o = milenage(self.k, self.opc, rand, bytes(6), bytes(2))
        sqn_ms = _x(auts[:6], o["AK_S"])
        mac_s = milenage(self.k, self.opc, rand, sqn_ms, bytes(2))["MAC_S"]
        if mac_s != auts[6:]:
            return False
        self.sqn = int.from_bytes(sqn_ms, "big")
        return True

class Usim:
    def __init__(self, supi, k, op, sqn_ms=0):
        self.supi, self.k, self.opc, self.sqn_ms = supi, k, make_opc(k, op), sqn_ms

    def authenticate(self, snn, rand, autn):
        o = milenage(self.k, self.opc, rand, bytes(6), bytes(2))
        sqn = _x(autn[:6], o["AK"])
        amf, mac = autn[6:8], autn[8:]
        o = milenage(self.k, self.opc, rand, sqn, amf)
        if o["MAC_A"] != mac:
            return {"result": "MAC failure"}
        if not amf[0] & AMF_SEP:
            return {"result": "AMF separation bit not set"}
        if int.from_bytes(sqn, "big") <= self.sqn_ms:     # replay / out of sync
            s = self.sqn_ms.to_bytes(6, "big")
            o2 = milenage(self.k, self.opc, rand, s, bytes(2))
            return {"result": "synch failure", "AUTS": _x(s, o2["AK_S"]) + o2["MAC_S"]}
        self.sqn_ms = int.from_bytes(sqn, "big")
        rs = kdf.res_star(o["CK"], o["IK"], snn, rand, o["RES"])
        kausf = kdf.k_ausf(o["CK"], o["IK"], snn, autn[:6])
        return {"result": "ok", "RES*": rs, "KSEAF": kdf.k_seaf(kausf, snn)}

class Seaf:
    """Serving network: compares HRES* with HXRES* before asking the home network."""
    def __init__(self, snn):
        self.snn = snn

    def run(self, home, ue):
        av = home.generate_av(self.snn)
        r = ue.authenticate(self.snn, av["RAND"], av["AUTN"])
        if r["result"] == "synch failure":
            if not home.resync(av["RAND"], r["AUTS"]):
                return {"result": "resync rejected"}
            home._pending.pop(av["RAND"], None)
            return self.run(home, ue)
        if r["result"] != "ok":
            return r
        if kdf.hxres_star(av["RAND"], r["RES*"]) != av["HXRES*"]:
            return {"result": "HRES* mismatch"}
        kseaf = home.confirm(av["RAND"], r["RES*"])
        return {"result": "ok" if kseaf == r["KSEAF"] else "key mismatch", "KSEAF": kseaf}
