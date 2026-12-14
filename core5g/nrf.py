"""NF Repository Function: registration, heartbeat expiry and discovery, modelled on the
Nnrf_NFManagement and Nnrf_NFDiscovery services (TS 23.502 5.2.7, TS 29.510). In-memory;
profiles are plain dicts with the fields used here (nfInstanceId, nfType, nfStatus,
plmnList, sNssais, nfServices, priority, capacity, load)."""
import random

NF_TYPES = {"AMF", "SMF", "UPF", "AUSF", "UDM", "UDR", "PCF", "NSSF", "NEF", "NRF", "AF"}

class Nrf:
    def __init__(self, heartbeat_s=10, rng=None):
        self.profiles, self.last_seen, self.hb = {}, {}, heartbeat_s
        self.rng = rng or random.Random(0)

    def register(self, profile, now=0.0):                 # NFRegister (PUT)
        if profile["nfType"] not in NF_TYPES:
            raise ValueError("unknown nfType")
        p = dict(profile, nfStatus=profile.get("nfStatus", "REGISTERED"))
        self.profiles[p["nfInstanceId"]] = p
        self.last_seen[p["nfInstanceId"]] = now
        return {"heartBeatTimer": self.hb}

    def heartbeat(self, nf_id, now, load=None):            # NFUpdate (PATCH)
        self.last_seen[nf_id] = now
        if load is not None:
            self.profiles[nf_id]["load"] = load

    def deregister(self, nf_id):                           # NFDeregister (DELETE)
        self.profiles.pop(nf_id, None); self.last_seen.pop(nf_id, None)

    def expire(self, now, grace=1.5):
        """An NF that misses heartbeats is marked SUSPENDED and is no longer discoverable."""
        for i, t in self.last_seen.items():
            if now - t > grace * self.hb:
                self.profiles[i]["nfStatus"] = "SUSPENDED"

    def discover(self, target_nf_type, snssai=None, plmn=None, service=None):
        out = []
        for p in self.profiles.values():
            if p["nfType"] != target_nf_type or p["nfStatus"] != "REGISTERED":
                continue
            if snssai and snssai not in p.get("sNssais", []):
                continue
            if plmn and plmn not in p.get("plmnList", []):
                continue
            if service and service not in [s["serviceName"] for s in p.get("nfServices", [])]:
                continue
            out.append(p)
        return sorted(out, key=lambda p: (p.get("priority", 0), p.get("load", 0)))

    def select(self, candidates):
        """Consumer-side choice among equal-priority NFs: weighted by capacity x (100 - load)."""
        if not candidates:
            return None
        best = min(p.get("priority", 0) for p in candidates)
        pool = [p for p in candidates if p.get("priority", 0) == best]
        w = [p.get("capacity", 100) * (100 - p.get("load", 0)) for p in pool]
        if sum(w) == 0:
            return pool[0]
        return self.rng.choices(pool, weights=w)[0]
