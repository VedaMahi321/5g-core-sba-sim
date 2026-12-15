"""Network Exposure Function (NEF), modelled on TS 23.501 6.2.5, TS 23.502 4.15
and the MonitoringEvent API of TS 29.122 (reused by the NEF northbound interface,
TS 29.522). Logic model, not the REST API.

What it shows:
  * the NEF acts as a CAPIF API Exposing Function: an AF must present a CAPIF
    access token for the NEF's API before anything else happens;
  * external identifiers (GPSI / External-Id "user@domain", TS 23.003 19.7.2)
    are translated to the SUPI inside the core and never returned to the AF;
  * a monitoring subscription is relayed to the core as an event subscription
    and ends after maximumNumberOfReports or monitorExpireTime;
  * reports are masked to the level the operator allows for that AF
    (e.g. tracking area instead of cell), as TS 23.501 6.2.5 permits.
"""
import itertools

MONITORING_TYPES = {"LOSS_OF_CONNECTIVITY", "UE_REACHABILITY", "LOCATION_REPORTING"}
LOCATION_LEVELS = ["CELL", "TA"]          # finest -> coarsest

class Nef:
    def __init__(self, aef, api_id, udm_ids, policy):
        """aef: capif.Aef for this NEF; api_id: the NEF API published in CAPIF;
        udm_ids: {external_id: supi} as held by the UDM;
        policy: {af_id: {"types": set, "location_level": "CELL"|"TA", "max_subs": int}}"""
        self.aef, self.api_id, self.udm_ids, self.policy = aef, api_id, udm_ids, policy
        self.subs, self.outbox = {}, []
        self._ids = itertools.count(1)

    # --- northbound: AF -> NEF ------------------------------------------------
    def subscribe(self, token, af_id, external_id, mtype, max_reports=None,
                  expire_time=None, now=0.0):
        status, why = self.aef.call(token, self.api_id, "monitoring-event-subscriptions", now=now)
        if status != 200:
            return status, why
        pol = self.policy.get(af_id)
        if pol is None or mtype not in pol["types"]:
            return 403, "AF not authorised for this monitoring type"
        if mtype not in MONITORING_TYPES:
            return 400, "unknown monitoring type"
        if external_id not in self.udm_ids:
            return 404, "unknown external identifier"
        if sum(1 for s in self.subs.values() if s["af"] == af_id) >= pol["max_subs"]:
            return 429, "subscription quota reached"
        if max_reports is None and expire_time is None:
            return 400, "need maximumNumberOfReports or monitorExpireTime"
        sid = f"sub-{next(self._ids)}"
        self.subs[sid] = {"af": af_id, "ext": external_id, "supi": self.udm_ids[external_id],
                          "type": mtype, "left": max_reports, "exp": expire_time}
        return 201, sid

    def unsubscribe(self, sid):
        return (204, "deleted") if self.subs.pop(sid, None) else (404, "no such subscription")

    # --- southbound: core event -> NEF -> AF -----------------------------------
    def on_core_event(self, supi, mtype, data, now=0.0):
        """An AMF/UDM event about a SUPI. Returns the number of AF notifications sent."""
        sent = 0
        for sid, s in list(self.subs.items()):
            if s["exp"] is not None and now >= s["exp"]:
                del self.subs[sid]
                continue
            if s["supi"] != supi or s["type"] != mtype:
                continue
            self.outbox.append({"af": s["af"], "subscription": sid, "externalId": s["ext"],
                                "monitoringType": mtype,
                                "report": self._mask(s["af"], mtype, data), "t": now})
            sent += 1
            if s["left"] is not None:
                s["left"] -= 1
                if s["left"] <= 0:
                    del self.subs[sid]
        return sent

    def _mask(self, af_id, mtype, data):
        if mtype != "LOCATION_REPORTING":
            return dict(data)
        level = self.policy[af_id]["location_level"]
        out = {"tai": data["tai"]}
        if LOCATION_LEVELS.index(level) == 0:
            out["ncgi"] = data["ncgi"]
        return out
