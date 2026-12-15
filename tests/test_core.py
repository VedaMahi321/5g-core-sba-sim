import collections, random
import pytest
from core5g.aes import aes128_encrypt
from core5g.milenage import milenage, opc
from core5g import kdf
from core5g.aka import HomeNetwork, Usim, Seaf
from core5g.nrf import Nrf
from core5g.capif import CapifCore, Aef

h = bytes.fromhex
K = h("465b5ce8b199b49faa5f0a2ee238a6bc"); OP = h("cdc202d5123e20f62b6d676ac72cb318")
SNN = kdf.sn_name("001", "01")

def test_aes_fips197_c1():
    assert aes128_encrypt(bytes(range(16)), h("00112233445566778899aabbccddeeff")).hex() == \
        "69c4e0d86a7b0430d8cdb78070b4c55a"

def test_milenage_ts35207_test_set_1():
    o = opc(K, OP)
    assert o.hex() == "cd63cb71954a9f4e48a5994e37a02baf"
    r = milenage(K, o, h("23553cbe9637a89d218ae64dae47bf35"), h("ff9bb4d0b607"), h("b9b9"))
    assert r["MAC_A"].hex() == "4a9ffac354dfafb3"
    assert r["MAC_S"].hex() == "01cfaf9ec4e871e9"
    assert r["RES"].hex() == "a54211d5e3ba50bf"
    assert r["CK"].hex() == "b40ba9a3c58b2a05bbf0d987b21bf8cb"
    assert r["IK"].hex() == "f769bcd751044604127672711c6d3441"
    assert r["AK"].hex() == "aa689c648370"
    assert r["AK_S"].hex() == "451e8beca43b"

def test_kdf_input_string_layout():
    # TS 33.220 B.2: S = FC || P0 || L0 || P1 || L1, rebuilt by hand
    import hmac, hashlib
    s = b"\x6a" + SNN + len(SNN).to_bytes(2, "big") + b"\x01" * 6 + b"\x00\x06"
    assert kdf.kdf(b"k" * 32, 0x6A, SNN, b"\x01" * 6) == hmac.new(b"k" * 32, s, hashlib.sha256).digest()
    assert SNN == b"5G:mnc001.mcc001.3gppnetwork.org"

def test_5g_aka_success_and_keys_agree():
    r = Seaf(SNN).run(HomeNetwork("imsi-001010000000001", K, OP, 1000), Usim("u", K, OP, 0))
    assert r["result"] == "ok" and len(r["KSEAF"]) == 32

def test_wrong_key_is_mac_failure():
    r = Seaf(SNN).run(HomeNetwork("x", K, bytes(16), 5), Usim("u", K, OP))
    assert r["result"] == "MAC failure"

def test_replay_triggers_resync_then_succeeds():
    hn, ue = HomeNetwork("x", K, OP, 10), Usim("u", K, OP, 5000)
    assert Seaf(SNN).run(hn, ue)["result"] == "ok"
    assert hn.sqn == 5032

def test_kseaf_bound_to_serving_network():
    hn = HomeNetwork("x", K, OP, 100)
    av = hn.generate_av(SNN)
    other = kdf.sn_name("404", "45")
    r = Usim("u", K, OP).authenticate(other, av["RAND"], av["AUTN"])
    assert kdf.hxres_star(av["RAND"], r["RES*"]) != av["HXRES*"]

def test_nrf_discovery_filters_and_expiry():
    n = Nrf(heartbeat_s=10)
    n.register({"nfInstanceId": "a", "nfType": "SMF", "sNssais": ["1-000001"], "plmnList": ["00101"],
                "nfServices": [{"serviceName": "nsmf-pdusession"}]}, now=0)
    n.register({"nfInstanceId": "b", "nfType": "SMF", "sNssais": ["2-000002"], "plmnList": ["00101"]}, now=0)
    assert [p["nfInstanceId"] for p in n.discover("SMF", snssai="1-000001")] == ["a"]
    assert n.discover("SMF", service="nsmf-pdusession")[0]["nfInstanceId"] == "a"
    n.heartbeat("a", now=12); n.expire(now=20)
    assert [p["nfInstanceId"] for p in n.discover("SMF")] == ["a"]
    with pytest.raises(ValueError):
        n.register({"nfInstanceId": "z", "nfType": "XYZ"})

def test_nrf_weighted_selection():
    n = Nrf(rng=random.Random(1))
    for i, load in enumerate([10, 50, 90]):
        n.register({"nfInstanceId": f"s{i}", "nfType": "SMF", "priority": 1, "capacity": 100, "load": load})
    c = collections.Counter(n.select(n.discover("SMF"))["nfInstanceId"] for _ in range(30000))
    for k, w in zip(["s0", "s1", "s2"], [90, 50, 10]):
        assert abs(c[k] / 30000 - w / 150) < 0.01

def test_capif_publish_discover_authorise_invoke():
    sec = b"shared-secret"
    core = CapifCore(sec); aef = Aef("aef-1", sec, core)
    api = core.publish("aef-1", "location", "v1", ["/ue-location"])
    inv = core.onboard("app-A")
    assert core.discover(inv, "location")[0]["apiId"] == api
    with pytest.raises(PermissionError):
        core.authorise(inv, api)
    core.grant(inv, api)
    tok = core.authorise(inv, api, ttl_s=60, now=0)
    assert aef.call(tok, api, "/ue-location", now=10) == (200, "ok")
    assert aef.call(tok, api, "/other", now=10)[0] == 404
    assert aef.call(tok, api, "/ue-location", now=100)[0] == 401
    assert aef.call(tok[:-4] + "AAAA", api, "/ue-location", now=10)[0] == 401
    assert len(core.log) == 1
    with pytest.raises(PermissionError):
        core.discover("inv-unknown")

# --- NEF -------------------------------------------------------------------
from core5g.nef import Nef

def _nef(policy=None):
    core = CapifCore(b"s" * 32)
    api = core.publish("nef-1", "monitoring-event", "v1", ["monitoring-event-subscriptions"])
    nef = Nef(Aef("nef-1", b"s" * 32, core), api,
              {"alice@af.example": "imsi-001010000000001", "bob@af.example": "imsi-001010000000002"},
              policy or {"af-A": {"types": {"LOCATION_REPORTING", "UE_REACHABILITY"},
                                  "location_level": "TA", "max_subs": 2}})
    inv = core.onboard("af-A")
    core.grant(inv, api)
    return nef, core.authorise(inv, api, now=0), core, api

LOC = {"tai": "00101-000001", "ncgi": "00101-000000001"}

def test_nef_needs_capif_token_and_policy():
    nef, tok, core, api = _nef()
    assert nef.subscribe("x.y", "af-A", "alice@af.example", "UE_REACHABILITY", 1)[0] == 401
    assert nef.subscribe(tok, "af-A", "alice@af.example", "LOSS_OF_CONNECTIVITY", 1)[0] == 403
    assert nef.subscribe(tok, "af-B", "alice@af.example", "UE_REACHABILITY", 1)[0] == 403
    assert nef.subscribe(tok, "af-A", "eve@af.example", "UE_REACHABILITY", 1)[0] == 404
    assert nef.subscribe(tok, "af-A", "alice@af.example", "UE_REACHABILITY")[0] == 400
    assert nef.subscribe(tok, "af-A", "alice@af.example", "UE_REACHABILITY", 1, now=10_000)[0] == 401

def test_nef_hides_supi_and_masks_location():
    nef, tok, *_ = _nef()
    code, sid = nef.subscribe(tok, "af-A", "alice@af.example", "LOCATION_REPORTING", 5)
    assert code == 201
    assert nef.on_core_event("imsi-001010000000001", "LOCATION_REPORTING", LOC) == 1
    n = nef.outbox[-1]
    assert n["externalId"] == "alice@af.example" and "imsi" not in repr(n)
    assert n["report"] == {"tai": LOC["tai"]}          # TA level only, cell removed
    pol = {"af-A": {"types": {"LOCATION_REPORTING"}, "location_level": "CELL", "max_subs": 1}}
    nef2, tok2, *_ = _nef(pol)
    nef2.subscribe(tok2, "af-A", "alice@af.example", "LOCATION_REPORTING", 1)
    nef2.on_core_event("imsi-001010000000001", "LOCATION_REPORTING", LOC)
    assert nef2.outbox[-1]["report"] == LOC

def test_nef_report_count_expiry_quota_and_routing():
    nef, tok, *_ = _nef()
    _, s1 = nef.subscribe(tok, "af-A", "alice@af.example", "UE_REACHABILITY", max_reports=2)
    _, s2 = nef.subscribe(tok, "af-A", "bob@af.example", "UE_REACHABILITY", expire_time=100)
    assert nef.subscribe(tok, "af-A", "bob@af.example", "LOCATION_REPORTING", 1)[0] == 429
    alice, bob = "imsi-001010000000001", "imsi-001010000000002"
    assert [nef.on_core_event(alice, "UE_REACHABILITY", {"reachable": True}) for _ in range(3)] == [1, 1, 0]
    assert s1 not in nef.subs                           # ended after 2 reports
    assert nef.on_core_event(bob, "LOCATION_REPORTING", LOC) == 0   # wrong type
    assert nef.on_core_event(bob, "UE_REACHABILITY", {}, now=50) == 1
    assert nef.on_core_event(bob, "UE_REACHABILITY", {}, now=100) == 0
    assert s2 not in nef.subs                           # expired
    assert nef.unsubscribe(s2) == (404, "no such subscription")
