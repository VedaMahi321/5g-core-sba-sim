# 5g-core-sba-sim

![checks](https://github.com/VedaMahi321/5g-core-sba-sim/actions/workflows/checks.yml/badge.svg) [![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25416823.svg)](https://doi.org/10.5281/zenodo.25416823)

Pieces of the 5G core written from the public 3GPP specifications, in plain Python with
no crypto libraries, and checked against the published test vectors where they exist.
This is a model of the procedure logic, not a deployable core: there is no HTTP/2 transport,
no NAS encoding and no SUCI concealment.

| Module | What it models | Specification | How it is checked |
|---|---|---|---|
| `core5g/aes.py` | AES-128 forward cipher | FIPS-197 | Appendix C.1 vector |
| `core5g/milenage.py` | f1, f1\*, f2, f3, f4, f5, f5\*, OPc | TS 35.206 | TS 35.207 test set 1 (all outputs) |
| `core5g/kdf.py` | KDF, serving network name, RES\*, HXRES\*, K_AUSF, K_SEAF, K_AMF | TS 33.220 B.2, TS 33.501 Annex A, TS 24.501 9.12.1 | input string rebuilt by hand; end-to-end key agreement |
| `core5g/aka.py` | 5G-AKA between UDM/ARPF + AUSF, AMF/SEAF and the USIM, with SQN resync (AUTS) | TS 33.501 6.1.3.2, TS 33.102 6.3.5 | success, MAC failure, replay then resync, serving-network binding |
| `core5g/nrf.py` | NF register, heartbeat, suspend on missed heartbeat, discovery by type / S-NSSAI / PLMN / service, weighted selection | TS 23.502 5.2.7, TS 29.510 | filter cases; selection shares vs capacity x (100 - load) within 1 % |
| `core5g/capif.py` | CAPIF: AEF publishes a service API, invoker onboards, discovers, is authorised, calls the AEF with a signed token; invocations logged | TS 23.222, TS 29.222 | valid call, missing grant, expired / tampered token, unknown resource, not onboarded |
| `core5g/nef.py` | NEF as a CAPIF AEF: AF authorisation, External-Id to SUPI translation (SUPI never returned), monitoring-event subscriptions ending on report count or expiry, per-AF quota, location masked to TA or cell by operator policy | TS 23.501 6.2.5, TS 23.502 4.15, TS 29.122 MonitoringEvent (used by TS 29.522) | token/policy/identifier refusals, SUPI absent from notifications, masking, report count, expiry, quota, event routing |

## Run

```
pip install pytest
pytest -q
```

## Notes

- Test set 1 of TS 35.207 fixes every MILENAGE output, so the AES and MILENAGE code is checked
  bit for bit. TS 33.501 gives no test vectors for RES\* or the key chain; those are checked by
  building the KDF input string independently and by both ends of 5G-AKA deriving the same K_SEAF.
- The CAPIF token is a simple HMAC-signed claim set chosen for clarity; real deployments use
  OAuth 2.0 access tokens (TS 33.122).
- The NEF covers monitoring events only (three types); AF traffic influence and QoS requests
  (TS 29.522 AsSessionWithQoS, TrafficInfluence) are not modelled.
- SEQ advances in steps of 32 with IND = 0; the full SQN array scheme of TS 33.102 Annex C is not modelled.

MIT licence.
