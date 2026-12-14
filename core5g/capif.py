"""Common API Framework (CAPIF) core function, modelled on TS 23.222 / TS 29.222:
an API provider's API Exposing Function (AEF) publishes a service API, an API invoker
onboards, discovers published APIs, and asks for authorisation before calling the AEF.
The AEF then checks the invoker's access token. Tokens are HMAC-signed claims, so the
AEF verifies them without calling back the core function. Logic model, not the REST API."""
import base64, hashlib, hmac, json, time, uuid

class CapifCore:
    def __init__(self, secret: bytes):
        self.secret = secret
        self.invokers, self.apis, self.grants, self.log = {}, {}, set(), []

    # --- API provider side (AEF / APF) ---
    def publish(self, aef_id, api_name, version, resources, api_id=None):
        api_id = api_id or str(uuid.uuid4())
        self.apis[api_id] = {"apiId": api_id, "aefId": aef_id, "apiName": api_name,
                             "version": version, "resources": list(resources)}
        return api_id

    def unpublish(self, api_id):
        self.apis.pop(api_id, None)
        self.grants = {g for g in self.grants if g[1] != api_id}

    # --- API invoker side ---
    def onboard(self, invoker_name):
        inv_id = "inv-" + hashlib.sha256(invoker_name.encode()).hexdigest()[:12]
        self.invokers[inv_id] = {"name": invoker_name}
        return inv_id

    def discover(self, inv_id, api_name=None):
        if inv_id not in self.invokers:
            raise PermissionError("not onboarded")
        return [a for a in self.apis.values() if api_name in (None, a["apiName"])]

    def grant(self, inv_id, api_id):                      # operator policy decision
        self.grants.add((inv_id, api_id))

    def authorise(self, inv_id, api_id, ttl_s=300, now=None):
        now = time.time() if now is None else now
        if (inv_id, api_id) not in self.grants:
            raise PermissionError("no grant")
        claims = {"sub": inv_id, "api": api_id, "aef": self.apis[api_id]["aefId"], "exp": now + ttl_s}
        body = base64.urlsafe_b64encode(json.dumps(claims, sort_keys=True).encode())
        sig = base64.urlsafe_b64encode(hmac.new(self.secret, body, hashlib.sha256).digest())
        return (body + b"." + sig).decode()

class Aef:
    """API Exposing Function: serves resources and logs each invocation (TS 23.222 logging)."""
    def __init__(self, aef_id, secret, core: CapifCore):
        self.aef_id, self.secret, self.core = aef_id, secret, core

    def call(self, token, api_id, resource, now=None):
        now = time.time() if now is None else now
        try:
            body, sig = token.encode().split(b".")
        except ValueError:
            return 401, "malformed token"
        good = base64.urlsafe_b64encode(hmac.new(self.secret, body, hashlib.sha256).digest())
        if not hmac.compare_digest(good, sig):
            return 401, "bad signature"
        c = json.loads(base64.urlsafe_b64decode(body))
        if c["exp"] < now:
            return 401, "expired"
        if c["aef"] != self.aef_id or c["api"] != api_id:
            return 403, "token not for this API"
        if api_id not in self.core.apis or resource not in self.core.apis[api_id]["resources"]:
            return 404, "no such resource"
        self.core.log.append({"invoker": c["sub"], "api": api_id, "resource": resource, "t": now})
        return 200, "ok"
