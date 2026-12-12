#!/usr/bin/env python3
"""Deploy AccessProof Worker via Cloudflare API (stored credential surrogate).
Plain vars go in as plain_text bindings (raw API ignores top-level vars).
Secrets are set separately, never printed."""
import json, sys, urllib.request, uuid
sys.path.insert(0, "/opt/muse/skills/custom-connector-setup/bin")
from dynamic_credentials import add_surrogate_to_request, read_json_response

ACCOUNT = "42841f3da979218e01656d276715d630"
WORKER = "accessproof"
SRC = "/home/hatch/workspace/accessproof-woo/worker/src/index.js"
STATE = json.load(open("/home/hatch/workspace/accessproof-woo/STATE.json"))

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a):
        raise RuntimeError("redirect refused")

def call(method, url, body, ctype):
    req = urllib.request.Request(url, data=body, method=method)
    req.add_header("Content-Type", ctype)
    add_surrogate_to_request(req, "custom.cloudflare", allowed_hosts=["api.cloudflare.com"])
    with urllib.request.build_opener(NoRedirect()).open(req, timeout=60) as r:
        return read_json_response(r)

metadata = {
    "main_module": "index.js",
    "compatibility_date": "2026-12-01",
    "bindings": [
        {"type": "plain_text", "name": "POLAR_ORGANIZATION_ID",
         "text": "519cee5f-791a-4186-88a7-e9e62c417316"},
        {"type": "plain_text", "name": "POLAR_BENEFIT_TIERS",
         "text": json.dumps({STATE["benefit_store"]: "store",
                             STATE["benefit_agency"]: "agency"})},
    ],
}
script = open(SRC, "rb").read()
boundary = uuid.uuid4().hex
body = b"".join([
    b"--" + boundary.encode() + b"\r\nContent-Disposition: form-data; name=\"metadata\"\r\nContent-Type: application/json\r\n\r\n" + json.dumps(metadata).encode() + b"\r\n",
    b"--" + boundary.encode() + b"\r\nContent-Disposition: form-data; name=\"index.js\"; filename=\"index.js\"\r\nContent-Type: application/javascript+module\r\n\r\n" + script + b"\r\n",
    b"--" + boundary.encode() + b"--\r\n",
])
url = f"https://api.cloudflare.com/client/v4/accounts/{ACCOUNT}/workers/scripts/{WORKER}"
res = call("PUT", url, body, f"multipart/form-data; boundary={boundary}")
print("upload success:", res.get("success"), "id:", (res.get("result") or {}).get("id"))
if not res.get("success"):
    print(json.dumps(res.get("errors"))); sys.exit(1)

sub = call("POST", url + "/subdomain", json.dumps({"enabled": True}).encode(), "application/json")
print("subdomain enabled:", (sub.get("result") or {}).get("enabled"))
print("LIVE: https://accessproof.yazduniaca.workers.dev")
