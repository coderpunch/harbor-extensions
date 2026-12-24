"""Run packaged Portal JavaScript against a disposable, real Harbor Core."""
import base64
import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import sys

import requests
from cryptography import x509
from cryptography.hazmat.primitives import serialization

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1] / "access/acceptance"))
import run as harness  # noqa: E402


def exercise(env, ca, portal, origin, admin):
    ordinary = ("viewer", harness.random_value() + "1Zz!")
    auth = ("admin", admin)
    # Use a fresh Basic client, independent of any readiness check cookies.
    with requests.Session() as client:
        client.trust_env = False
        client.verify = str(ca)
        harness.call(client, "POST", origin + "/api/v2.0/users", 201, auth=auth,
                     headers={"Origin": origin, "Sec-Fetch-Site": "same-origin"}, json={
                         "username": ordinary[0], "password": ordinary[1],
                         "email": "viewer@example.test", "realname": "Test Viewer"
                     })
    # Trust only the fixture's TLS key. Do not pass credentials in argv or env.
    public = x509.load_pem_x509_certificate(ca.read_bytes()).public_key()
    spki = public.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    settings = dict(origin=origin, admin=auth, ordinary=ordinary, portal=str(portal),
                    pin=base64.b64encode(hashlib.sha256(spki).digest()).decode("ascii"))
    child = dict(env)
    for name in ("CHROMIUM_PATH", "NODE_PATH", "FONTCONFIG_PATH", "FONTCONFIG_FILE"):
        if name in os.environ:
            child[name] = os.environ[name]
    with subprocess.Popen(["node", HERE / "session.mjs"], env=child, text=True,
                          stdin=subprocess.PIPE, start_new_session=True) as browser:
        try:
            browser.communicate(input=json.dumps(settings), timeout=150)
        except subprocess.TimeoutExpired:
            os.killpg(browser.pid, signal.SIGKILL)
            raise
        harness.check(browser.returncode == 0, "Portal session checks failed")
    # A new request must see the saved setting outside the browser.
    state = harness.call(harness.session, "GET", origin + "/api/cp/v1/features", auth=auth).json()
    harness.check(any(f["key"] == "branding" and f["enabled"] is True for f in state["features"]),
                  "saved preference missing in Core")
    print("PASS: Core independently confirmed the saved preference")


def main():
    args = harness.arguments("portal")
    options = {"HARBOR_FEATURE_MANAGEMENT": "true",
               "HARBOR_PORTAL_DEFAULTS": json.dumps({"branding": False, "bookmarks": True})}
    with harness.fixture() as (work, env, ca, key):
        with harness.services(work, args, env, ca, key, core_overrides=options) as harbor:
            exercise(env, ca, args.portal, *harbor[:2])


if __name__ == "__main__":
    try:
        main()
    except RuntimeError as error:
        sys.exit(f"Portal stopped. {error}")
    except Exception as error:
        sys.exit(f"Portal stopped ({type(error).__name__}). Check local prerequisites.")
