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
sys.path.insert(0, str(HERE.parent / "registry"))
sys.path.insert(0, str(HERE.parent / "tenancy"))
from fixture import registry, push, run as harness  # noqa: E402
from proxy_fixture import scheduler  # noqa: E402


def created_id(response):
    return int(response.headers["Location"].rsplit("/", 1)[-1])


def exercise(env, ca, portal, origin, admin):
    ordinary = ("viewer", harness.random_value() + "1Zz!")
    auth = ("admin", admin)
    # Use a fresh Basic client, independent of any readiness check cookies.
    with requests.Session() as client:
        client.trust_env = False
        client.verify = str(ca)
        def create(path, data, status=201):
            client.cookies.clear()
            return harness.call(client, "POST", origin + path, status, auth=auth, json=data,
                                headers={"Origin": origin, "Sec-Fetch-Site": "same-origin"})

        user = create("/api/v2.0/users", {"username": ordinary[0], "password": ordinary[1],
                      "email": "viewer@example.test", "realname": "Test Viewer"})
        project = create("/api/v2.0/projects", {"project_name": "demo", "storage_limit": 1 << 30,
                                                "metadata": {"public": "false"}})
        endpoint = create("/api/v2.0/registries", {"name": "local", "type": "docker-registry",
                                                  "url": origin, "insecure": False})
        cache = create("/api/v2.0/projects", {"project_name": "cache", "storage_limit": 1 << 30,
                                              "registry_id": created_id(endpoint), "metadata": {"public": "false"}})
        group = create("/api/v2.0/usergroups", {"group_name": "north-reviewers", "group_type": 3})
        create("/api/cp/v1/organizations", {"action": "save", "organization": {
            "name": "north", "revision": "0", "budget_gib": 3,
            "policy": {"require_cosign": True},
            "projects": [{"name": "demo", "project_id": created_id(project),
                          "quota_gib": 1}],
            "members": [{"username": ordinary[0], "user_id": created_id(user),
                         "role": "admin"}],
        }}, 200)
    push(origin, admin, repo="demo/app")
    # Trust only the fixture's TLS key. Do not pass credentials in argv or env.
    public = x509.load_pem_x509_certificate(ca.read_bytes()).public_key()
    spki = public.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    settings = dict(origin=origin, admin=auth, ordinary=ordinary, portal=str(portal),
                    groupID=created_id(group), registryID=created_id(endpoint), cacheID=created_id(cache),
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
    options = {"HARBOR_FEATURE_MANAGEMENT": "true", "HARBOR_ORGANIZATIONS": "true",
               "HARBOR_SECURITY_REPORTS": "true", "QUOTA_UPDATE_PROVIDER": "db",
               "HARBOR_PORTAL_DEFAULTS": json.dumps({"branding": False, "bookmarks": True})}
    with harness.fixture() as (work, env, ca, key), scheduler() as jobs:
        with registry(work, args, env, ca, key, JOBSERVICE_URL=jobs,
                      PERMITTED_REGISTRY_TYPES_FOR_PROXY_CACHE="docker-registry", **options) as harbor:
            exercise(env, ca, args.portal, *harbor[:2])


if __name__ == "__main__":
    try:
        main()
    except RuntimeError as error:
        sys.exit(f"Portal stopped. {error}")
    except Exception as error:
        sys.exit(f"Portal stopped ({type(error).__name__}). Check local prerequisites.")
