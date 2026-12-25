"""Compare native and externally granted administration using disposable Core and Keycloak."""
import base64
import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import sys

from cryptography import x509
from cryptography.hazmat.primitives import serialization

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1] / "access/acceptance"))
import run  # noqa: E402


def exercise(portal, ca, env, origin, admin, broker):
    issuer, secret, password, kc_admin = broker
    public = x509.load_pem_x509_certificate(ca.read_bytes()).public_key()
    spki = public.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    pin = base64.b64encode(hashlib.sha256(spki).digest()).decode("ascii")
    child = dict(env)
    for name in ("CHROMIUM_PATH", "NODE_PATH", "FONTCONFIG_PATH", "FONTCONFIG_FILE"):
        if name in os.environ:
            child[name] = os.environ[name]

    def verify(role):
        # Each role starts with a fresh browser, including after IdP group removal.
        # Pass only the current revision so the post-revocation write has a
        # valid precondition. The browser must get 403 rather than a conflict.
        run.session.cookies.clear()
        revision = run.call(run.session, "GET", origin + "/api/cp/v1/features",
                            auth=("admin", admin)).json()["revision"]
        run.session.cookies.clear()
        settings = dict(origin=origin, issuer=issuer, portal=str(portal), role=role, pin=pin, revision=revision,
                        password=admin if role == "native" else password)
        with subprocess.Popen(["node", HERE / "admin-roles.mjs"], env=child, text=True,
                              stdin=subprocess.PIPE, start_new_session=True) as browser:
            try:
                browser.communicate(input=json.dumps(settings), timeout=90)
            except subprocess.TimeoutExpired:
                os.killpg(browser.pid, signal.SIGKILL)
                raise
            run.check(browser.returncode == 0, "Portal role check failed for " + role)
        preference = run.call(run.session, "GET", origin + "/api/cp/v1/portal").json()["branding"]
        run.check(preference is (role == "native"), "unexpected persisted preference")

    verify("native")
    # Explicitly grant a temporary admin role only on this new, loopback-only
    # instance. The normal access reconciler intentionally forbids admin groups.
    policy = dict(harbor=origin, issuer=issuer, client_id="harbor")
    api = run.reconcile.Harbor(policy, dict(policy, username="admin", password=admin), ca)
    settings = dict(run.reconcile.oidc(policy), oidc_client_secret=secret, oidc_admin_group="harbor-acme-read")
    api.request("PUT", "/configurations", settings)
    verify("external")
    run.change_groups(issuer, kc_admin)
    verify("ordinary")


def main():
    args = run.arguments("keycloak", "portal")
    with run.fixture() as (work, env, ca, key):
        options = dict(HARBOR_FEATURE_MANAGEMENT="true", HARBOR_SECURITY_REPORTS="true",
                       HARBOR_PORTAL_DEFAULTS=json.dumps({"bookmarks": True, "workloadIdentity": True}))
        index = (args.portal / "index.html").read_bytes()
        with run.services(work, args, env, ca, key, core_overrides=options, portal_index=index) as harbor:
            with run.keycloak(work, args, env, ca, key, harbor[0], distinct_site=True) as broker:
                exercise(args.portal, ca, env, *harbor[:2], broker)


if __name__ == "__main__":
    try:
        main()
    except RuntimeError as error:
        sys.exit(f"Portal roles stopped. {error}")
    except Exception as error:
        sys.exit(f"Portal roles stopped ({type(error).__name__}). Check local prerequisites.")
