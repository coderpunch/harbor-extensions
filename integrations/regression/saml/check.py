"""Exercise a direct Harbor SAML login using a disposable Keycloak SAML IdP."""
import base64
import hashlib
from html.parser import HTMLParser
import json
import os
from pathlib import Path
import signal
import ssl
import subprocess
import sys
from urllib.parse import parse_qs, urlsplit
from xml.etree import ElementTree as ET
import zlib

from cryptography import x509
from cryptography.hazmat.primitives import serialization
import requests

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "access/acceptance"))
import run  # noqa: E402

READ = "harbor-acme-read"
WRITE = "harbor-acme-write"
PERSISTENT = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent"
SP_PATH = "/c/saml/metadata"
ACS_PATH = "/c/saml/acs"
CURRENT = "/api/v2.0/users/current"


class AssertionForm(HTMLParser):
    def __init__(self, html):
        super().__init__()
        self.action = None
        self.fields = {}
        self.feed(html)

    def handle_starttag(self, tag, attrs):
        attributes = dict(attrs)
        if tag == "form":
            run.check(not self.action and attributes.get("method", "").lower() == "post",
                      "expected one POST binding form")
            self.action = attributes["action"]
        if tag == "input" and attributes.get("type") == "hidden" and attributes.get("name"):
            self.fields[attributes["name"]] = attributes["value"]


def certificate(issuer):
    xml = ET.fromstring(run.call(run.session, "GET", issuer + "/protocol/saml/descriptor").content)
    run.check(xml.attrib["entityID"] == issuer, "unexpected SAML IdP")
    cert = xml.find(".//{*}KeyDescriptor[@use='signing']//{*}X509Certificate")
    run.check(cert is not None and cert.text, "missing IdP signing certificate")
    return ssl.DER_cert_to_PEM_cert(base64.b64decode("".join(cert.text.split()), validate=True))


def register(issuer, admin_password, origin):
    host = issuer.removesuffix("/realms/harbor")
    token = run.call(run.session, "POST", host + "/realms/master/protocol/openid-connect/token", data={
        "username": "trial-admin", "password": admin_password,
        "client_id": "admin-cli", "grant_type": "password"}).json()["access_token"]
    acs = origin + ACS_PATH
    client = {
        "clientId": origin + SP_PATH,
        "protocol": "saml",
        "enabled": True,
        "redirectUris": [acs],
        "adminUrl": acs,
        "attributes": {
            "saml.authnstatement": "true",
            "saml.signature.algorithm": "RSA_SHA256",
            "saml.server.signature": "true",
            "saml.assertion.signature": "true",
            "saml.client.signature": "false",
            "saml.force.post.binding": "true",
            "saml_name_id_format": "persistent",
            "saml_force_name_id_format": "true",
            "saml_assertion_consumer_url_post": acs,
        },
        "protocolMappers": [{
            "name": "Harbor groups",
            "protocol": "saml",
            "protocolMapper": "saml-group-membership-mapper",
            "config": {
                "attribute.name": "groups", "attribute.nameformat": "Basic",
                "single": "true", "full.path": "false",
            },
        }],
    }
    run.call(run.session, "POST", host + "/admin/realms/harbor/clients", 201,
             json=client, headers={"Authorization": "Bearer " + token})


def provision(origin, admin):
    def create(resource, body):
        run.session.cookies.clear()
        result = run.call(run.session, "POST", origin + "/api/v2.0/" + resource, 201, json=body,
                          auth=("admin", admin), headers={"Origin": origin, "Sec-Fetch-Site": "same-origin"})
        return int(result.headers["Location"].rsplit("/", 1)[1])

    uid = create("users", dict(username="localreader", email="local@example.test",
                               realname="Local Reader", password=run.random_value() + "Ab1!"))
    gid = create("usergroups", dict(group_name="saml-readers", group_type=2))
    create("projects", dict(project_name="private", metadata={"public": "false"}))
    create("projects", dict(project_name="other", metadata={"public": "false"}))
    create("projects/private/members", dict(role_id=3, member_group={"id": gid}))
    run.session.cookies.clear()
    return uid, gid


def browser():
    client = requests.Session()
    client.trust_env = False
    client.verify = run.session.verify
    return client


def issue(start, origin, issuer, password, expected_group):
    # Isolate IdP cookies from Core even though both have the same loopback host.
    run.check(start.startswith(issuer + "/protocol/saml?"), "expected direct SAML redirect")
    params = parse_qs(urlsplit(start).query)
    authn = ET.fromstring(zlib.decompress(base64.b64decode(params["SAMLRequest"][0]), -15))
    run.check(authn.find("{*}Issuer").text == origin + SP_PATH and
              authn.attrib["AssertionConsumerServiceURL"] == origin + ACS_PATH,
              "incorrect SP identity or callback")
    with browser() as identity:
        login = run.LoginForm()
        login.feed(run.call(identity, "GET", start).text)
        run.check(login.action and login.action.startswith(issuer + "/login-actions/"),
                  "unexpected credentials form")
        response = run.call(identity, "POST", login.action, data={
            "username": "trialreader", "password": password, "credentialId": ""})
    form = AssertionForm(response.text)
    run.check(form.action == origin + ACS_PATH and form.fields["RelayState"] == params["RelayState"][0],
              "IdP sent a different relay or destination")
    xml = ET.fromstring(base64.b64decode(form.fields["SAMLResponse"]))
    assertion = xml.find("{*}Assertion")
    run.check(xml.attrib["InResponseTo"] == authn.attrib["ID"] and
              xml.find("{*}Signature") is not None and assertion is not None and
              assertion.find("{*}Signature") is not None and assertion.find("{*}Issuer").text == issuer and
              assertion.find(".//{*}Audience").text == origin + SP_PATH, "unexpected SAML statement")
    subject = assertion.find("{*}Subject/{*}NameID")
    run.check(subject.attrib["Format"] == PERSISTENT and subject.text, "missing persistent subject")
    groups = assertion.findall(".//{*}Attribute[@Name='groups']/{*}AttributeValue")
    run.check([g.text for g in groups] == [expected_group], "unexpected SAML group values")
    return form.fields, subject.text


def save(path, policy):
    run.local_file(path.with_suffix(".next"), json.dumps(policy)).replace(path)


def click_through(portal, ca, env, origin, issuer, password):
    public = x509.load_pem_x509_certificate(ca.read_bytes()).public_key()
    spki = public.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    settings = dict(origin=origin, issuer=issuer, password=password, portal=str(portal),
                    pin=base64.b64encode(hashlib.sha256(spki).digest()).decode("ascii"))
    child = dict(env)
    for name in ("CHROMIUM_PATH", "NODE_PATH", "FONTCONFIG_PATH", "FONTCONFIG_FILE"):
        if name in os.environ:
            child[name] = os.environ[name]
    with subprocess.Popen(["node", Path(__file__).with_name("login.mjs")], env=child, text=True,
                          stdin=subprocess.PIPE, start_new_session=True) as proc:
        try:
            proc.communicate(input=json.dumps(settings), timeout=120)
        except subprocess.TimeoutExpired:
            os.killpg(proc.pid, signal.SIGKILL)
            raise
        run.check(proc.returncode == 0, "SAML browser login or logout failed")


def exercise(origin, admin, issuer, password, idp_admin, path, policy, portal, ca, env):
    uid, gid = provision(origin, admin)
    register(issuer, idp_admin, origin)
    run.check(run.call(run.session, "GET", origin + "/c/saml/status").json()["enabled"],
              "native SAML unavailable")
    metadata = ET.fromstring(run.call(run.session, "GET", origin + SP_PATH).content)
    endpoints = metadata.findall(".//{*}AssertionConsumerService")
    run.check(metadata.attrib["entityID"] == origin + SP_PATH and any(
        e.attrib["Location"] == origin + ACS_PATH and e.attrib["Binding"].endswith(":HTTP-POST")
        for e in endpoints), "wrong SAML metadata")
    print("PASS native SP metadata and direct Keycloak SAML IdP registration")

    def challenge(client, group):
        start = run.call(client, "GET", origin + "/c/login/saml", 302).headers["Location"]
        return issue(start, origin, issuer, password, group)

    def callback(client, fields, expected):
        result = run.call(client, "POST", origin + ACS_PATH, expected, data=fields,
                          headers={"Origin": issuer.removesuffix("/realms/harbor"),
                                   "Sec-Fetch-Site": "cross-site"})
        if expected == 303:
            run.check(result.headers["Location"] == "/harbor/projects", "unexpected destination")
            current = run.call(client, "GET", origin + CURRENT).json()
            run.check(current["user_id"] == uid and current["username"] == "localreader" and
                      not current.get("sysadmin_flag"), "wrong local user or system administrator")
            run.call(client, "GET", origin + "/api/v2.0/projects/other", 403)
        else:
            run.call(client, "GET", origin + CURRENT, 401)

    # Learn only the synthetic test identifier from a direct, trusted IdP exchange.
    # An unbound identity cannot log in even with properly signed assertions.
    with browser() as unknown:
        first, subject = challenge(unknown, READ)
        callback(unknown, first, 403)
    print("PASS unapproved persistent SAML identity denied")
    policy["accounts"] = [dict(subject=subject, user_id=uid, username="localreader")]
    policy["groups"] = [dict(value=READ, group_id=gid, group_name="saml-readers")]
    save(path, policy)

    def enter(client, group):
        fields, actual = challenge(client, group)
        run.check(actual == subject, "persistent NameID changed")
        with browser() as replay:
            replay.cookies.update(client.cookies)
            callback(client, fields, 303)
            callback(replay, fields, 403)
        run.call(client, "GET", origin + "/api/v2.0/projects/private", 200 if group == READ else 403)

    with browser() as reader:
        enter(reader, READ)
        print("PASS signed SAML login, group access, private project isolation and replay denial")
        run.call(reader, "GET", origin + "/c/log_out")
        run.call(reader, "GET", origin + CURRENT, 401)
        print("PASS local browser logout")

    click_through(portal, ca, env, origin, issuer, password)
    with browser() as original, browser() as changed:
        enter(original, READ)
        run.change_groups(issuer, idp_admin)
        enter(changed, WRITE)
        run.call(original, "GET", origin + CURRENT, 401)
        print("PASS IdP group loss on fresh login and previous session invalidation")
        policy["accounts"][0]["subject"] = "withdrawn"
        save(path, policy)
        run.call(changed, "GET", origin + CURRENT, 401)
        print("PASS live revocation of the local identity binding")


def main():
    args = run.arguments("keycloak", "portal")
    with run.fixture() as (work, env, ca, key):
        # No OIDC callback is used. Only the SAML client registered below participates.
        with run.keycloak(work, args, env, ca, key, origin=None, distinct_site=True) as broker:
            issuer, _, password, idp_admin = broker
            cert = run.local_file(work / "idp.pem", certificate(issuer))
            path = work / "saml.json"
            policy = dict(issuer=issuer, sso_url=issuer + "/protocol/saml", certificate=str(cert),
                          accounts=[dict(subject="unassigned", user_id=3, username="localreader")])

            def settings(origin):
                policy["origin"] = origin
                save(path, policy)
                return {"HARBOR_SAML_CONFIG": str(path)}

            index = (args.portal / "index.html").read_bytes()
            with run.services(work, args, env, ca, key, core_overrides=settings,
                              portal_index=index) as (origin, admin, _):
                exercise(origin, admin, issuer, password, idp_admin, path, policy, args.portal, ca, env)


if __name__ == "__main__":
    try:
        main()
    except RuntimeError as exc:
        sys.exit(f"SAML trial stopped. {exc}")
    except Exception as exc:
        # URLs, assertions, cookies and all service logs stay private.
        sys.exit(f"SAML trial stopped ({type(exc).__name__}). Check local prerequisites.")
