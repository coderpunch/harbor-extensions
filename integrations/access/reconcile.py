#!/usr/bin/env python3
"""Reconcile opt-in brokered SSO, project bindings and quotas through Harbor API v2.0."""
import argparse
import base64
import http.client
import json
import os
import re
import ssl
import stat
import sys
from pathlib import Path
from urllib.parse import urlsplit

ROLES = {"project-admin": 1, "developer": 2, "guest": 3, "maintainer": 4, "limited-guest": 5}
OIDC_GROUP = 3
GIB = 1 << 30
MAX_REPLY = 8 * 1024 * 1024


class Refused(Exception):
    """Safe for display. Never include arbitrary response or credential data."""


def require(ok, message):
    if not ok:
        raise Refused(message)


def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate JSON field")
        result[key] = value
    return result


def fields(obj, *keys):
    require(isinstance(obj, dict) and set(obj) == set(keys), "expected fields " + ", ".join(keys))


def identifier(value):
    require(type(value) is int and value > 0, "expected a positive Harbor ID")
    return value


def https(url, origin=False):
    require(isinstance(url, str) and re.fullmatch(r"https://[a-zA-Z0-9.-]+(:[0-9]+)?(/[a-zA-Z0-9._~-]+)*", url),
            "expected an HTTPS URL without credentials, query or trailing slash")
    parts = urlsplit(url)
    require(parts.hostname and parts.port != 0 and (not origin or not parts.path)
            and not {".", ".."}.intersection(parts.path.split("/")), "invalid HTTPS endpoint")
    return parts


def validate(policy, allow_admin=False):
    fields(policy, "harbor", "issuer", "client_id", "projects")
    https(policy["harbor"], origin=True)
    https(policy["issuer"])
    require(re.fullmatch(r"[a-zA-Z0-9._-]{1,128}", policy["client_id"]), "invalid client ID")
    require(isinstance(policy["projects"], list) and policy["projects"], "expected projects")
    seen = set()
    for spec in policy["projects"]:
        fields(spec, "tenant", "name", "groups", "storage_gib")
        tenant, name = spec["tenant"], spec["name"]
        require(re.fullmatch(r"[a-z][a-z0-9]{1,30}", tenant), "tenant must be a lowercase alphanumeric slug")
        require(name not in seen and len(name) <= 63 and re.fullmatch(tenant + r"(-[a-z0-9]+)+", name),
                "projects must be unique and start with their tenant followed by a hyphen")
        seen.add(name)
        require(type(spec["storage_gib"]) is int and 1 <= spec["storage_gib"] <= 1048576,
                "storage_gib must be an integer between 1 and 1048576")
        require(isinstance(spec["groups"], dict), "expected group mapping")
        for group, role in spec["groups"].items():
            require(len(group) <= 128 and re.fullmatch("harbor-" + tenant + r"(-[a-z0-9]+)+", group),
                    "invalid or cross-tenant group")
            require(role in ROLES or role == "absent", "unknown role")
            require(role != "project-admin" or allow_admin, "project-admin requires --allow-project-admin")


def secret(path):
    require(path, "a private credential file is required")
    with path.open("rb") as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_mode & 0o077 == 0,
                "use an owner-only regular credential file (0400 or 0600)")
        data = stream.read(65537)
    require(0 < len(data) <= 65536, "invalid credential file size")
    return data.decode().rstrip("\r\n")


class Harbor:
    def __init__(self, policy, credentials, cafile=None):
        # The policy may arrive through Git. A policy-only change must never
        # redirect an operator credential or select a different trusted issuer.
        fields(credentials, "harbor", "issuer", "client_id", "username", "password")
        require(all(credentials[k] == policy[k] for k in ("harbor", "issuer", "client_id")),
                "policy does not match the trusted destination, issuer and client in credentials")
        user, password = credentials["username"], credentials["password"]
        require(isinstance(user, str) and user and ":" not in user and isinstance(password, str)
                and password, "invalid credentials")
        self.origin = https(policy["harbor"], origin=True)
        self.context = ssl.create_default_context(cafile=cafile)
        self.basic = "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()

    def request(self, method, path, body=None, discovery=False):
        # No redirects, automatic retries, proxies or ambient HTTP credentials.
        headers = {"Accept": "application/json"}
        if discovery:
            target = https(path)
            require(method == "GET" and body is None, "discovery is read-only")
            route = target.path + "/.well-known/openid-configuration"
        else:
            target = self.origin
            route = "/api/v2.0" + path
            headers["Authorization"] = self.basic
        payload = None
        if body is not None:
            headers["Content-Type"] = "application/json"
            payload = json.dumps(body).encode()
        conn = http.client.HTTPSConnection(target.hostname, target.port or 443,
                                           context=self.context, timeout=20)
        try:
            conn.request(method, route, payload, headers)
            res = conn.getresponse()
            require(res.status == (201 if method == "POST" else 200),
                    f"{method} {route} returned HTTP {res.status}")
            if method != "GET":
                return None
            data = res.read(MAX_REPLY + 1)
            require(len(data) <= MAX_REPLY, "oversized API reply")
            return json.loads(data, object_pairs_hook=unique)
        finally:
            conn.close()


def oidc(policy):
    return {
        "auth_mode": "oidc_auth", "oidc_name": "Enterprise SSO",
        "oidc_endpoint": policy["issuer"], "oidc_client_id": policy["client_id"],
        "oidc_verify_cert": True, "oidc_scope": "openid,profile,email,groups",
        "oidc_groups_claim": "groups", "oidc_user_claim": "preferred_username",
        "oidc_group_filter": "^harbor-[a-z][a-z0-9]*(-[a-z0-9]+)+$",
        "oidc_auto_onboard": True, "oidc_admin_group": "",
        "project_creation_restriction": "adminonly",
    }


def settings(api, policy, bootstrap=False):
    cfg = api.request("GET", "/configurations")
    actual = {k: v.get("value") for k, v in cfg.items()}
    if bootstrap and actual.get("auth_mode") == "db_auth":
        require(cfg["auth_mode"].get("editable") is True,
                "Harbor has locked its authentication mode")
        discovery = api.request("GET", policy["issuer"], discovery=True)
        require(discovery["issuer"] == policy["issuer"], "OIDC discovery issuer mismatch")
        for key in ("authorization_endpoint", "token_endpoint", "jwks_uri"):
            https(discovery[key])
        return True

    for key, desired in oidc(policy).items():
        if key == "oidc_name":
            continue
        value = actual.get(key, "" if key == "oidc_admin_group" else None)
        if key == "oidc_scope" and isinstance(value, str):
            value = ",".join(s.strip() for s in value.split(","))
        require(type(value) is type(desired) and value == desired,
                f"unexpected {key}, check Harbor OIDC settings before reconciling access")
    return False


def members(api, project_id, desired):
    result, seen = {}, set()
    page = 1
    while True:
        rows = api.request("GET", f"/projects/{project_id}/members?page={page}&page_size=100")
        require(isinstance(rows, list) and len(rows) <= 100, "invalid member page")
        for row in rows:
            mid = identifier(row["id"])
            require(identifier(row["project_id"]) == project_id and mid not in seen,
                    "member list changed or project mismatch")
            seen.add(mid)
            if row["entity_type"] != "g":
                continue
            name = row["entity_name"]
            if name.lower() not in desired:
                continue
            require(name in desired and name not in result, "ambiguous group name")
            group = api.request("GET", f'/usergroups/{identifier(row["entity_id"])}')
            require(group["group_type"] == OIDC_GROUP and group["group_name"] == name,
                    "refusing to change a conflicting or non-OIDC group")
            result[name] = mid, identifier(row["role_id"])
        if len(rows) < 100:
            return result
        page += 1


def changes(api, spec):
    name = spec["name"]
    project = api.request("GET", f"/projects/{name}")
    require(project["name"] == name and project["metadata"]["public"] == "false"
            and not project.get("deleted"), f"{name} must be an existing private project")
    pid = identifier(project["project_id"])
    quotas = api.request("GET", f"/quotas?reference=project&reference_id={pid}")
    require(isinstance(quotas, list) and len(quotas) == 1, f"{name} needs exactly one quota")
    quota = quotas[0]
    require(identifier(quota["ref"]["id"]) == pid and quota["ref"]["name"] == name, "wrong quota owner")
    fields(quota["hard"], "storage")
    old, used = quota["hard"]["storage"], quota["used"]["storage"]
    limit = spec["storage_gib"] * GIB
    require(type(old) is int and type(used) is int and 0 <= used <= limit,
            f"{name} has invalid or excessive storage usage")
    actions = []
    if old != limit:
        actions.append(("PUT", f'/quotas/{identifier(quota["id"])}', {"hard": {"storage": limit}},
                        f"{name} storage {old} -> {limit} bytes"))

    current = members(api, pid, spec["groups"])
    base = f"/projects/{pid}/members"
    for group, role in sorted(spec["groups"].items()):
        if group in current:
            mid, existing = current[group]
            if role == "absent":
                actions.append(("DELETE", f"{base}/{mid}", None, f"{name} remove {group} role {existing}"))
            elif existing != ROLES[role]:
                actions.append(("PUT", f"{base}/{mid}", {"role_id": ROLES[role]},
                                f"{name} {group} role {existing} -> {role}"))
        elif role != "absent":
            body = {"role_id": ROLES[role], "member_group": {"group_name": group, "group_type": OIDC_GROUP}}
            actions.append(("POST", base, body, f"{name} add {group} as {role}"))
    return actions


def reconcile(api, policy, apply=False, bootstrap=False, client_secret=None):
    needs_bootstrap = settings(api, policy, bootstrap)
    if bootstrap:
        if needs_bootstrap:
            print("Enable brokered OIDC, group filtering and admin-only project creation")
            if apply:
                value = secret(client_secret)
                require(value and "\n" not in value and "\r" not in value, "invalid client secret")
                api.request("PUT", "/configurations", dict(oidc(policy), oidc_client_secret=value))
                settings(api, policy)
        return int(needs_bootstrap)

    # Preflight all tenants before any mutation. Recheck each project just before applying.
    plans = [(spec, changes(api, spec)) for spec in policy["projects"]]
    for _, actions in plans:
        for _, _, _, description in actions:
            print(description)
    if apply:
        for spec, actions in plans:
            if not actions:
                continue
            settings(api, policy)
            require(changes(api, spec) == actions, "project changed after planning, re-run plan")
            for method, path, body, _ in actions:
                api.request(method, path, body)
            require(not changes(api, spec), "post-apply check failed, re-run plan")
    return sum(len(actions) for _, actions in plans)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("command", choices=("validate", "plan", "apply"))
    parser.add_argument("policy", type=Path)
    parser.add_argument("--credentials", type=Path, help="owner-only Harbor credentials JSON")
    parser.add_argument("--ca-file", type=Path, help="trusted CA bundle for both endpoints")
    parser.add_argument("--bootstrap-oidc", action="store_true", help="configure SSO only")
    parser.add_argument("--client-secret-file", type=Path, help="owner-only broker client secret")
    parser.add_argument("--allow-project-admin", action="store_true")
    args = parser.parse_args()
    policy = json.loads(args.policy.read_bytes(), object_pairs_hook=unique)
    validate(policy, args.allow_project_admin)
    if args.command == "validate":
        print("Policy valid")
        return
    require(not args.client_secret_file or (args.bootstrap_oidc and args.command == "apply"),
            "the client secret is only for OIDC bootstrap apply")
    credentials = json.loads(secret(args.credentials), object_pairs_hook=unique)
    api = Harbor(policy, credentials, args.ca_file)
    count = reconcile(api, policy, args.command == "apply", args.bootstrap_oidc, args.client_secret_file)
    print(f"{args.command} complete, {count} change(s)")


if __name__ == "__main__":
    try:
        main()
    except Refused as error:
        sys.exit(f"Stopped: {error}")
    except (ValueError, TypeError, KeyError, AttributeError, OSError, RecursionError, http.client.HTTPException) as error:
        sys.exit(f"Stopped ({type(error).__name__}). Check input, TLS and API access. Run plan before retrying.")
