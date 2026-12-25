"""Strict two-site authorization and direct Core checks for managed proxy caches."""
import copy
import hashlib
import http.client
import ipaddress
import json
import os
from pathlib import Path
import socket
import ssl
from urllib.parse import urlsplit

from switchover import NAME, Site, inventory, parity, require, status
from values import hostname, read_json


def fingerprint(data):
    return hashlib.sha256(json.dumps(data, sort_keys=True, allow_nan=False).encode()).hexdigest()


def positive(value):
    return type(value) is int and value > 0


def validate(data, hosts):
    require(isinstance(data, dict) and set(data) == {"schemaVersion", "sites", "proxies", "reader", "outsider"}
            and type(data["schemaVersion"]) is int and data["schemaVersion"] == 1,
            "Invalid proxy plan format")
    require(len(hosts) == 2 and isinstance(data["sites"], dict)
            and set(data["sites"]) == set(hosts) and len(set(hosts)) == 2,
            "Proxy plan does not match the requested sites")
    require(all(isinstance(data[k], str) and NAME.fullmatch(data[k]) for k in ("reader", "outsider"))
            and data["reader"] != data["outsider"], "Require separate local witness users")
    addresses = set()
    for endpoints in data["sites"].values():
        require(isinstance(endpoints, list) and endpoints, "List every Core replica")
        for endpoint in endpoints:
            require(isinstance(endpoint, dict) and set(endpoint) == {"ip", "port", "tlsName"}
                    and isinstance(endpoint["ip"], str) and hostname(endpoint["tlsName"])
                    and positive(endpoint["port"]) and endpoint["port"] <= 65535,
                    "Invalid direct Core endpoint")
            ip = ipaddress.ip_address(endpoint["ip"])
            address = (ip, endpoint["port"])
            require(not (getattr(ip, "scope_id", None) or ip.is_unspecified or ip.is_multicast
                         or ip.is_link_local or ip.is_loopback)
                    and address not in addresses and not getattr(ip, "ipv4_mapped", None),
                    "Invalid or duplicate Core address")
            addresses.add(address)
    require(isinstance(data["proxies"], dict) and data["proxies"], "Expected at least one proxy")
    for project, cfg in data["proxies"].items():
        require(NAME.fullmatch(project) and isinstance(cfg, dict)
                and set(cfg) == {"registry_id", "url", "organization"}
                and positive(cfg["registry_id"]) and isinstance(cfg["organization"], str)
                and isinstance(cfg["url"], str) and NAME.fullmatch(cfg["organization"]),
                "Invalid proxy registry pin")
        origin = urlsplit(cfg["url"])
        require(hostname(origin.hostname) and origin.hostname not in hosts and "." in origin.hostname
                and origin.hostname.rsplit(".", 1)[1].isalpha()
                and cfg["url"] == "https://" + origin.hostname, "Expected an independent TLS registry origin")


class DirectTLS(http.client.HTTPSConnection):
    """Pin the network destination, keeping the site Host and the replica's TLS identity."""
    def __init__(self, host, endpoint):
        super().__init__(host, timeout=20, context=ssl.create_default_context())
        self.endpoint = endpoint

    def connect(self):
        sock = socket.create_connection((self.endpoint["ip"], self.endpoint["port"]), timeout=self.timeout)
        try:
            self.sock = self._context.wrap_socket(sock, server_hostname=self.endpoint["tlsName"])
        except BaseException:
            sock.close()
            raise


def direct(site, endpoint):
    replica = copy.copy(site)
    replica.connect = lambda: DirectTLS(site.host, endpoint)
    return replica


def users(site):
    require(site("/configurations")["auth_mode"]["value"] == "db_auth",
            "Proxy promotion currently supports local Harbor users only")
    roster = {}
    ids = {1}
    for u in site.rows("/users"):
        name = u["username"]
        require(name not in roster and name != "admin" and positive(u["user_id"]) and u["user_id"] not in ids
                and u["sysadmin_flag"] is False and u["admin_role_in_auth"] is False, "Unexpected local administrator or duplicate principal")
        ids.add(u["user_id"])
        roster[name] = u["user_id"]
    require(not list(site.rows("/robots")), "System robots require independent review")
    return roster


def scanner(site, pid):
    s = site(f"/projects/{pid}/scanner")
    require(s["health"] == "healthy" and s.get("disabled") is False
            and s.get("skip_certVerify") is False and s["capabilities"]["support_vulnerability"] is True,
            "Missing or unhealthy project scanner")
    return {k: s[k] for k in ("name", "adapter", "vendor", "version", "url", "capabilities")}


def registry(site, cfg):
    reg = site(f"/registries/{cfg['registry_id']}")
    require(positive(reg["id"]) and reg["id"] == cfg["registry_id"] and reg["type"] == "docker-registry"
            and reg["url"] == cfg["url"] and reg.get("insecure", False) is False,
            "Proxy upstream URL, transport, type or ID mismatch")
    credential = reg.get("credential") or {}
    require(credential.get("type") in (None, "", "basic"), "Unsupported upstream credential type")
    return {**cfg, "type": reg["type"], "ca": reg.get("ca_certificate"),
            "credentialType": credential.get("type"), "principal": credential.get("access_key")}


def memberships(site, pid, roster):
    members = {}
    for item in site.rows(f"/projects/{pid}/members"):
        user = item["entity_name"]
        require(item["entity_type"] == "u" and item["project_id"] == pid and user not in members
                and item["entity_id"] == roster.get(user) and type(item["role_id"]) is int
                and item["role_id"] in (1, 2, 3, 4, 5), "Unresolved or unsupported project grant")
        members[user] = item["role_id"]
    require(not list(site.rows(f"/robots?q=Level=project,ProjectID={pid}")),
            "Project robots require independent review")
    return members


def check_managed(org, membership, roster, record):
    """Compare intended controls to the effective native state, even if both copies drifted."""
    meta = record["metadata"]
    expected = {"admin": 1}
    role_ids = {"admin": 1, "developer": 2, "guest": 3, "limited_guest": 5, "none": None}
    seen = set()
    for member in org["members"]:
        name = member["username"]
        require(name not in seen and name != "admin" and name in roster and roster[name] == member["user_id"]
                and member["role"] in role_ids, "Unresolved organization principal")
        seen.add(name)
        role_id = role_ids[member["role"]]
        if role_id:
            expected[name] = role_id
    require(record["grants"] == expected, "Native and organization grant mismatch")
    require(membership["project_id"] == record["id"] and positive(membership["quota_gib"])
            and membership["quota_gib"] * (1 << 30) == record["quota"]["storage"],
            "Inconsistent managed project quota or ID")
    policy = org.get("policy") or {}
    fields = dict(require_cosign="enable_content_trust_cosign", auto_scan="auto_scan",
                  auto_sbom_generation="auto_sbom_generation")
    require(set(policy) <= {*fields, "block_severity"}, "Unknown inherited policy")
    for key, field in fields.items():
        require(type(policy.get(key, False)) is bool and (not policy.get(key) or meta.get(field) == "true"),
                "Missing required inherited project control")
    if "block_severity" in policy:
        require(policy["block_severity"] in ("low", "medium", "high", "critical")
                and meta.get("prevent_vul") == "true" and meta.get("severity") == policy["block_severity"],
                "Missing or different inherited scanner threshold")
    return policy


class ProxyPlan:
    @classmethod
    def load(cls, path, sites):
        data = read_json(path)
        validate(data, [s.host for s in sites])
        accounts = {}
        for site, role in zip(sites, ("SOURCE", "TARGET")):
            accounts[site.host] = {}
            for slot in ("reader", "outsider"):
                password = Path(os.environ[f"HARBOR_{role}_{slot.upper()}_PASSWORD_FILE"])
                accounts[site.host][slot] = Site(site.host, data[slot], password).auth
        return cls(data, sites, accounts)

    def __init__(self, data, sites, accounts):
        self.data = data
        self.identity = fingerprint(data)
        self.accounts = accounts
        self.endpoints = {s.host: [s, *(direct(s, e) for e in data["sites"][s.host])] for s in sites}

    def bound(self, project):
        key = project.get("registry_id")
        cfg = self.data["proxies"].get(project["name"])
        return cfg is not None and positive(key) and cfg["registry_id"] == key

    def complete(self, contents):
        for name in self.data["proxies"]:
            require(contents.get(name) and all(contents[name].values()),
                    "Every pinned proxy must contain cached artifacts in every repository")
        require("library" not in contents or not contents["library"], "Use an empty default library")

    def snapshot(self, site):
        me = site("/users/current")
        require(me["username"] == "admin" and me["sysadmin_flag"] is True and me["user_id"] == 1,
                "Use the built-in administrator for full visibility")
        roster = users(site)
        roster["admin"] = 1
        reader, outsider = self.data["reader"], self.data["outsider"]
        require(all(name in roster and name != "admin" for name in (reader, outsider)),
                "Missing local grant or denial witness")
        with site.request("/api/cp/v1/organizations") as response:
            directory = json.load(response)
        require(all(directory.get(k) is True for k in
                    ("system_admin", "proxy_supported", "policy_supported", "principals_supported")),
                "Upgrade all Core replicas and enable proxy-aware Organizations")
        orgs, owners = {}, {}
        for org in directory["organizations"]:
            name = org["name"]
            require(name not in orgs and not org.get("groups"), "Unsupported or duplicate organization")
            orgs[name] = {k: v for k, v in org.items() if k != "revision"}
            for p in org["projects"]:
                require(p["name"] not in owners and not p.get("allow_project_robots"),
                        "Unsupported project robot opt-in or overlapping ownership")
                owners[p["name"]] = (name, p)
        quotas = {}
        for q in site.rows("/quotas"):
            pid = q["ref"]["id"]
            require(pid not in quotas and type(q["hard"]["storage"]) is int, "Ambiguous quota")
            quotas[pid] = q["hard"]
        projects, observed = {}, set()
        for p in site.rows("/projects"):
            pid, name = p["project_id"], p["name"]
            require(positive(pid) and NAME.fullmatch(name) and name not in projects and pid in quotas
                    and p["owner_name"] == "admin" and p["owner_id"] == 1, "Unsupported project identity")
            meta = site(f"/projects/{pid}/metadatas/")
            grants = memberships(site, pid, roster)
            require(meta.get("public") == ("true" if name == "library" else "false")
                    and grants.get("admin") == 1 and outsider not in grants
                    and (name == "library" or grants.get(reader) == 3),
                    "Require private projects, an explicit guest and an unassigned witness")
            require(not p["cve_allowlist"].get("items"), "Project CVE exceptions are unsupported")
            record = projects[name] = {"id": pid, "metadata": meta, "grants": grants, "quota": quotas[pid]}
            if meta.get("prevent_vul") == "true":
                record["scanner"] = scanner(site, pid)
            if name in owners:
                org, membership = owners[name]
                policy = check_managed(orgs[org], membership, roster, record)
                require(bool(membership.get("proxy_registry_id")) == bool(p.get("registry_id")),
                        "Registry and organization disagree about project type")
            if p.get("registry_id"):
                require(self.bound(p) and name in owners, "Unapproved proxy-cache project")
                cfg = self.data["proxies"][name]
                require(org == cfg["organization"] and membership.get("proxy_registry_id") == cfg["registry_id"]
                        and meta.get("cp_org_proxy_registry_id") == str(cfg["registry_id"]),
                        "Inconsistent managed proxy binding")
                require(policy.get("require_cosign") is True or "block_severity" in policy,
                        "Require a local-only managed pull policy on every cache")
                record["upstream"] = registry(site, cfg)
                observed.add(name)
        require(observed == set(self.data["proxies"]) and owners.keys() <= projects.keys(),
                "Missing proxy or managed project")
        require(not site("/system/CVEAllowlist").get("items"), "System CVE exceptions are unsupported")
        return fingerprint([roster, orgs, projects])

    def policies(self, sites, flags):
        hashes = set()
        for site, frozen in zip(sites, flags):
            for endpoint in self.endpoints[site.host]:
                require(endpoint("/systeminfo")["external_url"].rstrip("/") == "https://" + site.host
                        and status(endpoint) is frozen, "Stale or misrouted Core replica")
                hashes.add(self.snapshot(endpoint))
        require(len(hashes) == 1, "Authorization, policy, quota or upstream mismatch")
        return hashes.pop()

    def probe(self, sites, flags):
        for site, frozen in zip(sites, flags):
            for endpoint in self.endpoints[site.host]:
                require(status(endpoint) is frozen, "Core replica did not converge")
                if frozen:
                    endpoint.probe()
                else:
                    endpoint.probe_open()

    def review(self, sites, flags):
        policy = self.policies(sites, flags)
        contents = parity(sites, self)
        for site in sites:
            for endpoint in self.endpoints[site.host]:
                for slot in ("reader", "outsider"):
                    actor = copy.copy(endpoint)
                    actor.auth = self.accounts[site.host][slot]
                    me = actor("/users/current")
                    require(me["username"] == self.data[slot] and me["sysadmin_flag"] is False
                            and not me.get("admin_role_in_auth"), "Incorrect witness identity")
                    for repos in contents.values():
                        for repo, manifests in repos.items():
                            if not manifests:
                                continue
                            if slot == "reader":
                                actor.verify_content(repo, manifests)
                            else:
                                actor.denied(repo, manifests)
                require(inventory(endpoint, self) == contents, "Core replica inventory changed")
        require(self.policies(sites, flags) == policy, "Authorization changed during verification")
        return contents, policy
