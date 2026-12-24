#!/usr/bin/env python3
"""Return a read-only traffic alias from the standby after an interrupted migration."""
import argparse
from contextlib import contextmanager
from copy import deepcopy
import json
import os
from pathlib import Path
import sys
from threading import Event, Thread
from time import sleep as pause

sys.path.insert(0, str(Path(__file__).resolve().parent))
import rollout as r
import failover
from read_probe import ReadProbe
from route import Route, dns_name
from switchover import (Refused, Site, assert_fenced, connection, inventory, parity, preflight,
                        require, transition_lock)


def exceptions(raw, project_id):
    """Bind CVE IDs and expiration, ignoring installation-specific database fields."""
    require(isinstance(raw, dict) and raw.get("project_id", 0) == project_id
            and isinstance(raw.get("items"), list), "Missing or invalid CVE allowlist")
    ids = [item["cve_id"] for item in raw["items"]]
    expiration = raw.get("expires_at")
    require(all(isinstance(item, str) and item for item in ids)
            and (expiration is None or type(expiration) is int), "Invalid CVE exception")
    return {"items": sorted(ids), "expires_at": expiration}


def flag(metadata, key, default):
    value = metadata.get(key, default)
    require(isinstance(value, str) and value.lower() in ("true", "false", "1", "0"),
            "Unknown project security setting")
    return value.lower() in ("true", "1")


def access(site, contents):
    """Normalize local identifiers, keep project names, pull settings and native roles."""
    result = {}
    system_list = None
    for project in site.rows("/projects"):
        name, number = project["name"], project["project_id"]
        require(name in contents and name not in result and type(number) is int and number > 0
                and not project.get("registry_id"), "Unexpected project while checking read access")
        metadata = project["metadata"]
        require(metadata["public"] in ("true", "false"), "Unknown project visibility")
        grants = {}
        for member in site.rows(f"/projects/{number}/members"):
            kind, principal, role = member["entity_type"], member["entity_name"], member["role_id"]
            require(member["project_id"] == number and kind in ("u", "g") and isinstance(principal, str)
                    and principal and (kind, principal) not in grants and type(role) is int and role > 0,
                    "Invalid or ambiguous project grant")
            grants[kind, principal] = role
        settings = {key: metadata.get(key) for key in
                    ("public", "enable_content_trust", "enable_content_trust_cosign", "prevent_vul",
                     "severity", "reuse_sys_cve_allowlist")}
        if flag(metadata, "prevent_vul", "false"):
            if flag(metadata, "reuse_sys_cve_allowlist", "true"):
                if system_list is None:
                    system_list = exceptions(site("/system/CVEAllowlist"), 0)
                settings["exceptions"] = system_list
            else:
                settings["exceptions"] = exceptions(project.get("cve_allowlist"), number)
        result[name] = {"settings": settings, "members": sorted(grants.items())}
    require(result.keys() == contents.keys(), "Project list changed during access check")
    return r.fingerprint(result)


class ReadRoute:
    """Move only the reader alias. No method in this class opens a writer."""

    def __init__(self, source, standby, route, drain_seconds, probe=None):
        require(dns_name(source.host) and dns_name(standby.host)
                and len({source.host, standby.host, route.alias}) == 3
                and set(route.certificates) == {source.host, standby.host},
                "Supply two distinct sites with matching alias certificate pins")
        require(type(drain_seconds) is int and route.ttl <= drain_seconds <= 3600,
                "Read drain must cover at least the DNS TTL and at most one hour")
        self.source, self.standby, self.route = source, standby, route
        self.sites = (source, standby)
        self.drain = drain_seconds
        require(probe is None or probe.alias == route.alias, "Wrong reader probe alias")
        self.probe = probe

    def binding(self):
        return {"source": self.source.host, "standby": self.standby.host,
                "drainSeconds": self.drain, "dns": deepcopy(self.route.describe()),
                "probe": self.probe.describe() if self.probe else None}

    def serving(self, site, wait=False):
        require(self.route.current() == site.host, "Unexpected authoritative read route")
        failover.reachable(self.route, site.host, wait=wait)
        if self.probe:
            self.probe.verify(self.route.certificates[site.host])
        require(self.route.current() == site.host, "Read route changed during probe")

    def review(self, returning=False):
        """Use only DNS queries and HTTP GETs. Never export project or member names."""
        active = self.standby if returning else self.source
        self.serving(active)
        for site in self.sites:
            require(preflight(site), "Freeze both sites and pause replication before review")
        contents = parity(self.sites)
        if self.probe:
            self.probe.included(contents)
        grants = access(self.source, contents)
        require(access(self.standby, contents) == grants, "Standby project access differs")
        for site in self.sites:
            require(preflight(site), "Read-only state changed during review")
        self.serving(active)
        return {**self.binding(), "inventorySHA256": r.fingerprint(contents), "accessSHA256": grants,
                "projects": len(contents),
                "manifests": sum(len(group) for repos in contents.values() for group in repos.values())}

    def _snapshot(self, site, plan):
        require(all(plan[k] == v for k, v in self.binding().items()), "Reviewed read route changed")
        contents = inventory(site)
        require(r.fingerprint(contents) == plan["inventorySHA256"]
                and access(site, contents) == plan["accessSHA256"], "Inventory or access changed")
        assert_fenced((site,))
        return contents

    def check(self, plan):
        # The primary can be offline. Do not depend on it for this check.
        self._snapshot(self.standby, plan)
        self.serving(self.standby)

    def _move(self, plan, returning, authorize):
        old, new = (self.standby, self.source) if returning else self.sites
        require(self.review(returning) == plan, "Read plan changed before switching")
        assert_fenced(self.sites)
        self.serving(old)
        if authorize:
            authorize()  # Recheck revision and lock after the potentially long parity scan.
        # A failed DNS command can be ambiguous. Never retry an uncertain write.
        self.route.replace(old.host, new.host)
        try:
            self.serving(new, wait=True)
            pause(self.drain)
            self._snapshot(new, plan)
            assert_fenced((old,))
            self.serving(new)
        except r.ERRORS:
            # The replacement completed but could not be verified. Return only
            # the read alias, only to a still healthy, fenced previous site.
            contents = self._snapshot(old, plan)
            for repos in contents.values():
                for name, manifests in repos.items():
                    if manifests:
                        old.verify_content(name, manifests)
            self._snapshot(old, plan)
            if authorize:
                authorize()
            require(self.route.current() == new.host, "Read route uncertain. Inspect the DNS primary")
            self.route.replace(new.host, old.host)
            self.serving(old, wait=True)
            raise Refused("Read handoff failed. Returned the alias to the previous read-only site") from None

    def depart(self, plan, authorize=None):
        self._move(plan, False, authorize)

    def restore(self, plan, authorize=None):
        self._move(plan, True, authorize)

    @contextmanager
    def monitor(self, plan, interval=10):
        """Remember even transient standby failures across blocking Helm operations."""
        stop, failed = Event(), Event()

        def observe():
            try:
                while not stop.wait(interval):
                    require(preflight(self.standby), "Standby lost its fence")
                    self.serving(self.standby)
            except Exception:
                failed.set()  # Do not print response bodies or credentials.

        def verify():
            self.check(plan)
            require(not failed.is_set() and watcher.is_alive(), "Standby monitoring failed")

        watcher = Thread(target=observe, name="harbor-read-standby", daemon=True)
        watcher.start()
        try:
            verify()
            yield verify
            verify()
        finally:
            stop.set()
            watcher.join()
        require(not failed.is_set(), "Standby monitoring failed")


def connect(source, standby, path, drain, probe_path=None):
    require(dns_name(source) and dns_name(standby), "Expected explicit site hostnames")
    route = Route.load(path)
    primary = Site(source, os.environ["HARBOR_USER"], Path(os.environ["HARBOR_PASSWORD_FILE"]))
    probe = ReadProbe.load(probe_path, route.alias) if probe_path else None
    return ReadRoute(primary, connection("STANDBY", standby), route, drain, probe)


def handback(reads, approval, recovery_reviewed):
    with transition_lock(approval):
        plan = {"operation": "return-read-only-alias-v1", "route": reads.review(returning=True)}
        digest = r.fingerprint(plan)
        if approval is None:
            return {"dry_run": True, "approval": digest, "plan": plan}
        require(recovery_reviewed and approval == digest, "Require recovery review and exact return approval")
        reads.restore(plan["route"])
        return {"dry_run": False, "read_only": True, "aliasTarget": reads.source.host}


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--source", required=True)
    parser.add_argument("--standby", required=True)
    parser.add_argument("--route", type=Path, required=True)
    parser.add_argument("--drain-seconds", type=int, required=True)
    parser.add_argument("--probe", type=Path, help="Optional private reader check JSON")
    parser.add_argument("--apply", metavar="APPROVAL")
    parser.add_argument("--recovery-reviewed", action="store_true",
                        help="Confirm recovered site, access controls, schema and independent write isolation")
    args = parser.parse_args()
    try:
        reads = connect(args.source, args.standby, args.route, args.drain_seconds, args.probe)
        print(json.dumps(handback(reads, args.apply, args.recovery_reviewed), indent=2))
    except r.ERRORS as exc:
        sys.exit((str(exc) if isinstance(exc, Refused) else "Invalid request or uncertain route")
                 + ". Keep writes blocked and check both sites and authoritative DNS.")


if __name__ == "__main__":
    main()
