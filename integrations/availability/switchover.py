#!/usr/bin/env python3
"""Plan an installation-wide Harbor fence, promotion or rollback. GET only by default."""
import argparse
from contextlib import contextmanager
import fcntl
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import sys
from urllib.parse import quote, urlencode

from client import Harbor, Refused

API = "/api/v2.0"
MANIFEST_TYPES = ", ".join((
    "application/vnd.oci.image.manifest.v1+json", "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
))
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
NAME = re.compile(r"[a-z0-9]+(?:[._-]+[a-z0-9]+)*")
TAG = re.compile(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,127}")


def require(ok, message):
    if not ok:
        raise Refused(message)


class Site(Harbor):
    @contextmanager
    def request(self, path, token=None, probe=False, expected=None):
        connection = self.connect()
        auth = "Bearer " + token if token else "Basic " + self.auth
        headers = {"Authorization": auth, "Accept": MANIFEST_TYPES if "/manifests/" in path else "*/*"}
        try:
            if probe:
                # An invalid name cannot create a project even if read-only mode is broken.
                headers["Content-Type"] = "application/json"
                connection.request("POST", path, '{"project_name":"!"}', headers)
            else:
                connection.request("GET", path, headers=headers)
            response = connection.getresponse()
            require(response.status == (expected or (403 if probe else 200)),
                    f"{self.host} returned unexpected HTTP {response.status}")
            yield response
        finally:
            connection.close()

    def probe(self):
        with self.request(API + "/projects", probe=True) as response:
            errors = json.load(response)["errors"]
            # Pinned stock 2.15.0 through 2.15.2 use the older spelling.
            # Other DENIED responses can indicate authorization failure.
            require(isinstance(errors, list) and len(errors) == 1 and isinstance(errors[0], dict)
                    and errors[0].get("code") == "DENIED" and errors[0].get("message") in (
                        "The system is in read-only mode. Any modification is prohibited.",
                        "The system is in read only mode. Any modification is prohibited.",
                    ), "Write probe did not confirm the Harbor read-only guard")

    def probe_open(self):
        # Reach the native name validator. A generic 400 from ingress does
        # not demonstrate that the newly opened replica accepted the write.
        with self.request(API + "/projects", probe=True, expected=400) as response:
            require(json.load(response)["errors"] == [{
                "code": "BAD_REQUEST", "message": "project name is not in lower case or contains illegal characters",
            }], "Writer probe did not reach the Harbor project validator")

    def denied(self, repository, manifests):
        query = urlencode({"service": "harbor-registry", "scope": f"repository:{repository}:pull"})
        with self.request("/service/token?" + query) as response:
            token = json.load(response)["token"]
        require(isinstance(token, str) and token, "No denial-test token")
        for digest, tags in manifests.items():
            for reference in [digest, *tags]:
                path = f"/v2/{repository}/manifests/{reference}"
                with self.request(path, token, expected=401) as response:
                    errors = json.load(response)["errors"]
                require(len(errors) == 1 and errors[0].get("code") == "UNAUTHORIZED",
                        "Harbor did not explicitly deny the unprivileged pull")

    def rows(self, path):
        count = 0
        expected = None
        separator = "&" if "?" in path else "?"
        page = 1
        while True:
            with self.request(f"{API}{path}{separator}page={page}&page_size=100") as response:
                total = int(response.getheader("X-Total-Count"))
                rows = json.load(response)
            if expected is None:
                expected = total
            if rows is None and total == 0:
                rows = []
            require(isinstance(rows, list) and total == expected and count + len(rows) <= total,
                    "Inconsistent Harbor page count")
            count += len(rows)
            yield from rows
            if count == total:
                return
            require(rows, "Truncated Harbor pagination")
            page += 1

    def verify_content(self, repository, manifests):
        # Pull by digest and by every tag. Hash every referenced blob once per
        # repository. Never forward the bearer token to a redirect target.
        query = urlencode({"service": "harbor-registry", "scope": f"repository:{repository}:pull"})
        with self.request("/service/token?" + query) as response:
            token = json.load(response)["token"]
        require(token, "No pull token")
        base = "/v2/" + repository + "/"
        blobs = {}
        children = []
        observed = {}
        for digest, tags in manifests.items():
            for reference in [digest, *tags]:
                with self.request(base + "manifests/" + reference, token) as response:
                    content = response.read(16 * 1024 * 1024 + 1)
                require(len(content) <= 16 * 1024 * 1024
                        and "sha256:" + hashlib.sha256(content).hexdigest() == digest,
                        f"Manifest mismatch on {self.host} for {repository}")
            observed[digest] = len(content)
            doc = json.loads(content)
            require(doc.get("schemaVersion") == 2, "Unsupported manifest schema")
            if "subject" in doc:
                children.append(doc["subject"])
            if "manifests" in doc:
                children.extend(doc["manifests"])
                continue
            for desc in [doc["config"], *doc["layers"]]:
                key = desc["digest"]
                require(DIGEST.fullmatch(key) and blobs.setdefault(key, desc["size"]) == desc["size"],
                        "Invalid or inconsistent blob descriptor")
        for child in children:
            require(observed.get(child["digest"]) == child["size"] and child["size"] > 0,
                    "Missing child or subject manifest, or incorrect size")
        for digest, expected in blobs.items():
            with self.request(base + "blobs/" + digest, token) as response:
                checksum = hashlib.sha256()
                size = 0
                while chunk := response.read(1024 * 1024):
                    size += len(chunk)
                    require(size <= expected, "Oversized blob")
                    checksum.update(chunk)
                require(size == expected and "sha256:" + checksum.hexdigest() == digest,
                        f"Blob mismatch on {self.host} for {repository}")


def status(site):
    flag = site("/configurations")["read_only"]
    require(flag.get("editable") is True and type(flag.get("value")) is bool,
            "Read-only state is missing or managed externally")
    return flag["value"]


def preflight(site, drained=True):
    require(site("/users/current").get("sysadmin_flag") is True, "Complete visibility requires a site admin")
    info = site("/systeminfo")
    require(info.get("external_url", "").rstrip("/") == "https://" + site.host, "Unexpected site identity")
    require(site("/health").get("status") == "healthy", f"{site.host} is unhealthy")
    if not drained:
        return status(site)
    require(not any(p.get("enabled") for p in site.rows("/replication/policies")),
            "Pause every replication policy before fencing")
    require(not list(site.rows("/replication/executions?status=InProgress")),
            "Drain active replication before fencing")
    return status(site)


def inventory(site, proxy_plan=None):
    projects = {}
    for project in site.rows("/projects"):
        name = project["name"]
        require(NAME.fullmatch(name) and name not in projects, "Duplicate or invalid project")
        if project.get("registry_id") or (proxy_plan is not None and name in proxy_plan.data["proxies"]):
            require(proxy_plan is not None and proxy_plan.bound(project),
                    "Unapproved proxy-cache project")
        repos = projects[name] = {}
        for row in site.rows(f"/projects/{name}/repositories"):
            path = row["name"]
            parts = path.split("/")
            require(parts[0] == name and len(parts) > 1 and all(NAME.fullmatch(p) for p in parts)
                    and path not in repos, "Invalid or duplicate repository")
            repo = quote(quote("/".join(parts[1:]), safe=""), safe="")
            manifests = repos[path] = {}
            seen = set()
            for artifact in site.rows(f"/projects/{name}/repositories/{repo}/artifacts?with_tag=true"):
                digest = artifact["digest"]
                require(DIGEST.fullmatch(digest) and digest not in manifests, "Invalid or duplicate digest")
                tags = sorted(t["name"] for t in (artifact.get("tags") or []))
                require(all(TAG.fullmatch(t) for t in tags) and not seen.intersection(tags)
                        and len(set(tags)) == len(tags), "Invalid or duplicate tag")
                manifests[digest] = tags
                seen.update(tags)
    require(any(ms for repos in projects.values() for ms in repos.values()), "No artifacts to verify")
    if proxy_plan is not None:
        proxy_plan.complete(projects)
    return projects


def parity(sites, proxy_plan=None):
    expected = inventory(sites[0], proxy_plan)
    require(inventory(sites[1], proxy_plan) == expected, "Different projects, repositories, manifests or tags")
    for site in sites:
        for repos in expected.values():
            for repo, manifests in repos.items():
                if manifests:
                    site.verify_content(repo, manifests)
    require(all(inventory(site, proxy_plan) == expected for site in sites), "Inventory changed during verification")
    return expected


def confirm_fence(site):
    # Independent connections can catch a stale replica behind a load balancer.
    # The operator must still isolate external traffic and check every replica.
    for _ in range(3):
        require(status(site), "Standby is no longer fenced")
        site.probe()


def set_mode(site, frozen):
    site("/configurations", "PUT", {"read_only": frozen})
    require(status(site) is frozen, "Read-only state did not converge")
    if frozen:
        confirm_fence(site)


def fence(source, target):
    # The standby usually receives pushes from the source. Close it first.
    failed = []
    for site in (target, source):
        try:
            set_mode(site, True)
        except Exception:
            failed.append(site.host)
    require(not failed, "Keep traffic isolated. Fence unconfirmed on " + ", ".join(failed))


def assert_fenced(sites):
    for site in sites:
        require(preflight(site), "A site became writable during parity verification")
        confirm_fence(site)


def open_writer(writer, standby, check_route=None):
    try:
        set_mode(writer, False)
        confirm_fence(standby)
        require(not status(writer), "New writer state is inconsistent")
        if check_route:
            check_route()
    except BaseException:
        # A timeout could have occurred after Harbor accepted the write.
        try:
            set_mode(writer, True)
        except Exception:
            raise Refused("Writer state uncertain. Keep both sites isolated and verify manually") from None
        raise Refused("Transition failed. Re-fenced the candidate. Check both sites before resuming") from None


def switch(source, target, action, apply=None, *, proxy_plan=None):
    sites = [source, target]
    require(source.host != target.host and action in ("verify", "fence", "promote", "rollback"),
            "Invalid sites or action")
    require(action != "verify" or apply is None, "Verify is strictly read-only")
    flags = [preflight(site, drained=action != "verify") for site in sites]
    contents = {}
    if action != "fence":
        require(action == "verify" or all(flags), "Fence both sites first")
        if proxy_plan is None:
            contents = parity(sites)
        else:
            contents, policy = proxy_plan.review(sites, flags)
    summary = {"source": source.host, "target": target.host, "operation": action,
               "read_only": flags, "manifests": sum(len(ms) for repos in contents.values() for ms in repos.values())}
    if proxy_plan is not None:
        summary["topology"] = proxy_plan.identity
        if action != "fence":
            summary["authorization"] = policy
    fingerprint = hashlib.sha256(json.dumps([summary, contents], sort_keys=True).encode()).hexdigest()
    if action == "verify":
        return {**summary, "dry_run": True, "parity": True}
    if apply is None:
        return {**summary, "dry_run": True, "approval": fingerprint}
    require(apply == fingerprint, "Plan changed or incorrect approval. Run the read-only plan again")
    if action == "fence":
        fence(source, target)
        if proxy_plan is not None:
            proxy_plan.probe(sites, [True, True])
        return {**summary, "dry_run": False, "read_only": [True, True]}
    writer, standby = (target, source) if action == "promote" else (source, target)
    assert_fenced(sites)
    after = [site is standby for site in sites]
    if proxy_plan is None:
        open_writer(writer, standby)
    else:
        proxy_plan.probe(sites, flags)
        require(proxy_plan.policies(sites, flags) == policy, "Proxy settings changed before opening")

        def confirm_writer():
            proxy_plan.probe(sites, after)
            require(proxy_plan.review(sites, after) == (contents, policy),
                    "Proxy state changed during promotion")
            proxy_plan.probe(sites, after)

        try:
            open_writer(writer, standby, confirm_writer)
        except BaseException:
            # The load balancer can mask a stale replica even after set_mode().
            proxy_plan.probe(sites, [True, True])
            raise
    return {**summary, "dry_run": False, "read_only": after, "writer": writer.host}


def connection(role, host):
    return Site(host, os.environ[f"HARBOR_{role}_USER"], Path(os.environ[f"HARBOR_{role}_PASSWORD_FILE"]))


@contextmanager
def transition_lock(apply):
    # Both CLIs share the same inode on the designated maintenance host.
    with open(__file__, "rb") as lock:
        if apply is not None:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise Refused("Another transition is running from this installation") from None
        yield


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("action", choices=("verify", "fence", "promote", "rollback"))
    parser.add_argument("--source", required=True)
    parser.add_argument("--target", required=True)
    parser.add_argument("--apply", metavar="PLAN_APPROVAL", help="explicitly authorize this exact reviewed plan")
    parser.add_argument("--proxy-plan", type=Path, help="explicit two-site private cache topology and probes")
    args = parser.parse_args()

    try:
        with transition_lock(args.apply):
            sites = (connection("SOURCE", args.source), connection("TARGET", args.target))
            plan = None
            if args.proxy_plan is not None:
                from proxy_plan import ProxyPlan
                plan = ProxyPlan.load(args.proxy_plan, sites)
            result = switch(*sites, args.action, args.apply, proxy_plan=plan)
    except Refused as exc:
        sys.exit(str(exc))
    except (ValueError, KeyError, TypeError, OSError, AttributeError, http.client.HTTPException):
        sys.exit("Invalid input, API response or connection. Keep traffic isolated and inspect both sites")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
