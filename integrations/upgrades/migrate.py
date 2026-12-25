#!/usr/bin/env python3
"""Plan an approved transition from stock Harbor or signed cp.12 to Coderpunch 2.16.0. No automatic Helm rollback."""
import argparse
from contextlib import nullcontext
from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import rollout as r
import read_route
from schema_checks import query
from custom_state import fingerprint_query
from stock import CP12, CP12_COMMIT, CP12_CORE, CP12_SHA256, DEFAULT, SOURCES, SQL, TARGET
from switchover import Refused, require, transition_lock

IMAGE_LOCK = "fab2833a22f10954f3cdcc83a680ec947004ff81133bac4af4482c697f5dae77"
VERSION = "app.kubernetes.io/version"
COMPONENTS = ("core", "portal", "jobservice", "registry", "exporter")
STOCK = {"core": "harbor-core", "portal": "harbor-portal", "jobservice": "harbor-jobservice",
         "exporter": "harbor-exporter", "registry": "registry-photon", "registryctl": "harbor-registryctl"}


def source_values(target, pins, version, release=None):
    """Reconstruct the original HA values, including all six image digests."""
    require(set(pins) == set(STOCK) and all(re.fullmatch(r"sha256:[0-9a-f]{64}", v) for v in pins.values()),
            "Incomplete official source inventory")
    values = deepcopy(target)
    for name, repository in STOCK.items():
        if name in ("registry", "registryctl"):
            section = values["registry"]["registry" if name == "registry" else "controller"]
        else:
            section = values[name]
        if release and name in r.CUSTOM:
            section["image"]["tag"] = f"{CP12}@{release['images'][name]}"
            continue
        if name in r.CUSTOM:
            section["image"]["repository"] = "docker.io/goharbor/" + repository
        section["image"]["tag"] = f"v{version}@{pins[name]}"
    return values


def render_source(args, work, values, name):
    path = work / (name + ".json")
    path.write_text(json.dumps(values))
    raw = r.run("helm", "template", args.release, work / "source.tgz", "--namespace", args.namespace,
                "--is-upgrade", "-f", path)
    objects = r.resources(raw)
    return r.Render(path, values, objects, {})


def compare(versions, target, version):
    require(versions[VERSION] == version and target[VERSION] == TARGET, "Unexpected app version")
    versions[VERSION] = target[VERSION]


def check_transition(before, stopped, after, pins, version, release=None):
    """The approved charts differ only by image refs, version labels and Pod checksums."""
    expected = deepcopy(before.manifest)
    require((stopped is None) == (version == TARGET), "Unexpected transition type")
    idle = deepcopy(before.manifest) if stopped else None
    for key, obj in expected.items():
        kind, name = key
        target = after.manifest[key]
        compare(obj["metadata"]["labels"], target["metadata"]["labels"], version)
        if kind != "Deployment":
            continue
        before.deployments[name] = r.images(obj)
        if stopped is None:
            continue
        # This chart suppresses each PDB at zero replicas. No other resource may disappear.
        del idle["PodDisruptionBudget", name]
        idle[key]["spec"]["replicas"] = 0
        old, new = obj["spec"]["template"], target["spec"]["template"]
        compare(old["metadata"]["labels"], new["metadata"]["labels"], version)
        headers = old["metadata"]["annotations"]
        for field in headers:
            if field in ("checksum/configmap", "checksum/configmap-env", "checksum/secret",
                         "checksum/secret-core", "checksum/secret-jobservice"):
                updated = new["metadata"]["annotations"][field]
                require(all(re.fullmatch("[a-f0-9]{64}", x) for x in (headers[field], updated)),
                        "Unexpected checksum annotation")
                headers[field] = updated
        for container in old["spec"]["containers"]:
            container["image"] = dict(after.deployments[name])[container["name"]]
    refs = [item for group in before.deployments.values() for item in group]
    wanted = {k: f"docker.io/goharbor/{repository}:v{version}@{pins[k]}" for k, repository in STOCK.items()}
    if release:
        wanted.update({k: f"ghcr.io/coderpunch/harbor-{k}:{CP12}@{release['images'][k]}" for k in r.CUSTOM})
    require(len(refs) == len(STOCK) and dict(refs) == wanted, "Unexpected source images")
    if stopped is None:
        # Adoption on the same base permits changes only to the three custom image references.
        r.check_delta(before, after)
        return
    require(idle == stopped.manifest, "Unexpected changes during shutdown")
    require(expected == after.manifest, "Unreviewed chart changes outside the migration allowlist")


def custom_profile(args, work):
    if args.management_profile:
        return {"schema": "coderpunch.harbor/features-v1",
                "core": {"management": True, "organizations": True}}
    if not args.service_profile:
        return None
    data = r.read_json(args.service_profile)
    compiled = r.compile_profile(data)
    require(set(data) == {"schema", "core", "secrets"}
            and data["core"] == {"management": True, "organizations": True}
            and set(data["secrets"]) == {"packages", "transfers", "worker"}
            and data["secrets"]["packages"].get("files"), "Unreviewed cp.12 service profile")
    for name, cp12 in (("source.tgz", True), ("harbor.tgz", False)):
        path = work / name
        path.write_bytes(r.chart_bytes(path, compiled, cp12=cp12))
    return data


def build(args, work):
    r.validate_identity(args)
    require(re.fullmatch(r"[a-z_][a-z_0-9]{0,62}", args.pg_user), "Invalid database probe user")
    source = SOURCES[args.source_version]
    r.snapshot(args.source_chart, work / "source.tgz", source.sha256)
    r.snapshot(args.chart, work / "harbor.tgz", r.CHART)
    migrations = {}
    for schema, path in ((181, args.migration_181_sql), (190, args.migration_sql)):
        required = schema > source.schema
        require(required == (path is not None), f"Unexpected or missing SQL input for schema {schema}")
        if required:
            migrations[str(schema)] = SQL[schema][1]
            r.snapshot(path, work / f"{schema}.sql", SQL[schema][1])
    anchor = r.snapshot(args.pg_root_ca, work / "ca.pem")
    pins = r.read_json(r.snapshot(r.HERE / "upstream-pins.json", work / "pins.json", IMAGE_LOCK))
    key = r.snapshot(r.HERE.parents[1] / "signing/cosign.pub", work / "cosign.pub", r.KEY)
    verify = ("--key", key, "--rekor-threshold=0", "--timestamp-threshold=0")
    target = r.inventory(args.target, work / "target", verify)
    require(target["tag"] == args.target_tag, "Signed tag does not match requested target")
    release = profile = None
    require(args.source_release or not (args.management_profile or args.service_profile),
            "Management requires the signed cp.12 source")
    if args.source_release:
        require(args.source_version == DEFAULT, "Only the 2.15.5 cp.12 source has been reviewed")
        release = r.inventory(args.source_release, work / "source", verify, upstream="v2.15.5")
        require(release["tag"] == CP12 and release["commit"] == CP12_COMMIT
                and release["inventorySHA256"] == CP12_SHA256, "Unreviewed custom source inventory")
        match = re.fullmatch(r"v2[.]16[.]0-cp[.]([1-9][0-9]*)", target["tag"])
        require(match and int(match[1]) >= 14, "Require a signed v2.16.0-cp.14 or later cp build")
        profile = custom_profile(args, work)
    site = r.read_json(args.site)
    official = {name: pins[TARGET][name] for name in r.OFFICIAL}
    after = r.render(args, work, site, target, official, features=profile)
    current = source_values(after.values, pins[args.source_version], args.source_version, release)
    before = render_source(args, work, current, "current")
    stopped = None
    if migrations:
        maintenance = deepcopy(current)
        for component in COMPONENTS:
            maintenance[component]["replicas"] = 0
        stopped = render_source(args, work, maintenance, "stopped")
    check_transition(before, stopped, after, pins[args.source_version], args.source_version, release)
    plan = {
        "operation": "harbor-schema-upgrade-v2" if stopped else "harbor-stock-adoption-v1",
        "context": args.context, "namespace": args.namespace,
        "namespaceUID": args.namespace_uid, "site": site, "release": args.release, "revision": args.revision,
        "source": {"version": args.source_version, "chart": source.chart, "chartSHA256": source.sha256,
                   "values": current, "valuesSHA256": r.fingerprint(current), "deployments": before.deployments},
        "target": {**target, "version": TARGET, "chart": SOURCES[TARGET].chart, "chartSHA256": r.CHART,
                   "revision": args.revision + (2 if stopped else 1)},
        "officialSHA256": IMAGE_LOCK, "keySHA256": r.KEY,
        "database": {"from": source.schema, "to": 190, "migrationsSHA256": migrations, "user": args.pg_user,
                     "rootCASHA256": hashlib.sha256(anchor.read_bytes()).hexdigest()},
        "checkpoint": r.checkpoint(args, site["host"], work),
        "onFailure": "Preserve the lock and external fence. Investigate or restore offline. No Helm rollback.",
    }
    if release:
        require(plan["checkpoint"]["checks"]["coreSHA256"] == CP12_CORE,
                "Require a restore trial with the signed cp.12 amd64 Core")
        plan["operation"] = "harbor-custom-schema-upgrade-v1"
        for side, name in (("source", "source.tgz"), ("target", "harbor.tgz")):
            plan[side]["renderedChartSHA256"] = hashlib.sha256((work / name).read_bytes()).hexdigest()
        plan["source"].update(release=release, managementProfile=profile,
                              stateQuerySHA256=hashlib.sha256(fingerprint_query(bool(profile)).encode()).hexdigest())
    if stopped:
        plan["shutdown"] = {"revision": args.revision + 1, "replicas": 0, "temporaryPDBRemovals": 5,
                            "valuesSHA256": r.fingerprint(stopped.values)}
    return plan, verify, before, stopped, after


def sql_read(args, work, site, statement, failure):
    """Run a read-only SQL gate on the database endpoint taken from the approved HA values."""
    env = {"PATH": os.environ["PATH"], "HOME": str(work), "LC_ALL": "C",
           "PGHOST": site["postgres"], "PGPORT": "5432", "PGDATABASE": "registry",
           "PGUSER": args.pg_user, "PGGSSENCMODE": "disable", "PGSSLMODE": "verify-full", "PGSSLROOTCERT": str(work / "ca.pem"),
           "PGPASSFILE": str(work / "pgpass"), "PGCONNECT_TIMEOUT": "15",
           "PGOPTIONS": "-c default_transaction_read_only=on -c statement_timeout=90000 -c search_path=pg_catalog"}
    try:
        out = subprocess.run(["psql", "-XwAt", "-v", "ON_ERROR_STOP=1", "-c", statement],
                             stdin=subprocess.DEVNULL, capture_output=True, env=env, timeout=120, check=True)
    except (OSError, subprocess.SubprocessError):
        raise Refused(failure) from None
    return out.stdout.strip()


def custom_state(args, work, site):
    digest = sql_read(args, work, site, fingerprint_query(bool(args.management_profile or args.service_profile)),
                      "Cannot confirm cp.12 database state")
    require(re.fullmatch(b"[a-f0-9]{64}", digest), "Unexpected extension tables or state")
    return digest


def probe(args, work, site, version):
    result = sql_read(args, work, site, query(version), f"Cannot confirm Harbor schema {version}")
    require(result == b"t", f"Harbor schema {version} checks failed")


class Migration(r.Cluster):
    def expected_version(self, revision):
        same_chart = self.args.source_version == TARGET
        if revision == self.args.revision or (not same_chart and revision == self.args.revision + 1):
            source = SOURCES[self.args.source_version]
            return "harbor-" + source.chart, self.args.source_version
        return super().expected_version(revision)

    def no_autoscaling(self, deployments):
        autoscalers = json.loads(self.kube("get", "horizontalpodautoscalers", "-o", "json"))
        for item in autoscalers["items"]:
            ref = item["spec"]["scaleTargetRef"]
            require(ref["kind"] != "Deployment" or ref["name"] not in deployments,
                    "Disable autoscaling for the maintenance outage")

    def shutdown(self, stopped):
        self.helm("upgrade", self.args.release, self.work / "source.tgz", "--reset-values",
                  "-f", stopped.file, *r.WAIT, timeout=1320)

    def drained(self, before, stopped):
        # Helm can return while old Pods are still terminating.
        revision = self.args.revision + 1
        deadline = time.monotonic() + 300
        while True:
            require(self.latest() == (revision, "deployed"), "Unexpected shutdown revision")
            quiet = True
            for name, wanted in before.deployments.items():
                obj = self.deployment(name)
                spec, status = obj["spec"], obj["status"]
                selector = before.manifest["Deployment", name]["spec"]["selector"]
                require(selector == spec["selector"] and selector["matchLabels"]["release"] == self.args.release
                        and r.images(obj, replicas=0) == wanted,
                        "Unexpected deployment during shutdown")
                if status.get("observedGeneration") != obj["metadata"]["generation"] or any(
                        status.get(k, 0) != 0 for k in ("replicas", "updatedReplicas", "availableReplicas",
                                                        "readyReplicas", "terminatingReplicas")):
                    quiet = False
            pods = json.loads(self.kube("get", "pods", "-l", "release=" + self.args.release, "-o", "json"))
            if quiet and not pods["items"]:
                break
            require(time.monotonic() < deadline, "Source Pods did not stop")
            time.sleep(3)
        self.stored(revision, stopped)
        self.no_autoscaling(before.deployments)
        require(self.latest() == (revision, "deployed"), "Release changed during shutdown")

    def recover(self, *args):
        raise Refused("Helm rollback is forbidden for schema transitions")


def execute(args, work):
    # Offline by default. The optional reader plan also takes the regional
    # transition lock for the whole apply, including the final DNS check.
    with transition_lock(args.apply if args.read_route else None):
        return migrate(args, work)


def migrate(args, work):
    plan, verify, before, stopped, after = build(args, work)
    reads = None
    routing = (args.read_route, args.read_source, args.read_standby, args.read_drain_seconds)
    if any(value is not None for value in routing) or args.read_access_reviewed or args.read_probe:
        require(stopped and all(routing) and args.read_source == plan["site"]["host"],
                "Read routing requires a schema migration and explicit matching site and route inputs")
        reads = read_route.connect(args.read_source, args.read_standby, args.read_route,
                                   args.read_drain_seconds, args.read_probe)
        plan["operation"] = "harbor-schema-upgrade-read-standby-v1"
        plan["readRoute"] = reads.review()
        plan["onFailure"] += " Inspect authoritative DNS and keep the last verified reader available."
    approval = r.fingerprint(plan)
    if args.apply is None:
        return {"dry_run": True, "approval": approval, "plan": plan}
    require(args.apply == approval and args.kubeconfig and args.pg_passfile and args.migration_reviewed
            and args.traffic_isolated and (reads is None or args.read_access_reviewed),
            "Require the exact plan, database credentials and migration approvals")
    with r.private_file(args.pg_passfile) as src:
        with (work / "pgpass").open("xb") as dest:
            os.fchmod(dest.fileno(), 0o600)
            dest.write(src.read())
    source = plan["source"].get("release")
    releases = [source] if source else []
    r.verify_indices(verify, *releases, plan["target"])
    site = r.Site(plan["site"]["host"], os.environ["HARBOR_USER"], Path(os.environ["HARBOR_PASSWORD_FILE"]))
    original = plan["database"]["from"]
    revision = plan["target"]["revision"]
    args.features = bool(source)  # require live Deployment and Pod profile verification
    cluster = Migration(args, work)
    cluster.acquire()
    try:
        cluster.healthy(site, args.revision, before)
        cluster.no_autoscaling(before.deployments)
        probe(args, work, plan["site"], original)
        initial = custom_state(args, work, plan["site"]) if source else None
        r.fresh(plan["checkpoint"])
        require(cluster.latest() == (args.revision, "deployed"), "Changed release before transition")
    except r.ERRORS:
        cluster.release()
        raise

    def authorize_route(expected):
        require(cluster.latest() == (expected, "deployed"), "Release changed before reader handoff")
        r.fresh(plan["checkpoint"])

    try:
        if reads:
            reads.depart(plan["readRoute"], lambda: authorize_route(args.revision))
        watcher = reads.monitor(plan["readRoute"]) if reads else nullcontext()
        with watcher as verify_reader:
            if stopped:
                if reads:
                    # Content verification and drain can outlive the original checks.
                    cluster.healthy(site, args.revision, before)
                    cluster.no_autoscaling(before.deployments)
                    probe(args, work, plan["site"], original)
                    verify_reader()
                    authorize_route(args.revision)
                cluster.shutdown(stopped)
                cluster.drained(before, stopped)
                probe(args, work, plan["site"], original)
                if source:
                    require(custom_state(args, work, plan["site"]) == initial, "Source data changed during drain")
                if reads:
                    verify_reader()
                cluster.drained(before, stopped)
                r.fresh(plan["checkpoint"])
            cluster.upgrade(after)
            cluster.healthy(site, revision, after, wait=True)
            cluster.no_autoscaling(after.deployments)
            probe(args, work, plan["site"], 190)
            if source:
                require(custom_state(args, work, plan["site"]) == initial, "Extension or artifact data changed")
            require(cluster.latest() == (revision, "deployed"), "Unexpected final revision")
        if reads:
            reads.restore(plan["readRoute"], lambda: authorize_route(revision))
            cluster.healthy(site, revision, after)
    except r.ERRORS as exc:
        detail = str(exc) if isinstance(exc, Refused) else "Could not verify cluster or database state"
        raise Refused(f"Migration interrupted. {detail}. Keep lock and fence. No Helm rollback") from None
    cluster.release()
    result = {"dry_run": False, "approval": approval, "tag": args.target_tag,
              "revision": revision, "schema": 190, "read_only": True}
    if reads:
        result["readAliasTarget"] = plan["readRoute"]["source"]
    return result


def parse(argv=None):
    cli = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    cli.add_argument("--source-version", choices=tuple(SOURCES), default=DEFAULT,
                     help="Exact installed stock Harbor release (default 2.15.5)")
    cli.add_argument("--source-release", type=Path, help="Explicit signed 2.15.5-cp.12 inventory directory")
    profile = cli.add_mutually_exclusive_group()
    profile.add_argument("--management-profile", action="store_true",
                         help="Preserve the exact cp.12 Core management and organization flags")
    profile.add_argument("--service-profile", type=Path,
                         help="Preserve management, organizations and the package and transfer mounts")
    cli.add_argument("--migration-sql", type=Path, help="Reviewed 190 SQL, required only from 2.15.x")
    cli.add_argument("--migration-181-sql", type=Path, help="Reviewed 181 SQL, only from schema 180")
    for flag in ("site", "source-chart", "chart", "target", "pg-root-ca", "receipt", "archive"):
        cli.add_argument("--" + flag, type=Path, required=True)
    for flag in ("target-tag", "release", "namespace", "namespace-uid", "context", "pg-user"):
        cli.add_argument("--" + flag, required=True)
    cli.add_argument("--revision", type=int, required=True)
    cli.add_argument("--kubeconfig", type=Path, help="Apply only")
    cli.add_argument("--pg-passfile", type=Path, help="Operator-owned 0600 libpq password file for apply")
    cli.add_argument("--migration-reviewed", action="store_true",
                     help="Confirm schema, storage, downtime, restored-data rehearsal and recovery review")
    cli.add_argument("--traffic-isolated", action="store_true", help="Confirm independent external write fence")
    cli.add_argument("--read-route", type=Path,
                     help="Enable signed read-only DNS moves. Preview also queries both sites and DNS")
    cli.add_argument("--read-source", help="Explicit primary hostname for read routing")
    cli.add_argument("--read-standby", help="Independent read-only Harbor site")
    cli.add_argument("--read-drain-seconds", type=int, help="Reader drain delay, from DNS TTL to 3600")
    cli.add_argument("--read-probe", type=Path, help="Optional private reader check JSON")
    cli.add_argument("--read-access-reviewed", action="store_true",
                     help="Confirm independent infrastructure, frozen writers and equivalent reader access")
    cli.add_argument("--apply", metavar="APPROVAL", help="Apply an exact previously reviewed plan")
    return cli.parse_args(argv)


if __name__ == "__main__":
    try:
        with tempfile.TemporaryDirectory() as folder:
            print(json.dumps(execute(parse(), Path(folder)), indent=2))
    except r.ERRORS as exc:
        sys.exit((str(exc) if isinstance(exc, Refused) else "Invalid input, connection or response")
                 + ". Keep writes isolated and inspect the release and any reader route before proceeding.")
