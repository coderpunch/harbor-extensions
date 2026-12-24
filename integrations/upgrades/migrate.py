#!/usr/bin/env python3
"""Plan a reviewed Harbor 2.15.5 to 2.16.0 maintenance outage. No automatic rollback."""
import argparse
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
from schema_checks import query
from switchover import Refused, require

SOURCE_CHART = "ee2a33740216ef8bd79f994b6b81fbedf0c64480ff40bb146f83475beffa9eb0"
IMAGE_LOCK = "48daba76ecbb472aa9c340647bfb397ad4ef45ae77f5ca1fa60c806913082ef6"
MIGRATION = "0ccc3259774c99435b0184f60c5ef04494972d95f10ed4d52fbd5fcbcabc6d1e"
VERSION = "app.kubernetes.io/version"
COMPONENTS = ("core", "portal", "jobservice", "registry", "exporter")
STOCK = {"core": "harbor-core", "portal": "harbor-portal", "jobservice": "harbor-jobservice",
         "exporter": "harbor-exporter", "registry": "registry-photon", "registryctl": "harbor-registryctl"}


def source_values(target, pins):
    """Reconstruct the original upstream-only HA values, including every index pin."""
    require(set(pins) == set(STOCK), "Incomplete official source inventory")
    values = deepcopy(target)
    for name, repository in STOCK.items():
        if name in ("registry", "registryctl"):
            section = values["registry"]["registry" if name == "registry" else "controller"]
        else:
            section = values[name]
        if name in r.CUSTOM:
            section["image"]["repository"] = "docker.io/goharbor/" + repository
        section["image"]["tag"] = "v2.15.5@" + pins[name]
    return values


def render_source(args, work, values, name):
    path = work / (name + ".json")
    path.write_text(json.dumps(values))
    raw = r.run("helm", "template", args.release, work / "source.tgz", "--namespace", args.namespace,
                "--is-upgrade", "-f", path)
    objects = r.resources(raw)
    return r.Render(path, values, objects, {})


def compare(versions, target):
    require(versions[VERSION] == "2.15.5" and target[VERSION] == "2.16.0", "Unexpected app version")
    versions[VERSION] = target[VERSION]


def check_transition(before, stopped, after, pins):
    """The approved charts differ only by image refs, version labels and Pod checksums."""
    expected = deepcopy(before.manifest)
    idle = deepcopy(before.manifest)
    for key, obj in expected.items():
        kind, name = key
        target = after.manifest[key]
        compare(obj["metadata"]["labels"], target["metadata"]["labels"])
        if kind != "Deployment":
            continue
        before.deployments[name] = r.images(obj)
        # This chart suppresses each PDB at zero replicas. No other resource may disappear.
        del idle["PodDisruptionBudget", name]
        idle[key]["spec"]["replicas"] = 0
        old, new = obj["spec"]["template"], target["spec"]["template"]
        compare(old["metadata"]["labels"], new["metadata"]["labels"])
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
    wanted = {k: f"docker.io/goharbor/{repository}:v2.15.5@{pins[k]}" for k, repository in STOCK.items()}
    require(len(refs) == len(STOCK) and dict(refs) == wanted, "Unexpected source images")
    require(idle == stopped.manifest, "Unexpected changes during shutdown")
    require(expected == after.manifest, "Unreviewed chart changes outside the migration allowlist")


def build(args, work):
    r.validate_identity(args)
    require(re.fullmatch(r"[a-z_][a-z_0-9]{0,62}", args.pg_user), "Invalid database probe user")
    r.snapshot(args.source_chart, work / "source.tgz", SOURCE_CHART)
    r.snapshot(args.chart, work / "harbor.tgz", r.CHART)
    r.snapshot(args.migration_sql, work / "190.sql", MIGRATION)
    anchor = r.snapshot(args.pg_root_ca, work / "ca.pem")
    pins = r.read_json(r.snapshot(r.HERE / "upstream-pins.json", work / "pins.json", IMAGE_LOCK))
    key = r.snapshot(r.HERE.parents[1] / "signing/cosign.pub", work / "cosign.pub", r.KEY)
    verify = ("--key", key, "--rekor-threshold=0", "--timestamp-threshold=0")
    target = r.inventory(args.target, work / "target", verify)
    require(target["tag"] == args.target_tag, "Signed tag does not match requested target")
    site = r.read_json(args.site)
    after = r.render(args, work, site, target, pins["target"])
    current = source_values(after.values, pins["source"])
    before = render_source(args, work, current, "current")
    maintenance = deepcopy(current)
    for component in COMPONENTS:
        maintenance[component]["replicas"] = 0
    stopped = render_source(args, work, maintenance, "stopped")
    check_transition(before, stopped, after, pins["source"])
    plan = {
        "operation": "harbor-schema-upgrade-v1", "context": args.context, "namespace": args.namespace,
        "namespaceUID": args.namespace_uid, "site": site, "release": args.release, "revision": args.revision,
        "source": {"version": "2.15.5", "chart": "1.19.5", "chartSHA256": SOURCE_CHART,
                   "values": current, "valuesSHA256": r.fingerprint(current), "deployments": before.deployments},
        "shutdown": {"revision": args.revision + 1, "replicas": 0, "temporaryPDBRemovals": 5,
                     "valuesSHA256": r.fingerprint(maintenance)},
        "target": {**target, "version": "2.16.0", "chart": "1.20.0", "chartSHA256": r.CHART,
                   "revision": args.revision + 2},
        "officialSHA256": IMAGE_LOCK, "keySHA256": r.KEY,
        "database": {"from": 181, "to": 190, "migrationSHA256": MIGRATION, "user": args.pg_user,
                     "rootCASHA256": hashlib.sha256(anchor.read_bytes()).hexdigest()},
        "checkpoint": r.checkpoint(args, site["host"], work),
        "onFailure": "Preserve the lock and external fence. Investigate or restore offline. No Helm rollback.",
    }
    return plan, verify, before, stopped, after


def probe(args, work, site, version):
    """Run a read-only SQL gate on the database endpoint taken from the approved HA values."""
    env = {"PATH": os.environ["PATH"], "HOME": str(work), "LC_ALL": "C",
           "PGHOST": site["postgres"], "PGPORT": "5432", "PGDATABASE": "registry",
           "PGUSER": args.pg_user, "PGGSSENCMODE": "disable", "PGSSLMODE": "verify-full", "PGSSLROOTCERT": str(work / "ca.pem"),
           "PGPASSFILE": str(work / "pgpass"), "PGCONNECT_TIMEOUT": "15",
           "PGOPTIONS": "-c default_transaction_read_only=on -c statement_timeout=90000 -c search_path=pg_catalog"}
    try:
        out = subprocess.run(["psql", "-XwAt", "-v", "ON_ERROR_STOP=1", "-c", query(version)],
                             stdin=subprocess.DEVNULL, capture_output=True, env=env, timeout=120, check=True)
    except (OSError, subprocess.SubprocessError):
        raise Refused(f"Cannot confirm Harbor schema {version}") from None
    require(out.stdout.strip() == b"t", f"Harbor schema {version} checks failed")


class Migration(r.Cluster):
    def expected_version(self, revision):
        if revision in (self.args.revision, self.args.revision + 1):
            return "harbor-1.19.5", "2.15.5"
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
        raise Refused("Helm rollback is forbidden across schemas")


def execute(args, work):
    plan, verify, before, stopped, after = build(args, work)
    approval = r.fingerprint(plan)
    if args.apply is None:
        return {"dry_run": True, "approval": approval, "plan": plan}
    require(args.apply == approval and args.kubeconfig and args.pg_passfile and args.migration_reviewed
            and args.traffic_isolated, "Require the exact plan, database credentials and migration approvals")
    with r.private_file(args.pg_passfile) as src:
        with (work / "pgpass").open("xb") as dest:
            os.fchmod(dest.fileno(), 0o600)
            dest.write(src.read())
    r.verify_indices(verify, plan["target"])
    site = r.Site(plan["site"]["host"], os.environ["HARBOR_USER"], Path(os.environ["HARBOR_PASSWORD_FILE"]))
    cluster = Migration(args, work)
    cluster.acquire()
    try:
        cluster.healthy(site, args.revision, before)
        cluster.no_autoscaling(before.deployments)
        probe(args, work, plan["site"], 181)
        r.fresh(plan["checkpoint"])
        require(cluster.latest() == (args.revision, "deployed"), "Changed release before shutdown")
    except r.ERRORS:
        cluster.release()
        raise
    try:
        cluster.shutdown(stopped)
        cluster.drained(before, stopped)
        probe(args, work, plan["site"], 181)
        cluster.drained(before, stopped)
        r.fresh(plan["checkpoint"])
        cluster.upgrade(after)
        cluster.healthy(site, args.revision + 2, after, wait=True)
        probe(args, work, plan["site"], 190)
        require(cluster.latest() == (args.revision + 2, "deployed"), "Unexpected final revision")
    except r.ERRORS as exc:
        detail = str(exc) if isinstance(exc, Refused) else "Could not verify cluster or database state"
        raise Refused(f"Migration interrupted. {detail}. Keep lock and fence. No Helm rollback") from None
    cluster.release()
    return {"dry_run": False, "approval": approval, "tag": args.target_tag,
            "revision": args.revision + 2, "schema": 190, "read_only": True}


def parse(argv=None):
    cli = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for flag in ("site", "source-chart", "chart", "target", "migration-sql", "pg-root-ca", "receipt", "archive"):
        cli.add_argument("--" + flag, type=Path, required=True)
    for flag in ("target-tag", "release", "namespace", "namespace-uid", "context", "pg-user"):
        cli.add_argument("--" + flag, required=True)
    cli.add_argument("--revision", type=int, required=True)
    cli.add_argument("--kubeconfig", type=Path, help="Apply only")
    cli.add_argument("--pg-passfile", type=Path, help="Operator-owned 0600 libpq password file for apply")
    cli.add_argument("--migration-reviewed", action="store_true",
                     help="Confirm schema, storage, downtime, restored-data rehearsal and recovery review")
    cli.add_argument("--traffic-isolated", action="store_true", help="Confirm independent external write fence")
    cli.add_argument("--apply", metavar="APPROVAL", help="Apply an exact previously reviewed plan")
    return cli.parse_args(argv)


if __name__ == "__main__":
    try:
        with tempfile.TemporaryDirectory() as folder:
            print(json.dumps(execute(parse(), Path(folder)), indent=2))
    except r.ERRORS as exc:
        sys.exit((str(exc) if isinstance(exc, Refused) else "Invalid input, connection or response")
                 + ". Keep traffic isolated and inspect the release before proceeding.")
