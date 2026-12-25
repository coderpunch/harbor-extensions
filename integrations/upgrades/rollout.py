#!/usr/bin/env python3
"""Review a signed Harbor image update offline. Apply only an approved same-base plan."""
import argparse
from copy import deepcopy
from dataclasses import dataclass
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import time
import uuid

import yaml

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "availability"))
from switchover import Refused, Site, confirm_fence, preflight, require
from feature_profile import CHART, chart_bytes, compile_profile
from values import CUSTOM, DNS_LABEL, OFFICIAL, generate, read_json


KEY = "6cae730eec24cb11d80747147e3565413812cd07d367c9c874cf92f0a7f31341"
MAX_AGE = 24 * 3600
LOCK = "harbor-extensions-upgrade-lock"
WAIT = ("--no-hooks", "--wait", "--timeout", "20m", "--history-max", "0")
ERRORS = (Refused, ValueError, TypeError, KeyError, IndexError, AttributeError, OSError,
          yaml.YAMLError, http.client.HTTPException)


def run(*command, timeout=90):
    # Keep kubeconfig out of offline renders. Ignore Helm API overrides and driver settings.
    env = {k: v for k, v in os.environ.items() if not k.startswith("HELM_")}
    env["KUBECONFIG"] = os.devnull
    try:
        result = subprocess.run(command, env=env, capture_output=True, stdin=subprocess.DEVNULL,
                                timeout=timeout, check=True)
    except (OSError, subprocess.SubprocessError):
        # CLI errors may include registry credentials, rendered secrets, or kubeconfig details.
        raise Refused(f"{command[0]} {command[1]} failed or timed out") from None
    return result.stdout


def fingerprint(data):
    return hashlib.sha256(json.dumps(data, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def snapshot(source, dest, checksum=None):
    data = source.read_bytes()
    if checksum:
        require(hashlib.sha256(data).hexdigest() == checksum, f"Unexpected {dest.name} checksum")
    dest.write_bytes(data)
    return dest


def private_file(path):
    f = os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb")
    info = os.fstat(f.fileno())
    if (info.st_uid != os.geteuid() or not stat.S_ISREG(info.st_mode)
            or stat.S_IMODE(info.st_mode) != 0o600):
        f.close()
        raise Refused("Expected an operator-owned regular file with mode 0600")
    return f


def fresh(receipt):
    now = int(time.time())
    require(type(receipt["created"]) is int and type(receipt["restored"]) is int
            and now - MAX_AGE <= receipt["created"] <= receipt["restored"] <= now,
            "Restore checkpoint is too old or has invalid timestamps")


def checkpoint(args, host, work):
    from backup import require_readiness

    with private_file(args.receipt) as source:
        receipt_file = work / "receipt.json"
        receipt_file.write_bytes(source.read())
    receipt = read_json(receipt_file)
    require(isinstance(receipt, dict) and receipt.get("source") == host
            and receipt.get("revision") == str(args.revision),
            "Restore receipt does not match this site and revision")
    require_readiness(receipt)
    fresh(receipt)
    with private_file(args.archive) as archive:
        require(os.fstat(archive.fileno()).st_size > 0
                and hashlib.file_digest(archive, "sha256").hexdigest() == receipt["sha256"],
                "Backup archive does not match the restored checkpoint")
    return receipt


def inventory(directory, work, verify, upstream="v2.16.0"):
    work.mkdir()
    blob = snapshot(directory / "release.json", work / "release.json")
    bundle = snapshot(directory / "release.sigstore.json", work / "release.sigstore.json")
    run("cosign", "verify-blob", *verify, "--bundle", bundle, blob)
    data = read_json(blob)
    require(data["upstream"] == upstream and re.fullmatch(r"[0-9a-f]{40}", data["commit"]),
            "Unsupported upstream or commit")
    pins = {}
    for name in CUSTOM:
        image = data["images"][name]
        require(image["image"] == "ghcr.io/coderpunch/harbor-" + name, "Unexpected image repository")
        pins[name] = image["digest"]
    return {"tag": data["tag"], "commit": data["commit"], "images": pins,
            "inventorySHA256": hashlib.sha256(blob.read_bytes()).hexdigest()}


def verify_indices(verify, *releases):
    for release in releases:
        for name, digest in release["images"].items():
            ref = "ghcr.io/coderpunch/harbor-" + name + "@" + digest
            run("cosign", "verify", *verify, ref)
            for predicate in ("https://slsa.dev/provenance/v1", "https://spdx.dev/Document"):
                run("cosign", "verify-attestation", *verify, "--type", predicate, ref)


def resources(raw):
    result = {}
    for obj in yaml.safe_load_all(raw):
        if obj is None:
            continue
        ident = obj["kind"], obj["metadata"]["name"]
        require(ident not in result, "Duplicate rendered resource")
        result[ident] = obj
    return result


def images(deployment, replicas=3):
    spec = deployment["spec"]
    pod = spec["template"]["spec"]
    require(spec["replicas"] == replicas and spec.get("strategy", {}).get("type", "RollingUpdate") == "RollingUpdate"
            and not spec.get("paused") and not pod.get("initContainers"), "Unexpected deployment strategy")
    return [(c["name"], c["image"]) for c in pod["containers"]]


def volume_source(volume):
    """Canonicalize only the defaults applied to these pinned chart volumes."""
    # The chart emits a null secret for ca-download when using an external
    # ingress certificate. A volume with no source defaults to emptyDir.
    if volume == {"name": "ca-download", "secret": None}:
        return {"name": "ca-download", "emptyDir": {}}
    normalized = dict(volume)
    for kind in ("secret", "configMap"):
        if isinstance(volume.get(kind), dict):
            normalized[kind] = {"defaultMode": 0o644, **volume[kind]}
    return normalized


def feature_spec(pod):
    """Compare actual extension settings without fetching any Secret payload."""
    spec = pod["spec"]
    annotations = pod["metadata"].get("annotations", {})
    containers = []
    for container in spec["containers"]:
        fields = {key: container.get(key, [])
                  for key in ("name", "image", "command", "args", "env", "envFrom")}
        # The chart renders an empty job-logs subPath as YAML null. Kubernetes
        # omits that zero-value field when reading a Deployment or Pod back.
        fields["volumeMounts"] = [
            {k: v for k, v in mount.items() if k != "subPath" or v not in (None, "")}
            for mount in container.get("volumeMounts", [])
        ]
        containers.append(fields)
    return {
        "flags": annotations.get("checksum/cp-flags"),
        "volumes": [volume_source(volume) for volume in spec.get("volumes", [])],
        "containers": containers,
        "init": bool(spec.get("initContainers")),
        "reader": {k: spec.get("securityContext", {}).get(k) for k in ("runAsUser", "fsGroup")},
        "token": spec.get("automountServiceAccountToken"),
    }


@dataclass
class Render:
    file: Path
    values: dict
    manifest: dict
    deployments: dict


def render(args, work, site, release, official, features=None):
    values = generate(site, release["tag"], {**release["images"], **official}, features=features)
    path = work / (release["tag"] + ".json")
    path.write_text(json.dumps(values))
    raw = run("helm", "template", args.release, work / "harbor.tgz", "--namespace", args.namespace,
              "--is-upgrade", "-f", path)
    manifest = resources(raw)
    deployments = {name: images(obj) for (kind, name), obj in manifest.items() if kind == "Deployment"}
    refs = [item for group in deployments.values() for item in group]
    upstream = {"registry": "registry-photon", "registryctl": "harbor-registryctl",
                "exporter": "harbor-exporter"}
    wanted = {k: f"docker.io/goharbor/{upstream[k]}:v2.16.0@{official[k]}" for k in OFFICIAL}
    wanted.update({k: f"ghcr.io/coderpunch/harbor-{k}:{release['tag']}@{release['images'][k]}" for k in CUSTOM})
    require(len(deployments) == 5 and len(refs) == 6 and dict(refs) == wanted, "Unexpected HA images")
    release["deployments"] = deployments
    release["valuesSHA256"] = fingerprint(values)
    return Render(path, values, manifest, deployments)


def check_delta(before, after):
    # Exact structural comparison also rejects Secret rotation and migration Jobs.
    expected = deepcopy(before.manifest)
    for name, containers in after.deployments.items():
        pod = expected["Deployment", name]["spec"]["template"]["spec"]
        for container in pod["containers"]:
            if container["name"] in CUSTOM:
                container["image"] = dict(containers)[container["name"]]
    require(after.manifest == expected, "Rendered changes outside the three approved images")


def validate_identity(args):
    require(re.fullmatch(DNS_LABEL, args.release) and len(args.release) <= 53
            and re.fullmatch(DNS_LABEL, args.namespace) and args.revision > 0
            and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:/@-]*", args.context)
            and str(uuid.UUID(args.namespace_uid)) == args.namespace_uid, "Invalid deployment identity")


def build(args, work):
    validate_identity(args)
    features = None
    chart = work / "harbor.tgz"
    if args.features:
        features = read_json(args.features)
        profile = compile_profile(features)
        chart.write_bytes(chart_bytes(args.chart, profile))
    else:
        snapshot(args.chart, chart, CHART)
    key = snapshot(HERE.parents[1] / "signing/cosign.pub", work / "cosign.pub", KEY)
    verify = ("--key", key, "--rekor-threshold=0", "--timestamp-threshold=0")
    current = inventory(args.current, work / "current", verify)
    target = inventory(args.target, work / "target", verify)
    require(target["tag"] == args.target_tag, "Signed tag does not match requested target")
    site, official = read_json(args.site), read_json(args.official)
    require(set(official) == set(OFFICIAL), "Expected only the three upstream image pins")
    before = render(args, work, site, current, official, features)
    after = render(args, work, site, target, official, features)

    def version(release):
        return tuple(map(int, release["tag"].split("-cp.")[1].split(".")))

    require(version(target) > version(current), "Target must be a newer build of the same upstream")
    require(current["images"] != target["images"], "No image update")
    check_delta(before, after)
    plan = {"operation": "harbor-image-upgrade-v1", "context": args.context, "namespace": args.namespace,
            "namespaceUID": args.namespace_uid, "release": args.release, "revision": args.revision,
            "site": site, "chartSHA256": CHART, "keySHA256": KEY, "current": current, "target": target,
            "checkpoint": checkpoint(args, site["host"], work),
            "onFailure": "rollback to reviewed revision if state is known, keep traffic fenced"}
    if features is not None:
        plan["features"] = features
        plan["preparedChartSHA256"] = hashlib.sha256(chart.read_bytes()).hexdigest()
    return plan, verify, before, after


class Cluster:
    def __init__(self, args, work):
        self.args, self.work = args, work
        self.owner = str(uuid.uuid4())
        self.uid = None

    def helm(self, *cmd, timeout=90):
        a = self.args
        return run("helm", *cmd, "--kubeconfig", a.kubeconfig, "--kube-context", a.context,
                   "--namespace", a.namespace, timeout=timeout)

    def kube(self, *cmd, timeout=90):
        a = self.args
        return run("kubectl", *cmd, "--kubeconfig", a.kubeconfig, "--context", a.context,
                   "--namespace", a.namespace, timeout=timeout)

    def identity(self):
        ns = json.loads(self.kube("get", "namespace", self.args.namespace, "-o", "json"))
        require(ns["metadata"]["uid"] == self.args.namespace_uid and ns["status"]["phase"] == "Active",
                "Wrong cluster or inactive namespace")

    def patch_owner(self, old, new):
        patch = [{"op": "test", "path": "/metadata/uid", "value": self.uid},
                 {"op": "test", "path": "/data/owner", "value": old},
                 {"op": "replace", "path": "/data/owner", "value": new}]
        self.kube("patch", "configmap", LOCK, "--type=json", "-p", json.dumps(patch))

    def acquire(self):
        self.identity()
        raw = self.kube("get", "configmap", LOCK, "--ignore-not-found", "-o", "json")
        if raw.strip():
            obj = json.loads(raw)
            require(obj["data"]["owner"] == "", "Upgrade lock occupied. Check the previous operation")
            self.uid = obj["metadata"]["uid"]
            self.patch_owner("", self.owner)
        else:
            created = self.kube("create", "configmap", LOCK, "--from-literal=owner=" + self.owner,
                                "-o", "json")
            self.uid = json.loads(created)["metadata"]["uid"]

    def owned(self):
        self.identity()
        obj = json.loads(self.kube("get", "configmap", LOCK, "-o", "json"))
        require(obj["metadata"]["uid"] == self.uid and obj["data"]["owner"] == self.owner,
                "Lost the upgrade lock")

    def release(self):
        self.owned()
        self.patch_owner(self.owner, "")

    def expected_version(self, revision):
        return "harbor-1.20.0", "2.16.0"

    def latest(self):
        self.owned()
        rows = json.loads(self.helm("history", self.args.release, "--max", "1", "-o", "json"))
        require(len(rows) == 1 and type(rows[0]["revision"]) is int
                and (rows[0]["chart"], rows[0]["app_version"]) == self.expected_version(rows[0]["revision"]),
                "Unexpected Helm chart or history")
        return rows[0]["revision"], rows[0]["status"]

    def stored(self, revision, expected):
        extra = (self.args.release, "--revision", str(revision))
        values = json.loads(self.helm("get", "values", *extra, "-o", "json"))
        require(fingerprint(values) == fingerprint(expected.values), "Helm values drifted")
        require(resources(self.helm("get", "manifest", *extra)) == expected.manifest,
                "Stored manifests differ from trusted chart render")

    def deployment(self, name):
        deployment = json.loads(self.kube("get", "deployment", name, "-o", "json"))
        metadata = deployment["metadata"]
        annotations = metadata["annotations"]
        require(not metadata.get("deletionTimestamp")
                and annotations["meta.helm.sh/release-name"] == self.args.release
                and annotations["meta.helm.sh/release-namespace"] == self.args.namespace,
                "Deployment ownership changed or deletion in progress")
        return deployment

    def feature_replicas(self, template, deployment, wait):
        expected = feature_spec(template["spec"]["template"])
        selector = template["spec"]["selector"]
        require(deployment["spec"]["selector"] == selector
                and feature_spec(deployment["spec"]["template"]) == expected,
                "Unexpected feature configuration in deployment")
        labels = ",".join(f"{k}={v}" for k, v in sorted(selector["matchLabels"].items()))
        # Rollout status can complete before the last old Pod has terminated.
        deadline = time.monotonic() + 180
        while True:
            pods = json.loads(self.kube("get", "pods", "-l", labels, "-o", "json"))["items"]
            if not any(p["metadata"].get("deletionTimestamp") for p in pods):
                break
            require(wait and time.monotonic() < deadline, "Feature rollout still has terminating Pods")
            time.sleep(3)
        require(len(pods) == template["spec"]["replicas"], "Unexpected number of feature replicas")
        for pod in pods:
            status = pod["status"]
            require(status["phase"] == "Running"
                    and any(c["type"] == "Ready" and c["status"] == "True" for c in status["conditions"])
                    and feature_spec(pod) == expected, "Feature replica not ready or configuration drifted")

    def healthy(self, site, revision, expected, wait=False):
        require(self.latest() == (revision, "deployed"), "Unexpected deployed revision or status")
        self.stored(revision, expected)
        for name, wanted in expected.deployments.items():
            if wait:
                self.kube("rollout", "status", "deployment/" + name, "--timeout=180s", timeout=200)
            deployment = self.deployment(name)
            state = deployment["status"]
            metadata = deployment["metadata"]
            require(images(deployment) == wanted
                    and state["observedGeneration"] == metadata["generation"]
                    and all(state[k] == 3 for k in ("replicas", "updatedReplicas", "availableReplicas",
                                                     "readyReplicas"))
                    and not state.get("unavailableReplicas"), "Workload unhealthy or image drift detected")
            if getattr(self.args, "features", None) and any(key in CUSTOM for key, _ in wanted):
                self.feature_replicas(expected.manifest["Deployment", name], deployment, wait)
        flags = self.args.release + "-cp-flags"
        if ("ConfigMap", flags) in expected.manifest:
            live = json.loads(self.kube("get", "configmap", flags, "-o", "json"))
            require(live["data"] == expected.manifest["ConfigMap", flags]["data"]
                    and not live.get("binaryData"), "Portal feature flags drifted")
        require(preflight(site), "Harbor must stay read-only throughout the update")
        confirm_fence(site)
        require(self.latest() == (revision, "deployed"), "Release changed during validation")

    def upgrade(self, target):
        self.helm("upgrade", self.args.release, self.work / "harbor.tgz", "--reset-values", "-f",
                  target.file, *WAIT, timeout=1320)

    def recover(self, site, before, after):
        revision = self.args.revision
        latest = self.latest()
        if latest == (revision, "deployed"):
            self.healthy(site, revision, before)
            return "No new Helm revision. Previous version passed health checks"
        require(latest in ((revision + 1, "failed"), (revision + 1, "deployed")),
                "Uncertain Helm state. Automatic rollback blocked")
        self.stored(revision, before)
        self.stored(revision + 1, after)
        require(self.latest() == latest, "Release changed before rollback")
        self.helm("rollback", self.args.release, str(revision), *WAIT, timeout=1320)
        self.healthy(site, revision + 2, before, wait=True)
        return "Rolled back to the reviewed images and checked recovery"


def execute(args, work):
    plan, verify, before, after = build(args, work)
    approval = fingerprint(plan)
    if args.apply is None:
        return {"dry_run": True, "approval": approval, "plan": plan}
    require(args.apply == approval and args.rollback_compatible and args.kubeconfig,
            "Apply requires exact approval, kubeconfig and confirmed rollback compatibility")
    verify_indices(verify, plan["current"], plan["target"])
    site = Site(plan["site"]["host"], os.environ["HARBOR_USER"], Path(os.environ["HARBOR_PASSWORD_FILE"]))
    cluster = Cluster(args, work)
    cluster.acquire()
    try:
        cluster.healthy(site, args.revision, before)
        fresh(plan["checkpoint"])
    except ERRORS:
        cluster.release()
        raise
    # No unconditional unlock. An interrupted operation or unverified recovery
    # must be reconciled by an operator before a new plan can run.
    try:
        cluster.upgrade(after)
        cluster.healthy(site, args.revision + 1, after, wait=True)
    except ERRORS as failure:
        try:
            recovery = cluster.recover(site, before, after)
        except ERRORS:
            raise Refused("Update failed. Recovery unconfirmed. Inspect release and lock manually") from None
        cluster.release()
        detail = str(failure) if isinstance(failure, Refused) else "Invalid response or connection failure"
        raise Refused(f"Update failed. {detail}. {recovery}") from None
    cluster.release()
    return {"dry_run": False, "approval": approval, "tag": args.target_tag,
            "revision": args.revision + 1, "read_only": True}


def parse(argv=None):
    cli = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for flag in ("site", "official", "chart", "current", "target", "receipt", "archive"):
        cli.add_argument("--" + flag, type=Path, required=True)
    for flag in ("target-tag", "release", "namespace", "namespace-uid", "context"):
        cli.add_argument("--" + flag, required=True)
    cli.add_argument("--revision", type=int, required=True)
    cli.add_argument("--features", type=Path, help="Same reviewed feature profile as installation")
    cli.add_argument("--kubeconfig", type=Path, help="Explicit trusted kubeconfig for apply")
    cli.add_argument("--rollback-compatible", action="store_true",
                     help="Confirm migration review, compatible persistent state and rollback approval")
    cli.add_argument("--apply", metavar="APPROVAL", help="Apply the exact reviewed offline plan")
    return cli.parse_args(argv)


if __name__ == "__main__":
    try:
        with tempfile.TemporaryDirectory() as tmp:
            print(json.dumps(execute(parse(), Path(tmp)), indent=2))
    except ERRORS as exc:
        sys.exit((str(exc) if isinstance(exc, Refused) else "Invalid input, connection or response")
                 + ". Keep traffic isolated and inspect site state.")
