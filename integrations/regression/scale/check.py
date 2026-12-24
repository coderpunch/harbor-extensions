"""Bounded mixed OCI traffic against a new local Harbor instance. No target URL option."""
import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from contextlib import ExitStack
from dataclasses import asdict, dataclass, replace
import gzip
import hashlib
import io
import json
import math
import os
from pathlib import Path
import sys
import tarfile
import threading
from time import monotonic
from unittest.mock import patch
from urllib.parse import urlsplit

import requests

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "registry"))
from fixture import MANIFEST, digest, registry, run, token  # noqa: E402


@dataclass(frozen=True)
class Profile:
    projects: int
    rounds: int
    payload_kib: int
    pulls_per_write: int
    deadline_seconds: int
    max_push_p95_ms: int
    max_pull_p95_ms: int
    min_operations_per_second: int


PROFILES = {
    "smoke": Profile(2, 10, 64, 2, 75, 1500, 1000, 4),
    "stress": Profile(4, 40, 256, 4, 300, 3000, 2500, 8),
}


def image(kib):
    """Prepare independent, hard-to-compress layers before timing client traffic."""
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as archive:
        info = tarfile.TarInfo("file")
        info.size = kib * 1024
        archive.addfile(info, io.BytesIO(os.urandom(info.size)))
    config = json.dumps({"os": "linux", "architecture": "amd64", "config": {},
                         "rootfs": {"type": "layers", "diff_ids": [digest(raw.getvalue())]}}).encode()
    layer = gzip.compress(raw.getvalue(), compresslevel=1, mtime=0)

    def descriptor(data, kind):
        return {"mediaType": "application/vnd.oci.image." + kind, "size": len(data), "digest": digest(data)}

    manifest = json.dumps({"schemaVersion": 2, "mediaType": MANIFEST,
                           "config": descriptor(config, "config.v1+json"),
                           "layers": [descriptor(layer, "layer.v1.tar+gzip")]}).encode()
    return manifest, config, layer


class Client:
    """One project-scoped robot and one cookie jar per worker."""

    def __init__(self, stack, origin, ca, grant):
        self.origin = origin
        self.session = stack.enter_context(requests.Session())
        self.session.trust_env = False
        self.session.verify = str(ca)
        self.session.headers.update({"Authorization": "Bearer " + grant, "Accept": MANIFEST,
                                     "Origin": origin, "Sec-Fetch-Site": "same-origin", "User-Agent": "docker/28"})

    def call(self, path, deadline, method="GET", status=200, data=None, media="application/octet-stream"):
        run.check(monotonic() < deadline, "deadline")
        return run.call(self.session, method, self.origin + "/v2/" + path, status,
                        data=data, headers={"Content-Type": media})

    def push(self, repo, index, data, deadline):
        manifest, *blobs = data
        prefix = repo + "/blobs/uploads/"
        for blob in blobs:
            start = self.call(prefix, deadline, "POST", 202, b"")
            location = urlsplit(start.headers["Location"])
            # Only copy the relative upload path. Never follow a returned hostname.
            run.check(location.path.startswith("/v2/" + prefix), "upload path")
            path = location.path[4:] + "?" + location.query + "&digest=" + digest(blob)
            result = self.call(path, deadline, "PUT", 201, blob)
            run.check(result.headers["Docker-Content-Digest"] == digest(blob), "blob digest")
        result = self.call(f"{repo}/manifests/v{index}", deadline, "PUT", 201, manifest, MANIFEST)
        run.check(result.headers["Docker-Content-Digest"] == digest(manifest), "manifest digest")

    def pull(self, repo, index, data, deadline, by_digest=False):
        manifest, *blobs = data
        ref = digest(manifest) if by_digest else f"v{index}"
        result = self.call(f"{repo}/manifests/{ref}", deadline)
        run.check(result.content == manifest and result.headers["Docker-Content-Digest"] == digest(manifest),
                  "manifest mismatch")
        for blob in blobs:
            body = self.call(repo + "/blobs/" + digest(blob), deadline).content
            run.check(body == blob, "blob mismatch")


def provision(stack, origin, admin, ca, profile, prefix="team"):
    def create(path, body):
        run.session.cookies.clear()
        return run.call(run.session, "POST", origin + "/api/v2.0/" + path, 201, json=body,
                        auth=("admin", admin), headers={"Origin": origin, "Sec-Fetch-Site": "same-origin"})

    def robot(project, role, actions):
        result = create("robots", {"name": role, "duration": 1, "level": "project",
                                   "permissions": [{"kind": "project", "namespace": project, "access": [
                                       {"resource": "repository", "action": a} for a in actions]}]}).json()
        run.session.cookies.clear()
        grant = token(origin, (result["name"], result["secret"]), project + "/app")
        return Client(stack, origin, ca, grant)

    tenants = []
    for number in range(profile.projects):
        project = f"{prefix}-{number}"
        create("projects", {"project_name": project, "metadata": {"public": "false"}})
        writer = robot(project, "writer", ["pull", "push"])
        reader = robot(project, "reader", ["pull"])
        images = [image(profile.payload_kib) for _ in range(profile.rounds + 1)]
        repo = project + "/app"
        writer.push(repo, 0, images[0], monotonic() + 30)
        reader.pull(repo, 0, images[0], monotonic() + 30)
        tenants.append((repo, writer, reader, images))
    return tenants


def boundaries(tenants, index):
    for n, (repo, writer, reader, _) in enumerate(tenants):
        neighbor = tenants[n - 1][0]
        reader.call(f"{neighbor}/manifests/v{index}", monotonic() + 15, status=401)
        reader.call(repo + "/blobs/uploads/", monotonic() + 15, "POST", 401, b"")
        writer.call(neighbor + "/blobs/uploads/", monotonic() + 15, "POST", 401, b"")


def mixed(tenants, profile):
    # A reader can verify the preceding round while the next tag is being published.
    # The shared barrier also limits outstanding work to one request per worker.
    workers = 2 * profile.projects
    barrier = threading.Barrier(workers)
    started = monotonic()
    deadline = started + profile.deadline_seconds

    def worker(tenant, writing):
        repo, writer, reader, images = tenant
        samples = []
        try:
            for index in range(profile.rounds):
                barrier.wait(timeout=max(0, deadline - monotonic()))
                if writing:
                    then = monotonic()
                    writer.push(repo, index + 1, images[index + 1], deadline)
                    samples.append((monotonic() - then) * 1000)
                else:
                    for repeat in range(profile.pulls_per_write):
                        then = monotonic()
                        reader.pull(repo, index, images[index], deadline, by_digest=bool(repeat % 2))
                        samples.append((monotonic() - then) * 1000)
            return "push" if writing else "pull", samples
        except Exception:
            barrier.abort()
            raise

    result = {"push": [], "pull": []}
    with ThreadPoolExecutor(max_workers=workers) as pool:
        tasks = [pool.submit(worker, tenant, writing) for tenant in tenants for writing in (False, True)]
        for task in as_completed(tasks):
            action, samples = task.result()
            result[action].extend(samples)
    return result, monotonic() - started


def summarize(samples, elapsed, profile):
    writes = profile.projects * profile.rounds
    run.check(len(samples["push"]) == writes and len(samples["pull"]) == writes * profile.pulls_per_write,
              "incomplete operation counts")
    rate = (writes + len(samples["pull"])) / elapsed
    result = {"seconds": round(elapsed, 4), "operations_per_second": round(rate, 3),
              "payload_mib_per_second": round(rate * profile.payload_kib / 1024, 3)}
    violations = []
    for action, values in samples.items():
        values = sorted(values)

        def percentile(p):
            return values[math.ceil(len(values) * p / 100) - 1]

        result[action] = {"completed": len(values), "max_ms": round(values[-1], 3),
                          **{f"p{p}_ms": round(percentile(p), 3) for p in (50, 95, 99)}}
        if percentile(95) > getattr(profile, "max_" + action + "_p95_ms"):
            violations.append(action + "_p95")
    if elapsed > profile.deadline_seconds:
        violations.append("deadline")
    if rate < profile.min_operations_per_second:
        violations.append("throughput")
    return result, violations


class Ingress(run.ThreadingHTTPServer):
    # The fixture terminates TLS synchronously at accept(). Its default queue
    # of five would drop SYNs during eight-client bursts on Ubuntu 24.04.
    request_queue_size = 32


def baseline(origin, admin, ca, profile):
    # Keep the payload size and read/write ratio identical across both
    # concurrency levels. Use a disjoint project to avoid shared tag state.
    single = replace(profile, projects=1, rounds=20, deadline_seconds=90, min_operations_per_second=4)
    with ExitStack() as stack:
        tenants = provision(stack, origin, admin, ca, single, prefix="baseline")
        samples, elapsed = mixed(tenants, single)
        metrics, violations = summarize(samples, elapsed, single)
        repo, _, reader, images = tenants[0]
        reader.pull(repo, single.rounds, images[-1], monotonic() + 30)
    return {"settings": asdict(single), "workers": 2, "metrics": metrics, "violations": violations}


def trial(args, profile, report):
    report["stage"] = "startup"
    with (
        patch.object(run, "ThreadingHTTPServer", Ingress),
        run.fixture() as (work, env, ca, key),
        registry(work, args, env, ca, key) as (origin, admin, _),
        ExitStack() as stack,
    ):
        run.check(urlsplit(origin).hostname == run.IP, "unexpected frontend")
        if args.profile == "stress":
            report["stage"] = "baseline"
            report["baseline"] = baseline(origin, admin, ca, profile)
        report["stage"] = "provision"
        tenants = provision(stack, origin, admin, ca, profile)
        report["stage"] = "initial_permissions"
        boundaries(tenants, 0)
        report["stage"] = "mixed_traffic"
        samples, elapsed = mixed(tenants, profile)
        report["metrics"], report["violations"] = summarize(samples, elapsed, profile)
        if "baseline" in report:
            ref = report["baseline"]
            report["violations"].extend("baseline_" + v for v in ref["violations"])
            report["throughput_ratio"] = round(report["metrics"]["operations_per_second"] /
                                               ref["metrics"]["operations_per_second"], 3)
        report["stage"] = "final_verification"
        for repo, _, reader, images in tenants:
            reader.pull(repo, profile.rounds, images[-1], monotonic() + 30)
        boundaries(tenants, profile.rounds)
        report["stage"] = "cleanup"
    report["stage"] = "complete"
    report["passed"] = not report["violations"]


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--core", type=Path, required=True)
    parser.add_argument("--migrations", type=Path, required=True)
    parser.add_argument("--profile", choices=PROFILES, default="smoke")
    parser.add_argument("--report", type=Path, help="New JSON file for aggregate results")
    args = parser.parse_args()
    if os.geteuid() == 0 or not all(p.is_absolute() and p.exists() for p in (args.core, args.migrations)):
        parser.error("Use an unprivileged user and absolute paths to local inputs")
    os.umask(0o077)
    profile = PROFILES[args.profile]
    report = {"schema": "coderpunch.harbor/scale-v1", "profile": args.profile,
              "core_sha256": hashlib.sha256(args.core.read_bytes()).hexdigest(),
              "settings": asdict(profile), "workers": 2 * profile.projects, "passed": False}
    try:
        trial(args, profile, report)
    except Exception as error:
        # Responses, session cookies, upload locations and credentials are private.
        report["error_type"] = type(error).__name__
    output = json.dumps(report, sort_keys=True)
    print(output)
    if args.report:
        with args.report.open("x", encoding="utf-8") as stream:
            stream.write(output + "\n")
    if not report["passed"]:
        sys.exit("Scale check failed at " + report["stage"])


if __name__ == "__main__":
    main()
