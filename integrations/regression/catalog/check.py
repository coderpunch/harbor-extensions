"""Verify a populated Harbor catalog, private project listings and full image contents."""
import argparse
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from contextlib import ExitStack, contextmanager
from dataclasses import asdict, dataclass, field
import hashlib
import json
import math
import os
from pathlib import Path
import sys
from threading import Barrier, Event
from time import monotonic
from unittest.mock import patch
from urllib.parse import urlsplit

import requests

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from scale import check as scale  # noqa: E402

run = scale.run
WORKERS = 16
PAGE_SIZE = 8
SMALL_KIB = 16
PROBES = 16


@dataclass(frozen=True)
class Profile:
    projects: int
    repositories_per_project: int
    tags: int
    large_mib: int
    deadline_seconds: int


PROFILES = {
    "weekly": Profile(8, 32, 4, 4, 480),
    "extended": Profile(16, 64, 8, 8, 1500),
}

# A sample covers one complete client operation including validation.
MAX_P95_MS = {"grant": 3000, "repositories": 3000, "artifacts": 3000,
              "push": 5000, "pull": 3000, "large_push": 10000, "large_pull": 8000}


@dataclass
class Project:
    name: str
    reader: tuple = field(repr=False)
    writer: tuple = field(repr=False)


@dataclass
class Repository:
    project: Project
    name: str
    images: list = field(default_factory=list, repr=False)
    grants: dict = field(default_factory=dict, repr=False)

    @property
    def path(self):
        return self.project.name + "/" + self.name


def provision(origin, admin, profile):
    def create(path, body):
        run.session.cookies.clear()
        return run.call(run.session, "POST", origin + "/api/v2.0/" + path, 201, json=body,
                        auth=("admin", admin), headers={"Origin": origin, "Sec-Fetch-Site": "same-origin"})

    def robot(project, role, actions):
        access = [{"resource": resource, "action": action} for resource, action in actions]
        body = {"name": role, "duration": 1, "level": "project",
                "permissions": [{"kind": "project", "namespace": project, "access": access}]}
        result = create("robots", body).json()
        return result["name"], result["secret"]

    projects = []
    for n in range(profile.projects):
        name = f"catalog-{n:02}"
        create("projects", {"project_name": name, "metadata": {"public": "false"}})
        reader = robot(name, "reader", [("repository", "pull"), ("repository", "list"), ("artifact", "list")])
        writer = robot(name, "writer", [("repository", "pull"), ("repository", "push")])
        projects.append(Project(name, reader, writer))
    # Each fixed-size probe spans every project, even before the catalog grows.
    return [Repository(project, f"image-{index:03}") for index in range(profile.repositories_per_project)
            for project in projects]


def inventory(response, expected, kind):
    """Check the entire requested page, including order and the server's overall count."""
    run.check(int(response.headers["X-Total-Count"]) == len(expected), "catalog total")
    if kind == "repositories":
        return [(row["name"], row["artifact_count"]) for row in response.json()]
    entries = []
    for row in response.json():
        tags = row["tags"]
        run.check(len(tags) == 1, "tag count")
        entries.append((tags[0]["name"], row["digest"]))
    return entries


class Worker:
    """No sessions cross a worker boundary. Downstream credentials are fixture-local."""

    def __init__(self, stack, origin, ca, deadline, stop):
        self.origin = origin
        self.deadline = deadline
        self.stop = stop
        self.samples = defaultdict(list)
        self.registry = scale.Client(stack, origin, ca, "")
        self.api = stack.enter_context(requests.Session())
        self.api.verify = str(ca)
        self.api.trust_env = False

    @contextmanager
    def measure(self, kind):
        started = monotonic()
        run.check(not self.stop.is_set() and started < self.deadline, "catalog deadline")
        yield
        self.samples[kind].append((monotonic() - started) * 1000)

    def get(self, path, auth, params=None, status=200):
        self.api.cookies.clear()
        return run.call(self.api, "GET", self.origin + path, status, params=params, auth=auth)

    def select(self, repo, role):
        self.registry.session.headers["Authorization"] = "Bearer " + repo.grants[role]

    def push(self, repo, index, large=False):
        self.select(repo, "writer")
        with self.measure("large_push" if large else "push"):
            self.registry.push(repo.path, index, repo.images[index], self.deadline)

    def pull(self, repo, index, large=False, by_digest=False):
        self.select(repo, "reader")
        with self.measure("large_pull" if large else "pull"):
            self.registry.pull(repo.path, index, repo.images[index], self.deadline, by_digest)

    def populate(self, repo):
        for role in ("reader", "writer"):
            with self.measure("grant"):
                params = {"service": "harbor-registry", "scope": f"repository:{repo.path}:pull,push"}
                repo.grants[role] = self.get("/service/token", getattr(repo.project, role), params).json()["token"]
        for index in range(len(repo.images)):
            self.push(repo, index)

    def pages(self, project, kind, path, expected):
        for n, start in enumerate(range(0, len(expected), PAGE_SIZE), start=1):
            params = {"page": n, "page_size": PAGE_SIZE, "sort": "name" if kind == "repositories" else "id"}
            if kind == "artifacts":
                params["with_tag"] = "true"
            with self.measure(kind):
                result = self.get("/api/v2.0/projects/" + project.name + "/repositories" + path,
                                  project.reader, params)
                rows = inventory(result, expected, kind)
                run.check(rows == expected[start:start + PAGE_SIZE], "catalog contents")

    def artifacts(self, repo):
        expected = [(f"v{i}", scale.digest(data[0])) for i, data in enumerate(repo.images)]
        self.pages(repo.project, "artifacts", "/" + repo.name + "/artifacts", expected)

    def deny(self, own, other):
        run.check(own.project.name != other.project.name, "invalid isolation test")
        path = "/api/v2.0/projects/" + other.project.name + "/repositories"
        self.get(path, own.project.reader, status=403)
        self.get(path + "/" + other.name + "/artifacts", own.project.reader, status=403)
        self.select(own, "reader")
        self.registry.call(other.path + "/manifests/v0", self.deadline, status=401)
        self.registry.call(own.path + "/blobs/uploads/", self.deadline, "POST", 401, b"")
        self.select(own, "writer")
        self.registry.call(other.path + "/blobs/uploads/", self.deadline, "POST", 401, b"")


def summarize(samples, elapsed, expected, min_rate, large_mib):
    run.check(math.isfinite(elapsed) and elapsed > 0, "elapsed")
    run.check({k: len(v) for k, v in samples.items()} == expected, "incomplete operations")
    rate = sum(expected.values()) / elapsed
    violations = [] if rate >= min_rate else ["throughput"]
    transferred = sum(expected.get(k, 0) for k in ("push", "pull")) * SMALL_KIB / 1024
    transferred += sum(expected.get(k, 0) for k in ("large_push", "large_pull")) * large_mib
    metrics = {"seconds": round(elapsed, 4), "operations_per_second": round(rate, 3),
               "payload_mib": transferred, "payload_mib_per_second": round(transferred / elapsed, 3),
               "minimum_operations_per_second": min_rate}
    for kind, values in samples.items():
        ordered = sorted(values)
        run.check(all(math.isfinite(v) and v >= 0 for v in ordered), "invalid latency")

        def percentile(p):
            return ordered[math.ceil(len(ordered) * p / 100) - 1]

        metrics[kind] = {"completed": len(values), "max_ms": round(ordered[-1], 3),
                         **{f"p{p}_ms": round(percentile(p), 3) for p in (50, 95, 99)}}
        if percentile(95) > MAX_P95_MS[kind]:
            violations.append(kind + "_p95")
    return {**metrics, "violations": violations}


def parallel(origin, ca, deadline, task):
    barrier = Barrier(WORKERS)
    stop = Event()

    def worker(number):
        try:
            with ExitStack() as stack:
                client = Worker(stack, origin, ca, deadline, stop)
                barrier.wait(timeout=min(30, max(0, deadline - monotonic())))
                task(client, number)
                return client.samples
        except Exception:
            stop.set()
            barrier.abort()
            raise

    started = monotonic()
    samples = defaultdict(list)
    with ThreadPoolExecutor(max_workers=WORKERS) as pool:
        jobs = [pool.submit(worker, n) for n in range(WORKERS)]
        for future in as_completed(jobs):
            for kind, times in future.result().items():
                samples[kind].extend(times)
    return samples, monotonic() - started


def exercise(origin, admin, ca, profile, report, deadline):
    report["stage"] = "provision"
    repos = provision(origin, admin, profile)
    first = repos[:WORKERS]

    def phase(name, task, counts, min_rate=3):
        report["stage"] = name
        samples, elapsed = parallel(origin, ca, deadline, task)
        metrics = summarize(samples, elapsed, counts, min_rate, profile.large_mib)
        report["phases"][name] = metrics
        run.check(not metrics["violations"] and monotonic() <= deadline, "catalog budget")
        return metrics

    def populate(name, batch):
        report["stage"] = "generate_" + name
        for repo in batch:
            run.check(monotonic() < deadline, "catalog deadline")
            repo.images = [scale.image(SMALL_KIB) for _ in range(profile.tags)]

        def write(client, lane):
            for repo in batch[lane::WORKERS]:
                client.populate(repo)

        phase(name, write, {"grant": len(batch) * 2, "push": len(batch) * profile.tags})

    def probe(name):
        def read(client, lane):
            repo = first[lane]
            for i in range(PROBES):
                if i % profile.tags == 0:
                    client.artifacts(repo)
                client.pull(repo, i % profile.tags, by_digest=bool(i // profile.tags % 2))

        return phase(name, read, {"artifacts": WORKERS * (PROBES // profile.tags), "pull": WORKERS * PROBES}, 5)

    populate("seed", first)
    baseline = probe("baseline")
    populate("grow", repos[WORKERS:])
    expanded = probe("expanded")
    report["throughput_ratio"] = round(expanded["operations_per_second"] / baseline["operations_per_second"], 3)
    report["stage"] = "generate_large"
    for repo in first:
        repo.images.append(scale.image(profile.large_mib * 1024))

    def large(client, lane):
        client.push(first[lane], profile.tags, large=True)
        client.pull(first[lane], profile.tags, large=True)

    phase("large", large, {"large_push": WORKERS, "large_pull": WORKERS}, 1)

    def verify(client, lane):
        if lane < profile.projects:
            project = repos[lane].project
            expected = [(r.path, len(r.images)) for r in repos if r.project == project]
            client.pages(project, "repositories", "", expected)
            client.deny(repos[lane], repos[(lane + 1) % profile.projects])
        for repo in repos[lane::WORKERS]:
            client.artifacts(repo)
            for i in range(len(repo.images)):
                client.pull(repo, i, large=i == profile.tags, by_digest=bool(i % 2))

    tags = len(repos) * profile.tags
    phase("verify", verify, {"repositories": profile.projects * math.ceil(profile.repositories_per_project / PAGE_SIZE),
                             "artifacts": sum(math.ceil(len(r.images) / PAGE_SIZE) for r in repos),
                             "pull": tags, "large_pull": WORKERS})
    report["verified"] = {"repositories": len(repos), "artifacts": tags + WORKERS,
                          "tags": tags + WORKERS, "access_denials": 5 * profile.projects}


def trial(args, report):
    profile = PROFILES[args.profile]
    with (
        patch.object(run, "ThreadingHTTPServer", scale.Ingress),
        run.fixture() as (work, env, ca, key),
        scale.registry(work, args, env, ca, key, POSTGRESQL_MAX_OPEN_CONNS="10") as (origin, admin, _),
    ):
        run.check(urlsplit(origin).hostname == run.IP, "unexpected frontend")
        exercise(origin, admin, ca, profile, report, monotonic() + profile.deadline_seconds)
        report["stage"] = "cleanup"
    report.update(stage="complete", passed=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--core", type=Path, required=True)
    parser.add_argument("--migrations", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--profile", choices=PROFILES, default="weekly")
    args = parser.parse_args()
    paths = (args.core, args.migrations, args.report)
    if (os.geteuid() == 0 or not args.core.is_file() or not args.migrations.is_dir()
            or not all(p.is_absolute() for p in paths)
            or not args.report.parent.is_dir() or os.path.lexists(args.report)):
        parser.error("Use a disposable non-root user, absolute input paths and a new absolute report path")
    os.umask(0o077)
    report = {"schema": "coderpunch.harbor/catalog-v1", "profile": args.profile, "workers": WORKERS,
              "settings": asdict(PROFILES[args.profile]), "max_p95_ms": MAX_P95_MS, "small_kib": SMALL_KIB,
              "core_sha256": hashlib.sha256(args.core.read_bytes()).hexdigest(), "stage": "startup",
              "phases": {}, "passed": False}
    started = monotonic()
    try:
        trial(args, report)
    except Exception as error:
        # API responses, robot credentials, session cookies and signed grants remain private.
        report["error_type"] = type(error).__name__
    report["total_seconds"] = round(monotonic() - started, 3)
    output = json.dumps(report, sort_keys=True)
    with args.report.open("x", encoding="utf-8") as stream:
        stream.write(output + "\n")
    print(output)
    if not report["passed"]:
        sys.exit("Catalog check failed at " + report["stage"])


if __name__ == "__main__":
    main()
