"""Exercise multiple Harbor Core processes in a disposable loopback network."""
import argparse
from contextlib import ExitStack, contextmanager
from dataclasses import asdict, replace
import hashlib
import json
import os
from pathlib import Path
import sys
from time import monotonic
from unittest.mock import patch
from urllib.parse import urlsplit

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent)]
from dispatch import Pool, dispatch  # noqa: E402
from scale import check as scale  # noqa: E402

run = scale.run
PROFILE = replace(scale.PROFILES["stress"], projects=8, rounds=14, payload_kib=128, pulls_per_write=2,
                  deadline_seconds=120, min_operations_per_second=4)
LIGHT = replace(PROFILE, projects=1, min_operations_per_second=2)


@contextmanager
def cluster(args, work, env, ca, key, settings, pool):
    # Reuse the TLS ingress, database, Redis and Distribution from the registry
    # regression. Each forwarded HTTP request gets a new backend connection.
    tls = run.frontend

    @contextmanager
    def frontend(port, cert, key, *, portal_index=None):
        pool.route(port)
        with dispatch(pool) as target, tls(target, cert, key, portal_index=portal_index) as origin:
            yield origin

    with (
        patch.object(run, "ThreadingHTTPServer", scale.Ingress),
        patch.object(run, "frontend", frontend),
        scale.registry(work, args, env, ca, key, core_started=settings.update,
                       POSTGRESQL_MAX_OPEN_CONNS="8") as (origin, admin, _),
    ):
        run.check(urlsplit(origin).hostname == run.IP, "unexpected frontend")
        yield origin, admin


@contextmanager
def replica(name, work, args, settings):
    # Start from empty process-local state. Only credentials, shared services
    # and signing material come from the first replica.
    root = work / name
    (root / "conf").mkdir(parents=True)
    port = run.port()
    local = f"http://{run.IP}:{port}"
    conf = run.local_file(root / "conf/app.conf",
                          f"appname=Harbor\nrunmode=prod\nhttpaddr={run.IP}\nhttpport={port}\n"
                          f"[prod]\nhttpaddr={run.IP}\nhttpport={port}\n")
    config = dict(settings, CONFIG_PATH=str(conf), CORE_URL=local, CORE_LOCAL_URL=local,
                  PORT=str(port), HOME=str(root), TMPDIR=str(root))
    with run.process(name, root, config, args.core) as proc:
        run.ready(proc, local + "/api/v2.0/ping", True, name)
        run.loopback_only(proc.pid, name)
        yield port, proc


def verify(tenants, index):
    for repo, _, reader, images in tenants:
        reader.pull(repo, index, images[index], monotonic() + 30)
        reader.pull(repo, index, images[index], monotonic() + 30, by_digest=True)
    if len(tenants) > 1:
        scale.boundaries(tenants, index)


def connection_counts(pool, ports):
    connected, refused = pool.counts()
    run.check(not refused and set(connected) == set(ports), "unexpected traffic distribution")
    return [connected[p] for p in ports]


def confirm_balance(counts, profile):
    # Two blob uploads (POST, PUT) and a manifest PUT per image. Each pull
    # reads one manifest and both blobs. A replay would skew the count.
    expected = profile.projects * profile.rounds * (5 + 3 * profile.pulls_per_write)
    run.check(sum(counts) == expected and max(counts) - min(counts) <= 1,
              "unexpected count or unbalanced traffic")


def measure(report, stage, tenants, pool, *ports):
    report["stage"] = stage
    profile = LIGHT if len(tenants) == 1 else PROFILE
    pool.route(*ports)
    samples, elapsed = scale.mixed(tenants, profile)
    metrics, violations = scale.summarize(samples, elapsed, profile)
    counts = connection_counts(pool, ports)
    report["phases"][stage] = {"replicas": len(ports), "workers": 2 * profile.projects,
                               "connections": counts, "metrics": metrics, "violations": violations}
    run.check(not violations, "workload budget exceeded")
    confirm_balance(counts, profile)
    verify(tenants, profile.rounds)
    connection_counts(pool, ports)
    return metrics["operations_per_second"]


def interrupt(tenants, pool, primary, secondary, proc):
    """Stop a Core after a successful upload initiation and before completion."""
    repo, writer, reader, _ = tenants[0]
    index = PROFILE.rounds + 1
    data = scale.image(PROFILE.payload_kib)
    outage = None
    pool.route(secondary)

    def after_response(response, **kwargs):
        nonlocal outage
        if outage is not None:
            return
        run.check(response.status_code == 202 and response.request.method == "POST"
                  and response.headers.get("Location"), "upload not started")
        connection_counts(pool, [secondary])
        # Keep the failed endpoint first. The dispatcher must detect the
        # refusal on the next PUT and use the survivor without a client retry.
        pool.route(secondary, primary)
        outage = monotonic()
        proc.kill()
        proc.wait(timeout=5)

    writer.session.hooks["response"].append(after_response)
    try:
        writer.push(repo, index, data, monotonic() + 30)
    finally:
        writer.session.hooks["response"].remove(after_response)
    reader.pull(repo, index, data, monotonic() + 30, by_digest=True)
    run.check(outage is not None, "lost failover hook")
    elapsed = monotonic() - outage
    connected, refused = pool.counts()
    # Four remaining upload requests and three reads. Retrying the initial
    # POST or ignoring the failure would produce a different trace.
    run.check(refused == {secondary: 1} and connected == {primary: 7}, "failover trace changed")
    run.check(elapsed < 30, "failed upload recovery budget")
    return {"refused_connections": refused[secondary], "seconds_to_verified_pull": round(elapsed, 3),
            "survivor_connections": connected[primary]}, data


def trial(args, report):
    report["stage"] = "startup"
    settings = {}
    pool = Pool()
    with (
        run.fixture() as (work, env, ca, key),
        cluster(args, work, env, ca, key, settings, pool) as (origin, admin),
        ExitStack() as stack,
    ):
        primary = int(settings["PORT"])

        def tenants(prefix, profile=PROFILE):
            report["stage"] = "provision_" + prefix
            result = scale.provision(stack, origin, admin, ca, profile, prefix)
            verify(result, 0)
            return result

        low = measure(report, "light", tenants("light", LIGHT), pool, primary)
        first = tenants("baseline")
        single = measure(report, "baseline", first, pool, primary)
        report["stage"] = "start_replica"
        with replica("second", work, args, settings) as (secondary, proc):
            pool.route(secondary)
            verify(first, PROFILE.rounds)
            current = tenants("shared")
            connection_counts(pool, [secondary])
            pool.route(primary)
            verify(current, 0)
            connection_counts(pool, [primary])
            report["grants_valid_both_directions"] = True
            dual = measure(report, "dual", current, pool, primary, secondary)
            report["stage"] = "interrupt_upload"
            report["failover"], resumed = interrupt(current, pool, primary, secondary, proc)
        pool.route(primary)
        verify(current, PROFILE.rounds)
        survivor = tenants("survivor")
        measure(report, "survivor", survivor, pool, primary)
        report["stage"] = "replacement"
        with replica("replacement", work, args, settings) as (replacement, _):
            pool.route(replacement)
            verify(survivor, PROFILE.rounds)
            repo, _, reader, _ = current[0]
            reader.pull(repo, PROFILE.rounds + 1, resumed, monotonic() + 30)
            connection_counts(pool, [replacement])
            measure(report, "rejoined", tenants("rejoined"), pool, primary, replacement)
        report["completed"] = {kind: sum(phase["metrics"][kind]["completed"]
                                         for phase in report["phases"].values())
                               for kind in ("push", "pull")}
        report["load_ratio"] = round(single / low, 3)
        report["replica_ratio"] = round(dual / single, 3)
        report["stage"] = "cleanup"
    report["stage"] = "complete"
    report["passed"] = True


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--core", type=Path, required=True)
    parser.add_argument("--migrations", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
    if (os.geteuid() == 0 or not args.core.is_file() or not args.migrations.is_dir()
            or not all(p.is_absolute() for p in vars(args).values())
            or not args.report.parent.is_dir() or os.path.lexists(args.report)):
        parser.error("Use a disposable non-root user, absolute input paths and a new absolute report path")
    os.umask(0o077)
    report = {"schema": "coderpunch.harbor/cluster-v1", "hosts": 1, "max_replicas": 2,
              "settings": {"light": asdict(LIGHT), "standard": asdict(PROFILE)},
              "core_sha256": hashlib.sha256(args.core.read_bytes()).hexdigest(),
              "phases": {}, "passed": False}
    started = monotonic()
    try:
        trial(args, report)
    except Exception as error:
        # Session details, locations, request bodies and credentials stay private.
        report["error_type"] = type(error).__name__
    report["total_seconds"] = round(monotonic() - started, 3)
    output = json.dumps(report, sort_keys=True)
    with args.report.open("x", encoding="utf-8") as stream:
        stream.write(output + "\n")
    print(output)
    if not report["passed"]:
        sys.exit("Cluster check failed at " + report["stage"])


if __name__ == "__main__":
    main()
