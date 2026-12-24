"""Two disposable QEMU guests. No existing machines or credentials are used."""
from contextlib import ExitStack, contextmanager
from dataclasses import replace
import argparse
import hashlib
import json
import os
import re
from pathlib import Path
import shlex
import shutil
import socket
import subprocess
import sys
import time
from unittest.mock import patch
from urllib.parse import urlsplit

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from scale import check as scale  # noqa: E402
from nodes import pool  # noqa: E402
from fixture import MANIFEST, digest, push, registry, request, run, token  # noqa: E402

REPO = "private/app"
GATEWAY = "10.0.2.100"
GUEST = "10.0.2.15"


def forward(host_port):
    """The only guest egress paths are explicit loopback TCP connections."""
    run.check(1024 <= host_port <= 65535, "Invalid port")
    return (f"guestfwd=tcp:{GATEWAY}:{host_port}-cmd:"
            f"/usr/bin/socat STDIO TCP4:127.0.0.1:{host_port}")


def guest_config(source, origin):
    """Keep host environment, paths and test-runner credentials out of the VM."""
    names = ("POSTGRESQL_PORT", "POSTGRESQL_DATABASE", "POSTGRESQL_USERNAME",
             "POSTGRESQL_PASSWORD", "POSTGRESQL_SSLMODE", "DATABASE_TYPE",
             "HARBOR_ADMIN_PASSWORD", "CORE_SECRET", "JOBSERVICE_SECRET", "RELOAD_KEY",
             "REGISTRY_CREDENTIAL_USERNAME", "REGISTRY_CREDENTIAL_PASSWORD",
             "REGISTRY_STORAGE_PROVIDER_NAME", "WITH_TRIVY", "LOG_LEVEL",
             "INTERNAL_TLS_ENABLED", "METRIC_ENABLE", "TRACE_ENABLED")
    params = {name: source[name] for name in names}
    params.update(CONFIG_PATH="/srv/conf/app.conf", KEY_PATH="/srv/key", EXT_ENDPOINT=origin,
                  POSTGRESQL_HOST=GATEWAY, PGSSLROOTCERT="/srv/ca.crt",
                  TOKEN_PRIVATE_KEY_PATH="/srv/private_key.pem", SSL_CERT_FILE="/srv/ca.crt",
                  POSTGRES_MIGRATION_SCRIPTS_PATH="/srv/migrations", PORT="8080",
                  CORE_URL=f"http://{GUEST}:8080", CORE_LOCAL_URL=f"http://{GUEST}:8080",
                  GOMAXPROCS="1", GOMEMLIMIT="384MiB")
    for name in ("_REDIS_URL_CORE", "_REDIS_URL_HARBOR", "_REDIS_URL_REG", "REGISTRY_URL"):
        run.check(urlsplit(source[name]).hostname == run.IP, "Remote backend refused")
        params[name] = source[name].replace(run.IP, GATEWAY)
    for name in ("PORTAL_URL", "JOBSERVICE_URL", "TRIVY_ADAPTER_URL", "REGISTRY_CONTROLLER_URL",
                 "TOKEN_SERVICE_URL"):
        params[name] = "http://127.0.0.1:1"
    return "".join(f"export {key}={shlex.quote(value)}\n" for key, value in params.items())


def ramdisk(work, args, source, name, origin):
    root = work / name
    for directory in ("bin", "proc", "sys", "dev", "tmp", "etc", "srv/conf"):
        (root / directory).mkdir(parents=True)
        (root / directory).chmod(0o755)
    shutil.copyfile(args.assets / "busybox", root / "bin/busybox").chmod(0o755)
    (root / "bin/sh").symlink_to("busybox")
    shutil.copyfile(HERE / "init", root / "init").chmod(0o755)
    run.local_file(root / "etc/passwd", "guest:x:10000:10000::/srv:/bin/sh\n").chmod(0o644)
    run.local_file(root / "etc/group", "guest:x:10000:\n").chmod(0o644)
    run.local_file(root / "etc/hostname", name + "\n")
    run.local_file(root / "etc/hosts", f"127.0.0.1 localhost\n{GUEST} {name}\n").chmod(0o644)
    srv = root / "srv"
    shutil.copyfile(args.core, srv / "core").chmod(0o500)
    shutil.copytree(args.migrations, srv / "migrations")
    for key, target in (("KEY_PATH", "key"), ("TOKEN_PRIVATE_KEY_PATH", "private_key.pem"),
                        ("PGSSLROOTCERT", "ca.crt")):
        shutil.copyfile(source[key], srv / target)
    run.local_file(srv / "environment", guest_config(source, origin))
    run.local_file(srv / "conf/app.conf", f"appname=Harbor\nrunmode=prod\nhttpaddr={GUEST}\n"
                   f"httpport=8080\n[prod]\nhttpaddr={GUEST}\nhttpport=8080\n")
    archive = work / (name + ".cpio")
    entries = [str(p.relative_to(root)) for p in sorted(root.rglob("*"))]
    with archive.open("xb") as output:
        subprocess.run(["cpio", "-0o", "--format=newc", "--owner=0:0", "--quiet"],
                       input=("\0".join(entries) + "\0").encode(), cwd=root,
                       stdout=output, check=True, timeout=30)
    shutil.rmtree(root)
    return archive


@contextmanager
def guest(work, args, env, source, name, origin, port):
    disk = ramdisk(work, args, source, name, origin)
    ports = (int(source["POSTGRESQL_PORT"]), urlsplit(source["_REDIS_URL_CORE"]).port,
             urlsplit(source["REGISTRY_URL"]).port)
    network = ",".join(["user", "id=private", "restrict=on", "ipv6=off",
                        f"hostfwd=tcp:{run.IP}:{port}-{GUEST}:8080", *map(forward, ports)])
    command = ["qemu-system-x86_64", "-nodefaults", "-no-user-config", "-no-reboot",
               "-accel", "tcg", "-cpu", "max", "-m", "768", "-display", "none",
               "-serial", "stdio", "-kernel", args.assets / "vmlinuz", "-initrd", disk,
               "-append", "console=ttyS0 quiet loglevel=3 panic=1",
               "-device", "virtio-net-pci,netdev=private,romfile=", "-netdev", network]
    with run.process(name, work, env, *command) as vm:
        run.ready(vm, f"http://{run.IP}:{port}/api/v2.0/ping", True, name)
        run.loopback_only(vm.pid, name)
        disk.unlink()
        console = (work / (name + ".log")).read_bytes()
        boot = re.search(rb"^boot=([0-9a-f-]{36})\r?$", console, re.MULTILINE)
        run.check(boot, "Missing guest boot record")
        print(f"PASS {name} Core is ready in an isolated QEMU VM")
        yield vm, boot.group(1)


@contextmanager
def shared(work, args, env, ca, key):
    # The existing fixture initializes database tables and keys with a local
    # bootstrap Core. Stop that process before directing traffic to the guests.
    original = run.process
    bootstrap = []
    params = {}

    @contextmanager
    def capture(name, *args, **kwargs):
        with original(name, *args, **kwargs) as process:
            if name == "core":
                bootstrap.append(process)
            yield process

    run.run("openssl", "req", "-new", "-x509", "-newkey", "rsa:2048", "-sha256",
            "-days", "1", "-nodes", "-subj", "/CN=localhost", "-addext",
            f"subjectAltName=DNS:localhost,IP:127.0.0.1,IP:{GATEWAY}",
            "-keyout", key, "-out", ca)
    with patch.object(run, "process", capture), registry(
            work, args, env, ca, key, core_started=params.update) as (_, admin, _):
        process, = bootstrap
        process.terminate()
        process.wait(timeout=15)
        yield admin, params


def cross_node(origin, admin, ca, load):
    # Match the scale test's work. TCG emulates each instruction, so use
    # separate safety deadlines, never production latency targets.
    deadline = 900 if load == "stress" else 240
    profile = replace(scale.PROFILES[load], deadline_seconds=deadline, max_push_p95_ms=20000,
                      max_pull_p95_ms=20000, min_operations_per_second=0)
    with ExitStack() as stack:
        tenants = scale.provision(stack, origin, admin, ca, profile)
        print("PASS HAProxy provisioned workload projects and verified seed images")
        scale.boundaries(tenants, 0)
        print("PASS initial cross-project and read-only denials")
        traffic = pool.Traffic()
        for _, writer, reader, _ in tenants:
            for client in (reader, writer):
                client.session.hooks["response"].append(traffic.record)
        try:
            samples, elapsed = scale.mixed(tenants, profile)
        finally:
            for _, writer, reader, _ in tenants:
                for client in (reader, writer):
                    client.session.hooks["response"].remove(traffic.record)
        metrics, violations = scale.summarize(samples, elapsed, profile)
        if violations:
            print("Failed workload limits:", ", ".join(violations))
        run.check(not violations, "Cross-node workload exceeded safety limits")
        print("PASS measured pushes and pulls within limits")
        for repo, _, reader, images in tenants:
            reader.pull(repo, profile.rounds, images[-1], time.monotonic() + 30)
        scale.boundaries(tenants, profile.rounds)
    counts = traffic.verify(metrics)
    print("PASS HAProxy routed private pushes and pulls to both guests with project isolation")
    return metrics, counts


def verify_image(origin, grant, tag, manifest):
    result = request(origin, grant, "GET", REPO + "/manifests/" + tag)
    run.check(result.content == manifest, "Manifest mismatch")
    paths = [pool.route(result)]
    doc = json.loads(manifest)
    for descriptor in [doc["config"], *doc["layers"]]:
        result = request(origin, grant, "GET", REPO + "/blobs/" + descriptor["digest"])
        data = result.content
        run.check(len(data) == descriptor["size"] and digest(data) == descriptor["digest"],
                  "Blob mismatch")
        paths.append(pool.route(result))
    return paths


def ports():
    with ExitStack() as stack:
        sockets = [stack.enter_context(socket.socket()) for _ in range(3)]
        for sock in sockets:
            sock.bind((run.IP, 0))
        return tuple(sock.getsockname()[1] for sock in sockets)


@contextmanager
def balancer(work, args, env, ca, key, origin, endpoints):
    run.local_file(work / "local.pem", ca.read_text() + key.read_text())
    config = run.local_file(work / "haproxy.cfg", pool.configuration(*endpoints))
    libs = os.pathsep.join(filter(None, (str(args.assets), env.get("LD_LIBRARY_PATH"))))
    with run.process("haproxy", work, dict(env, LD_LIBRARY_PATH=libs),
                     args.assets / "haproxy", "-db", "-f", config) as process:
        run.ready(process, origin + "/api/v2.0/ping", str(ca), "HAProxy")
        run.loopback_only(process.pid, "HAProxy")
        pool.wait(work, process, "UP")
        print("PASS HAProxy verified both Core health endpoints")
        yield process


def grant_before_loss(origin, credentials):
    # Observe grant issuance on A without steering the requests.
    for _ in range(6):
        run.session.cookies.clear()
        result = run.call(run.session, "GET", origin + "/service/token", auth=credentials, params={
            "service": "harbor-registry", "scope": f"repository:{REPO}:pull,push"})
        if pool.route(result) == "a":
            return result.json()["token"]
    raise RuntimeError("Primary issued no grant")


def lose_primary(work, process, primary, origin, grant, image):
    probes = {"verified": 0, "unavailable": 0}

    def probe():
        # Continue sampling through convergence, then fail on any outage.
        result = run.session.get(origin + "/v2/" + REPO + "/manifests/latest",
                                 headers={"Authorization": "Bearer " + grant, "Accept": MANIFEST,
                                          "User-Agent": "docker/28"},
                                 timeout=5, allow_redirects=False)
        if result.status_code in (502, 503, 504):
            probes["unavailable"] += 1
            return
        run.check(result.status_code == 200 and pool.route(result) == "b" and result.content == image,
                  "Unexpected response during failover")
        probes["verified"] += 1

    run.check(primary.poll() is None, "First VM exited before failure injection")
    before = pool.wait(work, process, "UP")
    start = time.monotonic()
    primary.kill()
    primary.wait(timeout=10)
    probe()
    down = pool.wait(work, process, "DOWN", probe)
    detection = time.monotonic() - start
    run.check(probes["verified"] and not probes["unavailable"], "Read interruption during failover")
    run.check(set(verify_image(origin, grant, "latest", image)) == {"b"}, "Failover route mismatch")
    seconds = time.monotonic() - start
    print("PASS HAProxy removed node A and node B verified the original grant and OCI content")
    return round(seconds, 3), round(detection, 3), probes, [before, down]


def exercise(work, args, env, ca, key):
    with shared(work, args, env, ca, key) as (admin, source), ExitStack() as stack:
        endpoints = ports()
        front, a, b = endpoints
        origin = f"https://{run.IP}:{front}"
        primary, boot_a = stack.enter_context(guest(work, args, env, source, "node-a", origin, a))
        peer, boot_b = stack.enter_context(guest(work, args, env, source, "node-b", origin, b))
        run.check(boot_a != boot_b, "VMs must have distinct boot IDs")
        process = stack.enter_context(balancer(work, args, env, ca, key, origin, endpoints))
        metrics, counts = cross_node(origin, admin, ca, args.profile)

        def create(path, body):
            run.session.cookies.clear()
            return run.call(run.session, "POST", origin + "/api/v2.0/" + path, 201, json=body,
                            headers={"Origin": origin, "Sec-Fetch-Site": "same-origin"},
                            auth=("admin", admin))

        create("projects", {"project_name": "private", "metadata": {"public": "false"}})
        reader = create("robots", {
            "name": "reader", "duration": 1, "level": "project",
            "permissions": [{"kind": "project", "namespace": "private",
                             "access": [{"resource": "repository", "action": "pull"}]}],
        }).json()
        image = push(origin, admin, REPO, payload=os.urandom(65536))
        run.session.cookies.clear()
        credentials = (reader["name"], reader["secret"])
        grant = grant_before_loss(origin, credentials)
        seconds, detection, probes, states = lose_primary(work, process, primary, origin, grant, image)
        run.session.cookies.clear()
        fresh = token(origin, credentials, REPO)
        result = request(origin, fresh, "GET", REPO + "/manifests/latest")
        run.check(pool.route(result) == "b" and result.content == image, "Fresh robot grant failed")
        request(origin, fresh, "POST", REPO + "/blobs/uploads/", 401, b"")
        run.session.cookies.clear()
        request(origin, token(origin, None, REPO), "GET", REPO + "/manifests/latest", 401)
        print("PASS node B authenticated robot and denied write and anonymous pull")
        run.session.cookies.clear()
        after = push(origin, admin, REPO, tag="after", payload=os.urandom(65536))
        run.session.cookies.clear()
        # Reuse A's address with a fresh guest. No HAProxy reload, control
        # command, or client configuration change may influence reentry.
        start = time.monotonic()
        _, boot_c = stack.enter_context(guest(work, args, env, source, "replacement", origin, a))
        run.check(boot_c not in (boot_a, boot_b), "Replacement did not boot independently")
        states.append(pool.wait(work, process, "UP"))
        rejoin = round(time.monotonic() - start, 3)
        seen = [set(), set(), set()]
        for _ in range(6):
            for item, backend in zip(seen, verify_image(origin, fresh, "after", after), strict=True):
                item.add(backend)
            if all(routes == set(pool.NODES) for routes in seen):
                break
        else:
            raise RuntimeError("Replacement and survivor did not both serve the full image")
        print("PASS HAProxy automatically readmitted replacement and both guests served the new image")
        run.check(peer.poll() is None and process.poll() is None, "Survivor or HAProxy exited")
        return {"schemaVersion": 2, "success": True, "guests": 2, "profile": args.profile,
                "distinctBootIDs": True, "replacementVerified": True, "metrics": metrics,
                "verifiedBlobs": 4, "denialsAfterFailure": 2, "verifiedPullSeconds": seconds,
                "loadBalancer": {"kind": "HAProxy", "traffic": counts,
                                 "healthTransitions": states,
                                 "detectionSeconds": detection, "detectionProbes": probes,
                                 "replacementReadySeconds": rejoin}}


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ("core", "migrations", "assets", "report"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--profile", choices=tuple(scale.PROFILES), default="smoke")
    args = parser.parse_args()
    inputs = (args.core, args.migrations, args.assets, args.report)
    run.check(os.geteuid() != 0 and all(p.is_absolute() for p in inputs)
              and args.report.parent.is_dir() and not os.path.lexists(args.report),
              "Use fresh absolute paths and an unprivileged user")
    os.umask(0o077)
    with run.fixture() as (work, env, ca, key):
        report = exercise(work, args, env, ca, key)
    report["core_sha256"] = hashlib.sha256(args.core.read_bytes()).hexdigest()
    report["kernel_sha256"] = hashlib.sha256((args.assets / "vmlinuz").read_bytes()).hexdigest()
    report["haproxy_sha256"] = hashlib.sha256((args.assets / "haproxy").read_bytes()).hexdigest()
    with args.report.open("x") as output:
        json.dump(report, output, sort_keys=True)
        output.write("\n")
    print(json.dumps(report, sort_keys=True))


def failure_label(exc):
    # The fixture includes the request path in a status mismatch. Keep just
    # the operation class and status numbers, never usernames, URLs or tokens.
    if isinstance(exc, RuntimeError):
        found = re.fullmatch(r"(GET|POST|PUT|HEAD|PATCH|DELETE) (\S+) returned ([1-5]\d\d), "
                             r"expected ([1-5]\d\d)", str(exc))
        if found:
            method, path, actual, expected = found.groups()
            category = next((kind for kind in ("manifests", "blobs", "robots", "projects", "token")
                             if kind in path.split("/")), "other")
            return f"{method} {category} HTTP {actual}, expected {expected}"
        if str(exc) in {"deadline", "manifest mismatch", "upload path", "blob digest",
                        "manifest digest", "blob mismatch", "Read interruption during failover",
                        "Health checks did not converge", "Unbalanced or incomplete manifest sample"}:
            return str(exc)
    return type(exc).__name__


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        # Keep generated passwords, URLs, signed grants and service logs private.
        sys.exit(f"Guest test stopped ({failure_label(exc)}). Check the last successful stage.")
