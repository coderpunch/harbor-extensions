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
import subprocess
import sys
import time
from unittest.mock import patch
from urllib.parse import urlsplit

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from scale import check as scale  # noqa: E402
from fixture import digest, push, registry, request, run, token  # noqa: E402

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
def guest(work, args, env, source, ca, key, name):
    port = run.port()
    with run.frontend(port, ca, key) as origin:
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
            yield origin, vm, boot.group(1)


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


def cross_node(a, b, admin, ca, load):
    # Match the scale test's work. TCG emulates each instruction, so use
    # separate safety deadlines, never production latency targets.
    deadline = 900 if load == "stress" else 240
    profile = replace(scale.PROFILES[load], deadline_seconds=deadline, max_push_p95_ms=20000,
                      max_pull_p95_ms=20000, min_operations_per_second=0)
    with ExitStack() as stack:
        tenants = scale.provision(stack, a, admin, ca, profile)
        for index, (_, writer, reader, _) in enumerate(tenants):
            # Send a writer and another project's reader to B. Both
            # credentials were issued by A, reads always cross nodes.
            moved = reader if index % 2 == 0 else writer
            moved.origin = b
            moved.session.headers["Origin"] = b
        scale.boundaries(tenants, 0)
        samples, elapsed = scale.mixed(tenants, profile)
        metrics, violations = scale.summarize(samples, elapsed, profile)
        run.check(not violations, "Cross-node workload exceeded safety limits")
        for repo, _, reader, images in tenants:
            reader.pull(repo, profile.rounds, images[-1], time.monotonic() + 30)
        scale.boundaries(tenants, profile.rounds)
    print("PASS simultaneous cross-node pushes, pulls and project isolation")
    return metrics


def verify_image(origin, grant, tag, manifest):
    result = request(origin, grant, "GET", REPO + "/manifests/" + tag)
    run.check(result.content == manifest, "Manifest mismatch")
    doc = json.loads(manifest)
    for descriptor in [doc["config"], *doc["layers"]]:
        data = request(origin, grant, "GET", REPO + "/blobs/" + descriptor["digest"]).content
        run.check(len(data) == descriptor["size"] and digest(data) == descriptor["digest"],
                  "Blob mismatch")


def exercise(work, args, env, ca, key):
    with patch.object(run, "ThreadingHTTPServer", scale.Ingress), \
            shared(work, args, env, ca, key) as (admin, source), \
            guest(work, args, env, source, ca, key, "node-a") as (a, primary, boot_a), \
            guest(work, args, env, source, ca, key, "node-b") as (b, peer, boot_b):
        run.check(boot_a != boot_b, "VMs must have distinct boot IDs")
        metrics = cross_node(a, b, admin, ca, args.profile)

        def create(path, body):
            run.session.cookies.clear()
            return run.call(run.session, "POST", a + "/api/v2.0/" + path, 201, json=body,
                            headers={"Origin": a, "Sec-Fetch-Site": "same-origin"},
                            auth=("admin", admin))

        create("projects", {"project_name": "private", "metadata": {"public": "false"}})
        reader = create("robots", {
            "name": "reader", "duration": 1, "level": "project",
            "permissions": [{"kind": "project", "namespace": "private",
                             "access": [{"resource": "repository", "action": "pull"}]}],
        }).json()
        image = push(a, admin, REPO, payload=os.urandom(65536))
        run.session.cookies.clear()
        credentials = (reader["name"], reader["secret"])
        grant = token(a, credentials, REPO)
        print("PASS node A created project, robot, image and pull grant")
        run.check(primary.poll() is None, "First VM exited before failure injection")
        primary.kill()
        primary.wait(timeout=10)
        start = time.monotonic()
        verify_image(b, grant, "latest", image)
        seconds = time.monotonic() - start
        print("PASS node B served matching private OCI content after abrupt loss of node A")
        fresh = token(b, credentials, REPO)
        run.check(request(b, fresh, "GET", REPO + "/manifests/latest").content == image,
                  "Fresh robot grant could not read the original image")
        request(b, fresh, "POST", REPO + "/blobs/uploads/", 401, b"")
        request(b, token(b, None, REPO), "GET", REPO + "/manifests/latest", 401)
        print("PASS node B authenticated robot and denied write and anonymous pull")
        run.session.cookies.clear()
        after = push(b, admin, REPO, tag="after", payload=os.urandom(65536))
        run.session.cookies.clear()
        with guest(work, args, env, source, ca, key, "replacement") as (c, _, boot_c):
            run.check(boot_c not in (boot_a, boot_b), "Replacement did not boot independently")
            verify_image(c, fresh, "after", after)
            print("PASS replacement Core read the surviving node's new write using its grant")
        run.check(peer.poll() is None, "Surviving node exited")
        return {"schemaVersion": 1, "success": True, "guests": 2, "profile": args.profile,
                "distinctBootIDs": True, "replacementVerified": True, "metrics": metrics,
                "verifiedBlobs": 4, "denialsAfterFailure": 2, "verifiedPullSeconds": round(seconds, 3)}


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
    with args.report.open("x") as output:
        json.dump(report, output, sort_keys=True)
        output.write("\n")
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        # Keep generated passwords, URLs, signed grants and service logs private.
        sys.exit(f"Guest test stopped ({type(exc).__name__}). Check the last successful stage.")
