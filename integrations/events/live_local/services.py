#!/usr/bin/env python3
"""Run isolated ElasticMQ or OpenSearch integration tests without Docker."""

import argparse
import hashlib
import http.client
import os
from pathlib import Path
import pwd
import shutil
import socket
import subprocess
import tarfile
import tempfile
import time

HOST = "127.0.0.1"
ROOT = Path(__file__).resolve().parents[1]
PACKAGES = {
    "sqs": ("sha256", "6a5c51645c7e5259382989e521538295a8e4d8c99f9df528a24bb674c25dedce"),
    "opensearch": (
        "sha512",
        "fab10e54383afab359477cff622d42c9f343dc5f2e3d7c219c891ebf438622c1"
        "4d6194c38788472fbd1aafdbdf07a5335cdd62fa426617b285631e7706ae051c",
    ),
}


def prepare(service, archive, root, port, env):
    algorithm, expected = PACKAGES[service]
    if hashlib.file_digest(archive, algorithm).hexdigest() != expected:
        raise SystemExit(f"Unexpected {service} package, see README for the pinned release")
    archive.seek(0)
    if service == "sqs":
        with (root / "elasticmq.jar").open("wb") as output:
            shutil.copyfileobj(archive, output)
        (root / "local.conf").write_text(f"""
            include classpath("application.conf")
            node-address.host = "{HOST}"
            node-address.port = {port}
            rest-sqs.bind-hostname = "{HOST}"
            rest-sqs.bind-port = {port}
            rest-stats.enabled = false
            aws.region = "us-east-1"
        """)
        java = Path(os.environ["JAVA_HOME"]) / "bin/java" if "JAVA_HOME" in os.environ else "java"
        return [java, "-Xmx256m", "-XX:ActiveProcessorCount=2", "-Dconfig.file=local.conf",
                "-jar", "elasticmq.jar"]

    with tarfile.open(fileobj=archive, mode="r:gz") as tar:
        tar.extractall(path=root, filter="data")
    engine = root / "opensearch-3.3.2"
    # Isolated single-node test. CI filesystems often cross the disk watermark.
    (engine / "config/opensearch.yml").write_text(f"""cluster.name: harbor-events-test
node.name: bridge
network.host: {HOST}
http.port: {port}
transport.port: 0
discovery.type: single-node
cluster.routing.allocation.disk.threshold_enabled: false
""")
    env["OPENSEARCH_JAVA_OPTS"] = "-Xms384m -Xmx384m -XX:ActiveProcessorCount=2"
    return [engine / "bin/opensearch"]


def wait_for_service(process, service, port):
    for _ in range(300):
        if process.poll() is not None:
            raise RuntimeError(f"{service} exited during startup")
        conn = http.client.HTTPConnection(HOST, port, timeout=1)
        try:
            if service == "sqs":
                conn.request("GET", "/?Action=ListQueues&Version=2012-11-05")
            else:
                conn.request("GET", "/_cluster/health?wait_for_status=yellow&timeout=1s")
            if conn.getresponse().status == 200:
                return
        except (OSError, http.client.HTTPException):
            pass
        finally:
            conn.close()
        time.sleep(0.2)
    raise RuntimeError(f"{service} did not become ready")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("service", choices=PACKAGES)
    parser.add_argument("archive", type=Path)
    args = parser.parse_args()
    service = args.service
    with tempfile.TemporaryDirectory(prefix="harbor-test-") as tmp:
        root = Path(tmp)
        env = {"PATH": os.environ["PATH"], "HOME": tmp, "TMPDIR": tmp, "LANG": "C.UTF-8"}
        with socket.socket() as probe, args.archive.open("rb") as archive:
            probe.bind((HOST, 0))
            port = probe.getsockname()[1]
            command = prepare(service, archive, root, port, env)
        privileges = {}
        if os.geteuid() == 0:
            # OpenSearch refuses to run as root. Limit ownership to this fixture.
            user = pwd.getpwnam("nobody")
            for path in root.rglob("*"):
                os.chown(path, user.pw_uid, user.pw_gid, follow_symlinks=False)
            os.chown(root, user.pw_uid, user.pw_gid)
            privileges = dict(user=user.pw_uid, group=user.pw_gid, extra_groups=[])
        with tempfile.TemporaryFile(mode="w+") as log:
            process = subprocess.Popen(command, cwd=tmp, env=env, stdout=log, stderr=log,
                                       **privileges)
            try:
                wait_for_service(process, service, port)
                name = "TestLocalSQS" if service == "sqs" else "TestLocalOpenSearch"
                test_env = dict(os.environ, GOPROXY="off", GOSUMDB="off", GOTOOLCHAIN="local")
                test_env[f"HARBOR_TEST_{service.upper()}_PORT"] = str(port)
                subprocess.run(["go", "test", "-mod=readonly", "-tags=integration", "-count=1",
                                "-timeout=100s", "-v", "-run", f"^{name}$", "."],
                               cwd=ROOT, env=test_env, check=True)
            except Exception:
                log.seek(0)
                print(log.read()[-4000:])
                raise
            finally:
                if process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=15)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait()


if __name__ == "__main__":
    main()
