#!/usr/bin/env python3
"""Run the Pub/Sub integration test with a pinned Google emulator on loopback."""

import argparse
import hashlib
import http.client
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tarfile
import tempfile
import time

# Google Cloud SDK rapid channel, pubsub-emulator 0.8.38.
# https://dl.google.com/dl/cloudsdk/channels/rapid/components/google-cloud-sdk-pubsub-emulator-20261106082013.tar.gz
CHECKSUM = "f55bde05f616816e44da6e237e82cd41b6e43ba0c6cdca7c479179681ebe1168"
JAR = "platform/pubsub-emulator/lib/cloud-pubsub-emulator-0.8.38-all.jar"
HOST = "127.0.0.1"


def ready(process, port):
    for _ in range(100):
        if process.poll() is not None:
            raise SystemExit("Pub/Sub emulator exited during startup")
        client = http.client.HTTPConnection(HOST, port, timeout=1)
        try:
            client.request("GET", "/v1/projects/harbor-local/topics")
            if client.getresponse().status == 200:
                return
        except (OSError, http.client.HTTPException):
            pass
        finally:
            client.close()
        time.sleep(0.1)
    raise SystemExit("Local Pub/Sub emulator did not become ready")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path, nargs="?", default=os.environ.get("PUBSUB_TGZ"),
                        help="Google Pub/Sub emulator 0.8.38 tar.gz")
    args = parser.parse_args()
    if not args.archive:
        parser.error("provide the archive path or set PUBSUB_TGZ")
    java = Path(os.environ["JAVA_HOME"]).resolve() / "bin/java" if "JAVA_HOME" in os.environ else "java"
    with tempfile.TemporaryDirectory(prefix="harbor-pubsub-") as tmp:
        jar = Path(tmp) / "emulator.jar"
        with args.archive.open("rb") as archive:
            if hashlib.file_digest(archive, "sha256").hexdigest() != CHECKSUM:
                raise SystemExit("Unexpected Pub/Sub emulator archive checksum")
            archive.seek(0)
            with tarfile.open(fileobj=archive, mode="r:gz") as tar:
                with tar.extractfile(JAR) as source, jar.open("wb") as target:
                    shutil.copyfileobj(source, target)
        with socket.socket() as probe:
            probe.bind((HOST, 0))
            port = probe.getsockname()[1]
        log = Path(tmp) / "emulator.log"
        with log.open("wb") as output:
            process = subprocess.Popen(
                [java, "-XX:ActiveProcessorCount=2", "-Xmx384m", "-jar", str(jar),
                 "--host=" + HOST, f"--port={port}", "--projects=harbor-local"],
                cwd=tmp, env={"PATH": os.environ["PATH"], "HOME": tmp},
                stdout=output, stderr=subprocess.STDOUT,
            )
        try:
            ready(process, port)
            subprocess.run(
                ["go", "test", "-mod=readonly", "-tags=integration", "-count=1",
                 "-timeout=60s", "-v", "-run=^TestLocalPubSub$", "."],
                cwd=Path(__file__).resolve().parents[1],
                env=dict(os.environ, HARBOR_TEST_PUBSUB_PORT=str(port),
                         GOPROXY="off", GOSUMDB="off", GOTOOLCHAIN="local"),
                check=True,
            )
        except (Exception, SystemExit):
            print(log.read_text(errors="replace")[-2000:], file=sys.stderr)
            raise
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()


if __name__ == "__main__":
    main()
