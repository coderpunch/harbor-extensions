#!/usr/bin/env python3
"""Run the optional SNS delivery test against temporary Moto topics and queues."""

import argparse
from importlib.metadata import version
import os
from pathlib import Path
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--audit-test", type=Path,
                        help="trusted cpaudit.test binary from the same prepared Harbor source")
    args = parser.parse_args()
    audit = args.audit_test.resolve(strict=True) if args.audit_test else None
    if audit and not (audit.is_file() and os.access(audit, os.X_OK)):
        parser.error("expected an executable cpaudit.test binary")
    if version("moto") != "5.1.20":
        raise SystemExit("Expected Moto 5.1.20, see live_local/sns.md")
    here = Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(prefix="harbor-sns-") as tmp:
        test = Path(tmp) / "events.test"
        subprocess.run(
            ["go", "test", "-c", "-mod=readonly", "-tags=integration", "-o", test, "."],
            cwd=here, check=True, env=dict(os.environ, GOPROXY="off", GOTOOLCHAIN="local"),
        )
        # Keep workstation profiles, metadata credentials, endpoint overrides
        # and proxy variables out of both the emulator and test process.
        os.environ.clear()
        os.environ.update(HOME=tmp, AWS_ACCESS_KEY_ID="fixture", AWS_SECRET_ACCESS_KEY="fixture",
                          AWS_EC2_METADATA_DISABLED="true", AWS_DEFAULT_REGION="us-east-1")
        from moto.server import ThreadedMotoServer

        server = ThreadedMotoServer(ip_address="127.0.0.1", port=0, verbose=False)
        server.start()
        try:
            host, port = server.get_host_and_port()
            if host != "127.0.0.1":
                raise SystemExit("Unexpected Moto listener")
            env = dict(os.environ, HARBOR_TEST_SNS_PORT=str(port))
            pattern = "^TestLocalSNS$"
            if audit:
                env["HARBOR_TEST_AUDIT_BINARY"] = str(audit)
                pattern = "^TestLocal(Audit)?SNS$"
            subprocess.run(
                [test, "-test.run=" + pattern, "-test.timeout=60s", "-test.v"],
                cwd=tmp, check=True, env=env,
            )
        finally:
            server.stop()


if __name__ == "__main__":
    main()
