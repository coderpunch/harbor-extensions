"""Optional unprivileged BIND drill. Uses one private primary on loopback only."""
from contextlib import contextmanager
from dataclasses import replace
import os
from pathlib import Path
import shutil
import socket
import subprocess
import tempfile
import time
import unittest
from unittest.mock import patch

from failover import cutover
from route import Refused, Route
from test_switchover import Fixture


@contextmanager
def primary():
    if os.geteuid() == 0:
        raise RuntimeError("Use an unprivileged disposable account")
    with tempfile.TemporaryDirectory() as folder:
        work = Path(folder)
        env = {"PATH": os.environ["PATH"], "HOME": folder, "LC_ALL": "C"}
        for name in ("client", "bad"):
            path = work / name
            with path.open("xb") as out:
                path.chmod(0o600)
                subprocess.run(["tsig-keygen", "-a", "hmac-sha256", "cutover"], check=True, env=env, stdout=out)
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        route = Route("example.test", "registry.example.test", "127.0.0.1", port, 30, "cutover",
                      str(work / "client"), {"east.example.test": "1" * 64, "west.example.test": "2" * 64})
        (work / "named.conf").write_text(f"""
options {{
    listen-on port {port} {{ 127.0.0.1; }};
    listen-on-v6 {{ none; }};
    pid-file "named.pid";
    session-keyfile "session.key";
    recursion no;
    dnssec-validation no;
    empty-zones-enable no;
    notify no;
}};
controls {{}};
include "client";
zone "example.test" {{
    type primary;
    file "db.zone";
    update-policy {{ grant cutover name registry.example.test. CNAME; }};
}};
""")
        (work / "db.zone").write_text("""$TTL 30
@ IN SOA ns.example.test. root.example.test. (1 60 60 3600 30)
@ IN NS ns.example.test.
ns IN A 127.0.0.1
registry IN CNAME east.example.test.
""")
        with subprocess.Popen(["named", "-c", work / "named.conf", "-g", "-n", "1"], env=env,
                              cwd=folder, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as proc:
            try:
                for _ in range(100):
                    if proc.poll() is not None:
                        raise RuntimeError("Isolated DNS server exited during startup")
                    try:
                        route.current()
                        break
                    except Refused:
                        time.sleep(0.1)
                else:
                    raise RuntimeError("Loopback BIND was not ready")
                yield route
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        proc.kill()


def exercise(sites, route, probe):
    east, west = sites
    with patch("failover.public_get", side_effect=probe):
        for action, writer in (("promote", west), ("rollback", east)):
            plan = cutover(east, west, route, action)
            result = cutover(east, west, route, action, plan["approval"])
            if result["writer"] != writer.host or route.current() != writer.host:
                raise AssertionError("DNS and writer disagree")


available = os.geteuid() and all(shutil.which(c) for c in ("named", "tsig-keygen", "dig", "nsupdate"))


class DNS(unittest.TestCase):
    @unittest.skipUnless(available or os.getenv("HARBOR_DNS_DRILL") == "1", "needs unprivileged BIND tools")
    def test_loopback_dns(self):
        with primary() as route:
            def probe(alias, path):
                self.assertEqual(alias, route.alias)
                pin = route.certificates[route.current()]
                if path == "/v2/":
                    return 401, f'Bearer realm="https://{alias}/service/token",service="harbor-registry"', pin
                return 200, "healthy", pin

            sites = Fixture("east.example.test"), Fixture("west.example.test", True)
            exercise(sites, route, probe)
            with self.assertRaises(Refused):
                route.replace("west.example.test", "other.example.test")
            with self.assertRaises(Refused):
                replace(route, key_file=str(Path(route.key_file).with_name("bad"))).current()
            self.assertEqual(route.current(), sites[0].host)


if __name__ == "__main__":
    unittest.main()
