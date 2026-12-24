#!/usr/bin/env python3
"""Loopback end-to-end regional failover with two real Core processes and temporary DNS."""
from contextlib import ExitStack
from dataclasses import replace
import hashlib
import http.client
import json
import os
from pathlib import Path
import ssl
import sys
import tempfile
import time
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import backup
from failover import public_probe
from test_dns import exercise, primary

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "regression/availability"))
from check import LocalSite, auxiliary_health, harness, push, registry


class Region(LocalSite):
    """Map temporary loopback ports to the test zone without changing production code."""
    def __init__(self, name, origin, password_file, ca):
        super().__init__(origin, password_file, ca)
        self.origin = origin
        self.host = name

    def connect(self):
        return http.client.HTTPSConnection(self.origin.removeprefix("https://"), context=self.tls, timeout=15)

    def adapt(self, path, data):
        if path == "/systeminfo":
            harness.check(data["external_url"].rstrip("/") == self.origin, "Wrong Core identity")
            data["external_url"] = "https://" + self.host
        return data

    def __call__(self, path, *args):
        return self.adapt(path, super().__call__(path, *args))


def recovery(site, source, ca):
    # Source is a disposable Core fixture. Restore to a third, socket-only
    # PostgreSQL cluster with a separate, unprivileged database role.
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        keys = root / "keys"
        pg = root / "pg"
        for name in ("keys", "scratch", "output"):
            (root / name).mkdir(mode=0o700)
        env = dict(PATH=os.environ["PATH"], HOME=folder, GNUPGHOME=str(keys), LC_ALL="C")
        if "LD_LIBRARY_PATH" in os.environ:
            env["LD_LIBRARY_PATH"] = os.environ["LD_LIBRARY_PATH"]

        def run(*cmd):
            harness.run(*cmd, env=env, cwd=root)

        port = int((source / "postgres/postmaster.pid").read_text().splitlines()[3])
        secret = (source / "pg-secret").read_text().strip()
        service = harness.local_file(root / "services", f"""
[capture]
host=127.0.0.1
port={port}
user=postgres
password={secret}
sslmode=verify-full
sslrootcert={ca}
[drill]
host={root}
user=trial_owner
""")
        capture = dict(source=site.host, revision="7", scratch=str(root / "scratch"),
                       postgres=dict(serviceFile=str(service), service="capture", database="postgres"),
                       registry=str(source / "data/docker/registry/v2"), configuration=str(source / "conf"),
                       recipient=str(root / "public.gpg"), output=str(root / "output"))
        restore = dict(source=site.host, revision="7", scratch=capture["scratch"], keyring=str(keys),
                       postgres=dict(serviceFile=str(service), service="drill", database="recovered"),
                       target=str(root / "restored"))
        run("initdb", "-D", pg, "--no-locale", "--encoding=UTF8", "-U", "drill",
            "--auth-host=reject", "--auth-local=trust")
        run("pg_ctl", "-D", pg, "-l", root / "postgres.log", "-o", f"-h '' -k {root}", "-w", "start")
        try:
            run("psql", "-Xw", "-h", root, "-U", "drill", "-d", "postgres", "-v", "ON_ERROR_STOP=1",
                "-c", "CREATE ROLE trial_owner NOSUPERUSER CREATEDB LOGIN")
            run("gpg", "--batch", "--pinentry-mode", "loopback", "--passphrase", "", "--quick-gen-key",
                "Drill <fixture@example.invalid>", "rsa2048", "encr", "1d")
            run("gpg", "--batch", "--output", capture["recipient"], "--export")
            with tempfile.TemporaryDirectory(dir=capture["scratch"]) as work, \
                    patch.dict(os.environ, {**env, "HARBOR_USER": "admin",
                                           "HARBOR_PASSWORD_FILE": str(source / "admin")}, clear=True), \
                    patch("backup.Site", return_value=site):
                # Only translate endpoint and trust root. Use real Harbor
                # preflight, read-only probes, database and registry bytes.
                data = backup.create(capture, backup.validate(capture, True), Path(work))
            receipt = root / "receipt.json"
            with tempfile.TemporaryDirectory(dir=capture["scratch"]) as work:
                outcome = backup.recover(restore, backup.validate(restore, False), Path(work),
                                         data["archive"], data["sha256"], receipt)
            harness.check(json.loads(receipt.read_text()) == outcome, "Recovery receipt mismatch")
            harness.check((root / "restored/configuration/app.conf").read_bytes() ==
                          (source / "conf/app.conf").read_bytes(), "Configuration mismatch")
            print("PASS real fenced Core capture, encrypted dump, blobs and fresh database restore")
        finally:
            run("pg_ctl", "-D", pg, "-m", "fast", "-w", "stop")
            run("gpgconf", "--homedir", keys, "--kill", "gpg-agent")


def main():
    args = harness.arguments()
    with auxiliary_health() as health, primary() as route, ExitStack() as stack:
        sites = {}
        pins = {}
        sources = {}
        for name in ("east.example.test", "west.example.test"):
            work, env, ca, key = stack.enter_context(harness.fixture())
            pins[name] = hashlib.sha256(ssl.PEM_cert_to_DER_cert(ca.read_text())).hexdigest()
            root = work / name
            root.mkdir(mode=0o700)
            origin, admin, _ = stack.enter_context(registry(
                root, args, env, ca, key, PORTAL_URL=health, JOBSERVICE_URL=health,
                REGISTRY_CONTROLLER_URL=health))
            site = Region(name, origin, harness.local_file(root / "admin", admin), ca)
            site("/projects", "POST", {"project_name": "private", "metadata": {"public": "false"}})
            push(origin, admin, repo="private/app", tag="latest")
            sites[name] = site
            sources[name] = root, ca

        route = replace(route, certificates=pins)

        def probe(alias, path):
            harness.check(alias == route.alias, "Unexpected alias")
            site = sites[route.current()]
            return public_probe(site.connect(), alias, path)

        deadline = time.monotonic() + 35
        while not all(s("/health")["status"] == "healthy" for s in sites.values()):
            harness.check(time.monotonic() < deadline, "Disposable sites did not become healthy")
            time.sleep(0.4)
        exercise(sites.values(), route, probe)
        print("PASS signed DNS promotion, rollback, anonymous TLS health and Core identity")
        recovery(sites["west.example.test"], *sources["west.example.test"])


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        sys.exit(f"Regional drill stopped ({type(exc).__name__}). Check local prerequisites.")
