#!/usr/bin/env python3
"""Rehearse the latest trusted capture on an isolated, disposable PostgreSQL instance."""
import argparse
import json
from contextlib import contextmanager
import os
from pathlib import Path
import re
import signal
import socket
import subprocess
import sys
import tarfile
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import backup
import capture
from switchover import Refused, require
from values import hostname, read_json


def inputs(config):
    folders = {"scratch", "keyring", "receipts", "archives", "records"}
    require(set(config) == folders | {"source", "revision", "maxAgeHours"}
            and hostname(config["source"]) and re.fullmatch("[1-9][0-9]*", config["revision"])
            and type(config["maxAgeHours"]) is int and 1 <= config["maxAgeHours"] <= 168,
            "Check the expected source, revision, directories and maximum age")
    paths = {name: backup.absolute(config[name]) for name in folders}
    for name, path in paths.items():
        require(path.is_dir() and path.resolve() == path and all(
            not path.is_relative_to(other) for key, other in paths.items() if key != name),
            "Use separate real directories for recovery")
        if name != "archives":
            capture.private_dir(path)
    scratch = str(paths["scratch"])
    require(re.fullmatch("[A-Za-z0-9_./-]{1,65}", scratch), "Use a short absolute socket-safe scratch path")
    return paths


def newest(paths, config):
    # The archive directory may be writable by the file transfer service.
    # All expected digests and timestamps come from a separate trusted channel.
    selected = None
    newest_count = 0
    for path in paths["records"].iterdir():
        require(re.fullmatch(backup.HEX + r"\.json", path.name) and not path.is_symlink()
                and path.is_file() and path.stat().st_size <= 16384, "Invalid capture record or pending capture")
        item = read_json(path)
        require(set(item) == {"source", "revision", "created", "sha256", "archive"}
                and item["source"] == config["source"] and item["sha256"] == path.stem
                and type(item["created"]) is int and 0 < item["created"] <= time.time(),
                "Invalid trusted capture record")
        if selected is None or selected["created"] < item["created"]:
            selected, newest_count = item, 1
        elif selected["created"] == item["created"]:
            newest_count += 1
    require(newest_count == 1 and selected["revision"] == config["revision"]
            and time.time() - selected["created"] <= config["maxAgeHours"] * 3600,
            "Expected one fresh latest record for the approved revision")
    name = f"{selected['source']}-{selected['created']}-{selected['sha256'][:12]}.tar.gpg"
    archive = paths["archives"] / name
    require(Path(selected["archive"]).name == name and archive.is_file() and not archive.is_symlink(),
            "Missing or unexpected archive")
    return selected, archive


@contextmanager
def disposable(root):
    """Run a new database server on a private local socket, with TCP disabled."""
    require(os.geteuid() != 0, "Run recovery as an unprivileged account")
    env = {k: v for k, v in os.environ.items() if not k.startswith("PG")}
    env.update(HOME=str(root), LC_ALL="C")
    pg = root / "postgres"
    backup.execute(["initdb", "-D", pg, "--no-locale", "--encoding=UTF8", "-U", "admin",
                    "--auth-host=reject", "--auth-local=trust"], env=env, cwd=root)
    command = ["postgres", "-D", pg, "-h", "", "-k", root, "-p", "5432",
               "-c", "unix_socket_permissions=0700"]
    args = ["-h", root, "-p", "5432", "-U", "admin", "-d", "postgres"]
    quiet = dict(stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    with subprocess.Popen(command, **quiet, env=env, cwd=root) as server:
        try:
            deadline = time.monotonic() + 45
            while True:
                require(server.poll() is None and time.monotonic() < deadline,
                        "Disposable PostgreSQL server did not start")
                if not subprocess.run(["pg_isready", "-t", "1", *args], **quiet, env=env).returncode:
                    break
                time.sleep(0.2)
            backup.execute(["psql", "-Xw", "--set=ON_ERROR_STOP=1", *args, "-c",
                            "CREATE ROLE restorer NOSUPERUSER CREATEDB LOGIN"], env=env)
            service = root / "restore.conf"
            service.write_text(f"[trial]\nhost={root}\nport=5432\nuser=restorer\n")
            yield dict(serviceFile=str(service), service="trial", database="restored")
        finally:
            server.send_signal(signal.SIGINT)
            try:
                stopped = server.wait(timeout=45)
            except subprocess.TimeoutExpired:
                server.send_signal(signal.SIGQUIT)
                server.wait()
                raise Refused("Disposable server required immediate shutdown") from None
            require(stopped == 0, "Disposable server stopped unexpectedly")


def restore(config, selected, archive, root, postgres):
    settings = dict(source=config["source"], revision=config["revision"], postgres=postgres,
                    target=str(root / "restored"), scratch=str(config["scratch"]),
                    keyring=config["keyring"])
    verified = backup.validate(settings, False)
    with tempfile.TemporaryDirectory(dir=root) as temp:
        receipt = backup.recover(settings, verified, Path(temp), archive, selected["sha256"],
                                 root / "restored.json")
    require(receipt["created"] == selected["created"], "Capture timestamp mismatch")
    db = backup.Database(settings)
    capture.gate(db, "")
    records = db.query(capture.INVENTORY)
    capture.check_links(verified["target"] / "registry", records)
    return receipt, verified["target"], db, records


def run(config, apply=False, probe=None):
    paths = inputs(config)
    selected, archive = newest(paths, config)
    if probe is not None:
        import verify_capture_access
        verified_probe = verify_capture_access.settings(probe)
    if not apply:
        return dict(dry_run=True, source=selected["source"], revision=selected["revision"],
                    created=selected["created"], sha256=selected["sha256"],
                    schema=backup.RESTORE if probe is None else backup.READY)
    with tempfile.TemporaryDirectory(dir=paths["scratch"]) as folder:
        root = Path(folder)
        if probe is None:
            with disposable(root) as postgres:
                receipt, *_ = restore(config, selected, archive, root, postgres)
        else:
            receipt = verify_capture_access.prove(config, selected, archive, root, verified_probe, restore)
            backup.require_readiness(receipt)
            require(all(receipt[key] == selected[key] for key in ("source", "revision", "created", "sha256"))
                    and receipt["checks"]["image"] == verified_probe.digest
                    and receipt["checks"]["coreSHA256"] == verified_probe.coreSHA256,
                    "Access evidence differs from the selected capture or approved probe")
    require(newest(paths, config) == (selected, archive), "Capture changed during rehearsal")
    prefix = "readiness-" if probe is not None else ""
    output = paths["receipts"] / f"{prefix}{receipt['restored']}-{receipt['sha256']}.json"
    capture.record(output, receipt)
    return dict(receipt, dry_run=False, receipt=str(output))


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--probe", type=Path, help="approved private image and pinned Core for an upgrade drill")
    parser.add_argument("--apply", action="store_true", help="decrypt and restore on this disposable host")
    args = parser.parse_args()
    try:
        probe = read_json(args.probe) if args.probe else None
        require(args.probe is None or isinstance(probe, dict), "Invalid access probe configuration")
        if args.probe and args.apply:
            require({name for _, name in socket.if_nameindex()} == {"lo"},
                    "Run the access rehearsal on an isolated host with only loopback")
        result = run(read_json(args.config), args.apply, probe)
        print(json.dumps(result, sort_keys=True))
    except Refused as exc:
        sys.exit(str(exc))
    except (ValueError, KeyError, AttributeError, TypeError, OSError, EOFError, ImportError, tarfile.TarError,
            subprocess.SubprocessError):
        sys.exit("Could not verify the newest capture. Check record delivery, keys and local recovery tools")


if __name__ == "__main__":
    main()
