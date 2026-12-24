#!/usr/bin/env python3
"""Optional loopback smoke test of retirement and recovery of a disposable Linux disk."""
import argparse
from contextlib import contextmanager
import http.client
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import region_controller as control
from recover_region import Policy, evidence
from switchover import Refused, require
from test_evidence_server import publishers


def build(work, raw, assets):
    guest = work / "guest"
    for name in ("bin", "sys", "proc", "dev", "www", "etc"):
        (guest / name).mkdir(parents=True)
    shutil.copyfile(assets / "busybox", guest / "bin/busybox").chmod(0o700)
    (guest / "bin/sh").symlink_to("busybox")
    shutil.copyfile(HERE / "recovery/guest-init", guest / "init").chmod(0o700)
    files = "\n".join(str(path.relative_to(guest)) for path in sorted(guest.rglob("*"))) + "\n"
    with (work / "initrd").open("xb") as out:
        subprocess.run(["cpio", "-o", "-H", "newc", "--owner=0:0", "--quiet"],
                       input=files.encode(), cwd=guest, stdout=out, check=True)
    (work / "syslinux.cfg").write_text(
        "DEFAULT guest\nPROMPT 0\nLABEL guest\n  KERNEL vmlinuz\n  INITRD initrd\n"
        "  APPEND quiet panic=1 net.ifnames=0\n")
    with raw.open("xb") as out:
        out.truncate(40 * 1024 * 1024)
    subprocess.run(["mkfs.fat", raw], check=True)
    subprocess.run(["syslinux", "--install", raw], check=True)
    subprocess.run(["mcopy", "-i", raw, assets / "vmlinuz", work / "initrd", work / "syslinux.cfg", "::/"],
                   check=True)
    with raw.open("ab") as out:
        out.write(bytes(512))


@contextmanager
def guest(root, host, role):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    args = [sys.executable, "-I", "-B", HERE / "region_controller.py", "--root", root, "start",
            "--memory-mib", "768", "--port", str(port), "--accel", "tcg"]
    proc = subprocess.Popen(args)
    try:
        end = time.monotonic() + 120
        while True:
            require(proc.poll() is None and time.monotonic() < end, "Guest failed to start")
            # Marker only, no credentials. Both guests have restricted networking.
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=1)
            try:
                conn.request("GET", "/status")
                with conn.getresponse() as response:
                    actual, mode, boot, marker = response.read(256).decode().split()
                require((actual, mode) == (host, role), "Guest identity changed")
                break
            except (OSError, http.client.HTTPException):
                time.sleep(0.2)
            finally:
                conn.close()
        yield boot, marker
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=12)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


def run(work, assets):
    source, target = work / "source", work / "target"
    source.mkdir(mode=0o700)
    target.mkdir(mode=0o700)
    build(work, source / "active.raw", assets)
    with publishers() as (endpoints, paths):
        policy = Policy(journal=work, **endpoints)
        # The workload is a disk marker. No live Harbor or DNS is configured here.
        plan = dict(schema=control.SCHEMA, source="east.example.test", target="west.example.test",
                    ticket=os.urandom(32).hex(), manifests=1, dns={"alias": "registry.example.test"},
                    created=int(time.time()), until=int(time.time()) + 600,
                    inventory=control.digest("disposable marker"), policy=policy.describe())
        approval = control.digest(plan)
        control.save(work / "plan.json", dict(plan=plan, approval=approval))
        plan = control.approved(work / "plan.json", approval)
        control.enroll(source, plan["source"])
        with guest(source, plan["source"], "writer") as (original, marker):
            require(original == marker, "Source did not persist boot marker")
            control.arm(source, plan, approval)
            try:
                control.retire(source, plan, approval)
            except Refused as exc:
                require(str(exc).startswith("Restart blocked. Stop the active VM"), "Wrong fence rejection")
            else:
                raise Refused("Sealed while source was running")
            require(not (source / "cut.json").exists(), "Live disk received a checkpoint")
        result = subprocess.run([sys.executable, "-I", "-B", HERE / "region_controller.py",
                                 "--root", source, "start", "--port", "9443", "--accel", "tcg"],
                                timeout=8, capture_output=True)
        require(result.returncode != 0 and b"retired" in result.stderr, "Restart block failed")
        print("PASS source wrote a disk marker and an active QEMU lease prevented sealing")
        cut = control.retire(source, plan, approval)
        control.publish(source, plan, approval, "fence", paths["fence"], False)
        require(evidence(policy, plan, approval) is None, "One witness authorized a decision")
        control.install(target, plan, approval, source, control.digest(cut))
        with guest(target, plan["target"], "standby") as (boot, marker):
            require(original == marker and boot != original, "Standby lost marker or original guest still running")
            control.publish(source, plan, approval, "fence", paths["fence"], False)
            control.publish(target, plan, approval, "replica", paths["replica"], False)
            result = evidence(policy, plan, approval)
            require(result and result["watermark"] == 1, "Witnesses disagreed")
        print("PASS standby read the original marker, fresh pinned witnesses agreed on the sealed disk")
        try:
            control.publish(target, plan, approval, "replica", paths["replica"], False)
        except (OSError, Refused):
            require(not (paths["replica"] / (approval + ".json")).exists(), "Stale evidence retained")
        else:
            raise Refused("Stopped standby authorized promotion")
        print("PASS stopped standby withdrew its evidence")
        return dict(schema="coderpunch.harbor/appliance-trial-v1", success=True,
                    workload="synthetic Linux disk marker", accelerator="tcg",
                    diskBytes=(source / "base.raw").stat().st_size, pinnedWitnesses=2,
                    distinctBoots=True, markerVerified=True, activeSealDenied=True,
                    sourceRestartDenied=True, oneSidedBlocked=True, stoppedEvidenceWithdrawn=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--assets", type=Path, required=True)
    parser.add_argument("--report", type=Path, help="New absolute path for aggregate results")
    options = parser.parse_args()
    if options.report and (not options.report.is_absolute() or os.path.lexists(options.report)):
        parser.error("Use a new absolute report file")
    if os.geteuid() == 0 or not options.assets.is_absolute():
        parser.error("Use a non-root user and absolute path to verified assets")
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as tmp:
        report = run(Path(tmp).resolve(), options.assets)
    if options.report:
        with options.report.open("x") as out:
            json.dump(report, out, sort_keys=True)
            out.write("\n")
