#!/usr/bin/env python3
"""Fence and replicate a single self-contained Harbor appliance on dedicated Linux hosts."""
import argparse
from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import secrets
import stat
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from evidence_server import private_directory, private_file
from recover_region import HEX, SCHEMA, digest, valid_time
from route import dns_name
from switchover import Refused, require
from witness import distinct

QEMU = "qemu-system-x86_64"
PLAN_FIELDS = {"plan", "source", "target", "inventory"}
CUT_FIELDS = PLAN_FIELDS | {"state", "incident", "fenced_at", "watermark"}


@contextmanager
def directory(path, *, lock=False):
    require(path.is_absolute() and path.resolve() == path, "Use an absolute non-symlink directory")
    fd = os.open(path, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW)
    try:
        private_directory(fd)
        if lock:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield fd
    finally:
        os.close(fd)


@contextmanager
def regular(path, writable=False):
    require(path.is_absolute() and path.resolve() == path, "Use an absolute non-symlink file")
    flags = os.O_RDWR if writable else os.O_RDONLY
    fd = os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        private_file(os.fstat(fd))
        yield fd
    finally:
        os.close(fd)


def read(path):
    with regular(path) as fd:
        raw = os.read(fd, 16385)
        require(len(raw) <= 16384 and len(raw) == os.fstat(fd).st_size, "Invalid metadata length")
        data = json.loads(raw.decode("utf-8"), object_pairs_hook=distinct)
        require(isinstance(data, dict), "Invalid metadata")
        return data


def save(path, data, *, replace=False):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as output:
        # A failed write leaves an unreferenced private temporary file.
        output.write(json.dumps(data, ensure_ascii=False, allow_nan=False).encode())
        output.flush()
        os.fsync(output.fileno())
    if replace:
        os.replace(output.name, path)
    else:
        os.link(output.name, path)
        os.unlink(output.name)
    with directory(path.parent) as fd:
        os.fsync(fd)


def identity(info):
    return [info.st_dev, info.st_ino]


def stamp(info):
    private_file(info)
    return [*identity(info), info.st_size, info.st_mtime_ns, info.st_ctime_ns]


def measure(fd, destination=None):
    """Stream from offset zero, then reject any source change during the read."""
    before = stamp(os.fstat(fd))
    require(before[2] > 0 and before[2] % 512 == 0, "Expected a raw disk with complete sectors")
    os.lseek(fd, 0, os.SEEK_SET)
    checksum = hashlib.sha256()
    size = 0
    while chunk := os.read(fd, 4 * 1024 * 1024):
        checksum.update(chunk)
        size += len(chunk)
        if destination is not None:
            destination.write(chunk)
    require(size == before[2] and stamp(os.fstat(fd)) == before, "Disk changed during measurement")
    return checksum.hexdigest()


def copy_checked(source, target, expected, *, sealed):
    with regular(source) as fd, target.open("xb") as out:
        os.fchmod(out.fileno(), 0o600)
        require(measure(fd, out) == expected, "Transferred disk does not match the terminal cut")
        out.flush()
        if sealed:
            os.fchmod(out.fileno(), 0o400)
        os.fsync(out.fileno())
    with regular(target) as fd:
        require(measure(fd) == expected, "Readback failed after transfer")
        return stamp(os.fstat(fd))


def approved(path, approval):
    reviewed = read(path)
    plan = reviewed["plan"]
    require(set(reviewed) == {"plan", "approval"} and HEX.fullmatch(approval)
            and approval == reviewed["approval"] == digest(plan)
            and set(plan) == {"schema", "ticket", "created", "until", "source", "target",
                             "dns", "policy", "inventory", "manifests"}
            and plan["schema"] == SCHEMA and HEX.fullmatch(plan["ticket"])
            and type(plan["manifests"]) is int and plan["manifests"] > 0
            and isinstance(plan["dns"], dict) and isinstance(plan["policy"], dict)
            and dns_name(plan["source"]) and dns_name(plan["target"])
            and plan["source"] != plan["target"] and HEX.fullmatch(plan["inventory"]),
            "Invalid plan or independent approval")
    valid_time(plan)
    return plan


def review(cut, plan, approval):
    valid_time(plan)
    require(approval == digest(plan), "Plan changed")
    require(set(cut) == CUT_FIELDS and cut["plan"] == approval
            and all(cut[k] == plan[k] for k in PLAN_FIELDS - {"plan"})
            and all(HEX.fullmatch(cut[k]) for k in ("state", "incident"))
            and type(cut["fenced_at"]) is int and plan["created"] <= cut["fenced_at"] <= time.time()
            and type(cut["watermark"]) is int and cut["watermark"] > 0,
            "Wrong or invalid terminal checkpoint")


def enroll(root, host):
    require(dns_name(host), "Invalid source name")
    with directory(root, lock=True), regular(root / "active.raw", True) as fd:
        require(set(root.iterdir()) == {root / "active.raw"}, "Enroll a new dedicated source only")
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        save(root / "site.json", dict(kind="fence", host=host, disk=identity(os.fstat(fd))))


def boot_id():
    return Path("/proc/sys/kernel/random/boot_id").read_text().strip()


def launch(root, port, memory, accel):
    """The exclusive disk lease survives exec and is retained by QEMU itself."""
    require(1024 <= port <= 65535 and 256 <= memory <= 1048576 and accel in ("kvm", "tcg"),
            "Unexpected VM parameters")
    raw = root / "active.raw"
    with directory(root, lock=True), regular(raw, True) as disk, regular(raw) as reader:
        site = read(root / "site.json")
        require(site["kind"] in ("fence", "replica") and dns_name(site["host"])
                and not os.path.lexists(root / "retired.json")
                and identity(os.fstat(disk)) == site["disk"] == identity(os.fstat(reader)),
                "This appliance is retired or its disk changed")
        fcntl.flock(disk, fcntl.LOCK_EX | fcntl.LOCK_NB)
        epoch = root / "boot.json"
        number = read(epoch)["number"] + 1 if os.path.lexists(epoch) else 1
        standby = site["kind"] == "replica"
        boot = dict(number=number, pid=os.getpid(), boot_id=boot_id())
        if standby:
            cut = read(root / "cut.json")
            require(digest(cut) == site["checkpoint"], "Transferred receipt changed")
            if number == 1:
                require(measure(disk) == cut["state"], "Standby changed before boot")
            boot["checkpoint"] = site["checkpoint"]
        save(epoch, boot, replace=True)
        role = "standby" if standby else "writer"
        args = [QEMU, "-nodefaults", "-no-user-config", "-display", "none", "-no-reboot",
                "-accel", accel, "-m", str(memory), "-smp", "2",
                "-smbios", f"type=1,manufacturer=coderpunch,product=harbor,version={role},serial={site['host']}",
                "-add-fd", f"fd={disk},set=1", "-add-fd", f"fd={reader},set=1",
                "-drive", "file=/dev/fdset/1,format=raw,if=virtio,cache=writethrough",
                "-netdev", f"user,id=nat,restrict=on,ipv6=off,hostfwd=tcp:127.0.0.1:{port}-:443",
                "-device", "virtio-net-pci,netdev=nat,romfile="]
        for fd in (disk, reader):
            os.set_inheritable(fd, True)
        os.execvp(QEMU, args)


def arm(root, plan, approval):
    """Bind the healthy, running source to this approval and its exact boot generation."""
    with directory(root, lock=True):
        site = read(root / "site.json")
        boot = read(root / "boot.json")
        valid_time(plan)
        require(approval == digest(plan) and site["host"] == plan["source"] and site["kind"] == "fence"
                and not os.path.lexists(root / "retired.json"), "Wrong appliance or retired source")
        verify_lease(root, site, boot)
        save(root / "armed.json", dict(plan=approval, boot=boot, site=site), replace=True)


class StillRunning(Refused):
    """A durable restart latch exists but the old guest has not stopped yet."""


def retire(root, plan, approval):
    """Persist a no-restart latch, then require exclusive access after the guest stops."""
    active, base = root / "active.raw", root / "base.raw"
    with directory(root, lock=True) as directory_fd:
        valid_time(plan)
        require(approval == digest(plan), "Plan changed")
        site = read(root / "site.json")
        boot = read(root / "boot.json")
        require(read(root / "armed.json") == dict(plan=approval, boot=boot, site=site)
                and site["kind"] == "fence" and site["host"] == plan["source"]
                and type(boot["number"]) is int and boot["number"] > 0, "Unexpected source generation")
        latch = root / "retired.json"
        intent = dict(plan=approval, generation=boot["number"])
        cutfile = root / "cut.json"
        if not os.path.lexists(latch):
            require(not os.path.lexists(base) and not os.path.lexists(cutfile),
                    "Unexpected checkpoint before retirement")
            save(latch, intent)
        require(read(latch) == intent, "Different source retirement already in progress")
        # Recover an interruption on either side of the rename. Never replace a
        # pre-existing object or issue a second incident for a committed cut.
        sealed = os.path.lexists(base)
        require(sealed != os.path.lexists(active) and (sealed or not os.path.lexists(cutfile)),
                "Ambiguous source disk state")
        committed = os.path.lexists(cutfile)
        with regular(base if sealed else active) as fd:
            try:
                lease = fcntl.LOCK_SH if committed else fcntl.LOCK_EX
                fcntl.flock(fd, lease | fcntl.LOCK_NB)
            except BlockingIOError:
                raise StillRunning("Restart blocked. Stop the active VM and rerun retire with the same plan") from None
            require(boot["boot_id"] != boot_id() or not os.path.lexists(f"/proc/{boot['pid']}"),
                    "Restart blocked. Original launcher still exists")
            require(identity(os.fstat(fd)) == site["disk"], "Source disk changed")
            os.fsync(fd)
            if not sealed:
                os.rename(active, base)
            if stat.S_IMODE(os.fstat(fd).st_mode) != 0o400:
                require(not committed, "Recorded source disk permissions changed")
                os.fchmod(fd, 0o400)
            os.fsync(fd)
            os.fsync(directory_fd)
            state = measure(fd)
            if committed:
                cut = read(cutfile)
                review(cut, plan, approval)
                require(cut["state"] == state and cut["watermark"] == boot["number"],
                        "Recorded checkpoint no longer matches the source disk")
                return cut
            cut = dict(plan=approval, inventory=plan["inventory"], source=plan["source"],
                       target=plan["target"], incident=secrets.token_hex(32),
                       fenced_at=int(time.time()), watermark=boot["number"], state=state)
            review(cut, plan, approval)
            save(cutfile, cut)
            return cut


def install(root, plan, approval, incoming, checkpoint):
    """Materialize and independently read back both a sealed copy and a writable working disk."""
    with directory(root, lock=True), directory(incoming):
        require(not any(root.iterdir()), "Restore into a new empty appliance directory")
        cut = read(incoming / "cut.json")
        review(cut, plan, approval)
        require(digest(cut) == checkpoint, "Independent terminal checkpoint does not match")
        base = root / "base.raw"
        copy_checked(incoming / "base.raw", base, cut["state"], sealed=True)
        disk = copy_checked(base, root / "active.raw", cut["state"], sealed=False)
        review(cut, plan, approval)
        save(root / "cut.json", cut)
        save(root / "site.json", dict(kind="replica", host=plan["target"], disk=disk[:2],
                                      checkpoint=checkpoint))


def verify_lease(root, site, boot):
    require(type(boot["pid"]) is int and boot["pid"] > 0 and boot["boot_id"] == boot_id(),
            "Appliance process or host changed")
    proc = Path("/proc") / str(boot["pid"])
    with regular(root / "active.raw") as fd:
        info = os.fstat(fd)
        require(identity(info) == site["disk"] and (proc / "exe").resolve(strict=True).name == QEMU,
                "Unexpected appliance process or disk")
        held = False
        for link in (proc / "fd").iterdir():
            try:
                if os.path.samestat(info, link.stat()):
                    held = True
                    break
            except FileNotFoundError:
                continue
        require(held, "Appliance is not using the expected disk")
        try:
            fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
        except BlockingIOError:
            return
        raise Refused("No exclusive QEMU lease on the expected disk")


def observe(root, plan, approval, kind, cut, fd, seal):
    """Recheck the unchanged historical cut and live local enforcement for each observation."""
    site = read(root / "site.json")
    base = root / "base.raw"
    require(kind == site["kind"] and read(root / "cut.json") == cut
            and stamp(base.lstat()) == stamp(os.fstat(fd)) == seal
            and stat.S_IMODE(os.fstat(fd).st_mode) == 0o400, "Seal or controller changed")
    if kind == "fence":
        boot = read(root / "boot.json")
        require(site["host"] == plan["source"] and site["disk"] == seal[:2]
                and read(root / "armed.json") == dict(plan=approval, boot=boot, site=site)
                and read(root / "retired.json") == dict(plan=approval, generation=cut["watermark"])
                and boot["number"] == cut["watermark"]
                and not os.path.lexists(root / "active.raw"), "Source is not durably retired")
        flag = "durable_isolation"
    else:
        require(kind == "replica" and site["host"] == plan["target"], "Unexpected standby")
        boot = read(root / "boot.json")
        require(boot["number"] == 1 and boot["checkpoint"] == site["checkpoint"] == digest(cut),
                "Only the first recovery boot can authorize promotion")
        verify_lease(root, site, boot)
        flag = "fully_replayed"
    review(cut, plan, approval)
    return dict(cut, kind=kind, observed=int(time.time()), **{flag: True})


def publish(root, plan, approval, kind, spool, watch):
    require(root != spool and HEX.fullmatch(approval), "Use a separate observation directory")
    destination = spool / (approval + ".json")
    with directory(spool, lock=True):
        destination.unlink(missing_ok=True)
        try:
            with directory(root), regular(root / "base.raw") as fd:
                fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
                seal = stamp(os.fstat(fd))
                cut = read(root / "cut.json")
                review(cut, plan, approval)
                require(measure(fd) == cut["state"], "Checkpoint bytes differ from the terminal cut")
                while True:
                    record = observe(root, plan, approval, kind, cut, fd, seal)
                    save(destination, record, replace=True)
                    if not watch:
                        return
                    time.sleep(5)
        except BaseException:
            destination.unlink(missing_ok=True)
            raise


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--root", type=Path, required=True)
    modes = parser.add_subparsers(dest="mode", required=True)
    modes.add_parser("enroll").add_argument("--source", required=True)
    start = modes.add_parser("start")
    start.add_argument("--port", type=int, required=True)
    start.add_argument("--memory-mib", type=int, default=4096)
    start.add_argument("--accel", choices=("kvm", "tcg"), default="kvm")
    commands = {}
    for action in ("arm", "retire", "install", "publish"):
        command = commands[action] = modes.add_parser(action, allow_abbrev=False)
        command.add_argument("--plan", required=True, type=Path)
        command.add_argument("--apply", required=True)
    commands["retire"].add_argument("--wait", action="store_true")
    commands["install"].add_argument("--checkpoint", required=True)
    commands["install"].add_argument("--incoming", type=Path, required=True)
    commands["publish"].add_argument("--kind", choices=("fence", "replica"), required=True)
    commands["publish"].add_argument("--spool", required=True, type=Path)
    commands["publish"].add_argument("--watch", action="store_true")
    args = parser.parse_args()
    if os.geteuid() == 0:
        parser.error("Use a dedicated unprivileged account")
    os.umask(0o077)
    if args.mode == "enroll":
        enroll(args.root, args.source)
    elif args.mode == "start":
        launch(args.root, args.port, args.memory_mib, args.accel)
    else:
        plan = approved(args.plan, args.apply)
        if args.mode == "arm":
            arm(args.root, plan, args.apply)
        elif args.mode == "retire":
            while True:
                try:
                    cut = retire(args.root, plan, args.apply)
                    print(json.dumps({"checkpoint": digest(cut)}))
                    break
                except StillRunning:
                    if not args.wait:
                        raise
                    time.sleep(5)
        elif args.mode == "install":
            install(args.root, plan, args.apply, args.incoming, args.checkpoint)
        else:
            publish(args.root, plan, args.apply, args.kind, args.spool, args.watch)


if __name__ == "__main__":
    try:
        main()
    except Refused as exc:
        sys.exit(str(exc))
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError):
        sys.exit("Controller stopped. Check appliance files and leases. Keep both sites isolated")
