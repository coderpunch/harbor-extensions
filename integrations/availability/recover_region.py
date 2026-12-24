#!/usr/bin/env python3
"""One pre-authorized promotion after independent durable fencing and synchronous recovery."""
import argparse
from dataclasses import dataclass
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import stat
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from failover import check_window, reachable
from route import Route, dns_name
from switchover import (Refused, assert_fenced, connection, inventory, parity, preflight,
                        require, set_mode, transition_lock)
from values import read_json
from witness import Endpoint, distinct


HEX = re.compile(r"[a-f0-9]{64}")
SCHEMA = "coderpunch.harbor/region-loss-v1"
PHASES = ("dns-intent", "routed", "writer-intent", "verified")


def digest(value):
    wire = json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return hashlib.sha256(wire.encode()).hexdigest()


@dataclass(frozen=True)
class Policy:
    fence: Endpoint
    replica: Endpoint
    journal: Path

    @classmethod
    def load(cls, path):
        data = read_json(path)
        require(isinstance(data, dict) and set(data) == {"fence", "replica", "journal"},
                "Unexpected witness policy fields")
        return cls(Endpoint(**data["fence"]), Endpoint(**data["replica"]), Path(data["journal"]))

    def describe(self):
        return {"fence": self.fence.describe(), "replica": self.replica.describe(),
                "journal": str(self.journal)}

    def validate(self, route, source, target):
        hosts = {source, target, route.alias, self.fence.host, self.replica.host}
        require(len(hosts) == 5 and all(dns_name(h) for h in hosts)
                and set(route.certificates) == {source, target}
                and len({*route.certificates.values(), self.fence.pin, self.replica.pin}) == 4,
                "Require distinct sites, traffic alias, witness names and certificate pins")
        meta = self.journal.lstat()
        require(self.journal.is_absolute() and self.journal.resolve() == self.journal
                and stat.S_ISDIR(meta.st_mode) and meta.st_uid == os.geteuid()
                and stat.S_IMODE(meta.st_mode) == 0o700, "Use a private absolute journal directory")


def prepare(source, target, route, policy, until):
    """Read only. The source is never contacted during the later recovery."""
    policy.validate(route, source.host, target.host)
    require(type(until) is int, "Specify the approval expiry")
    check_window(until)
    sites = source, target

    def ready():
        require(route.current() == source.host and [preflight(s) for s in sites] == [False, True],
                "Expected the healthy source writer and a fenced standby")
        reachable(route, source.host)

    ready()
    content = parity(sites)
    ready()
    check_window(until)
    created = int(time.time())
    plan = {"schema": SCHEMA, "ticket": secrets.token_hex(32), "created": created, "until": until,
            "source": source.host, "target": target.host, "dns": route.describe(),
            "policy": policy.describe(), "inventory": digest(content),
            "manifests": sum(len(ms) for repos in content.values() for ms in repos.values())}
    return {"plan": plan, "approval": digest(plan)}


def valid_time(plan):
    created, until = plan["created"], plan["until"]
    require(type(created) is int and type(until) is int
            and created <= time.time() < until <= created + 86400, "Approval expired or clock moved")


def evidence(policy, plan, approval, expected=None):
    """Require matching observations from independent control and replication planes."""
    valid_time(plan)
    fence = policy.fence.fetch("fence", approval)
    replica = policy.replica.fetch("replica", approval)
    now = int(time.time())
    valid_time(plan)
    records = []
    for kind, record, flag in (("fence", fence, "durable_isolation"),
                               ("replica", replica, "fully_replayed")):
        if record is None:
            continue
        fields = {"kind", "plan", "source", "target", "inventory", "incident",
                  "fenced_at", "observed", "watermark", "state", flag}
        require(isinstance(record, dict) and set(record) == fields and record[flag] is True
                and record["kind"] == kind and record["plan"] == approval
                and all(record[key] == plan[key] for key in ("source", "target", "inventory")),
                "Witness rejected the operation or disagrees with the plan")
        require(type(record["observed"]) is int and type(record["fenced_at"]) is int
                and plan["created"] <= record["fenced_at"] <= record["observed"] <= now
                and now - record["observed"] <= 30, "Stale or invalid witness timestamp")
        require(type(record["watermark"]) is int and record["watermark"] > 0
                and all(isinstance(record[key], str) and HEX.fullmatch(record[key])
                        for key in ("incident", "state")), "Invalid recovery checkpoint")
        records.append({k: record[k] for k in ("incident", "fenced_at", "watermark", "state")})
    if len(records) < 2 and expected is None:
        return None
    require(len(records) == 2 and records[0] == records[1]
            and (expected is None or expected == records[0]), "Incomplete or changed recovery checkpoint")
    return records[0]


def marker_path(policy, approval, phase):
    # Keep the original path occupied so older watchers cannot reuse this plan.
    return policy.journal / (approval if phase == PHASES[0] else approval + "." + phase)


def marker_record(approval, target, checkpoint, phase):
    data = {"approval": approval, "target": target, "checkpoint": checkpoint, "phase": phase}
    return {**data, "checksum": digest(data)}


def sync_directory(directory):
    fd = os.open(directory, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def consume(path, record):
    # Exclusive, append-only phase files. Never replace or delete an earlier marker.
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w") as marker:
        os.fchmod(marker.fileno(), 0o600)
        json.dump(record, marker, sort_keys=True, allow_nan=False)
        marker.flush()
        os.fsync(marker.fileno())
    sync_directory(path.parent)


def read_marker(path, sync):
    try:
        prior = path.lstat()
    except FileNotFoundError:
        return None
    require(stat.S_ISREG(prior.st_mode), "Unsafe recovery journal entry")
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        raise Refused("Cannot safely read recovery journal") from None
    with os.fdopen(fd, "rb") as marker:
        meta = os.fstat(fd)
        require(os.path.samestat(meta, prior) and stat.S_ISREG(meta.st_mode)
                and meta.st_nlink == 1 and meta.st_uid == os.geteuid()
                and stat.S_IMODE(meta.st_mode) == 0o600 and 0 < meta.st_size <= 16384,
                "Unsafe or incomplete recovery journal")
        try:
            raw = marker.read(16385)
            require(len(raw) == meta.st_size, "Recovery journal size changed")
            entry = json.loads(raw.decode("utf-8"), object_pairs_hook=distinct)
        except (ValueError, RecursionError):
            raise Refused("Malformed recovery journal") from None
        if sync:
            os.fsync(fd)
    require(isinstance(entry, dict), "Malformed recovery journal")
    return entry


def inspect_journal(route, policy, plan, approval, *, sync=False):
    """Read local state only. A phase alone never authorizes a transition."""
    require(plan.get("schema") == SCHEMA and HEX.fullmatch(approval) and digest(plan) == approval,
            "Incorrect approval or changed plan")
    require(plan["dns"] == route.describe()
            and plan["policy"] == policy.describe(), "DNS, target or witness configuration changed")
    source, target = plan["source"], plan["target"]
    policy.validate(route, source, target)
    phase, checkpoint, gap = "unused", None, False
    for step in PHASES:
        entry = read_marker(marker_path(policy, approval, step), sync)
        if entry is None:
            gap = True
            continue
        require(not gap, "Incomplete recovery journal. Keep both sites isolated")
        if phase == "unused":
            checkpoint = entry.get("checkpoint")
            require(isinstance(checkpoint, dict)
                    and set(checkpoint) == {"incident", "fenced_at", "watermark", "state"}
                    and type(checkpoint["fenced_at"]) is int
                    and type(checkpoint["watermark"]) is int and checkpoint["watermark"] > 0
                    and all(isinstance(checkpoint[k], str) and HEX.fullmatch(checkpoint[k])
                            for k in ("incident", "state")), "Invalid journal checkpoint")
        require(digest(entry) == digest(marker_record(approval, target, checkpoint, step)),
                "Legacy, damaged or mismatched recovery journal. Keep both sites isolated")
        phase = step
    if sync:
        # An interrupted process might have closed a complete file before fsync.
        sync_directory(policy.journal)
    return {"phase": phase, "approval": approval, "checkpoint": checkpoint, "source": source,
            "target": target, "until": plan["until"], "in_window": plan["created"] <= time.time() < plan["until"]}


def recover(target, route, policy, plan, approval):
    """Called under transition_lock. A missing incident is the only automatic retry."""
    return _promote(target, route, policy, plan, approval, None)


def resume(target, route, policy, plan, approval, confirm):
    """One operator-confirmed continuation, under transition_lock, before writer intent only."""
    require(confirm in (plan["source"], plan["target"]), "Confirm the current DNS target")
    return _promote(target, route, policy, plan, approval, confirm)


def _promote(target, route, policy, plan, approval, confirm_dns):
    require(plan["target"] == target.host, "Target configuration changed")
    summary = inspect_journal(route, policy, plan, approval, sync=confirm_dns is not None)
    source, phase = plan["source"], summary["phase"]
    if confirm_dns is None:
        require(phase == "unused", "This plan has already been spent")
        current = source
    else:
        require(phase in ("dns-intent", "routed"), "Cannot resume outside the pre-writer phases")
        require(phase != "routed" or confirm_dns == target.host, "DNS reverted after routing")
        current = confirm_dns
    require(route.current() == current, "Unexpected DNS owner before recovery")
    checkpoint = evidence(policy, plan, approval, summary["checkpoint"])
    if checkpoint is None:
        return {"changed": False, "reason": "waiting for both witnesses"}

    def check_phase():
        state = inspect_journal(route, policy, plan, approval)
        expected = None if phase == "unused" else checkpoint
        require(state["phase"] == phase and state["checkpoint"] == expected,
                "Journal changed during recovery")

    def advance(step):
        nonlocal phase
        check_phase()
        consume(marker_path(policy, approval, step), marker_record(approval, target.host, checkpoint, step))
        phase = step
        check_phase()

    def confirm(host, verify_inventory=True):
        if verify_inventory:
            assert_fenced((target,))
            require(digest(inventory(target)) == plan["inventory"], "Standby inventory changed")
        require(route.current() == host, "Unexpected authoritative DNS during recovery")
        evidence(policy, plan, approval, checkpoint)

    confirm(current)
    content = inventory(target)
    require(digest(content) == plan["inventory"], "Standby inventory changed")
    for repos in content.values():
        for name, manifests in repos.items():
            if manifests:
                target.verify_content(name, manifests)
    confirm(current)
    if phase == "unused":
        advance("dns-intent")
    if current == source:
        confirm(source)
        route.replace(source, target.host)
    require(route.current() == target.host, "Unexpected DNS owner after routing")
    if phase == "dns-intent":
        advance("routed")
    reachable(route, target.host, wait=True)
    confirm(target.host)
    # A crash after this fsync is indistinguishable from a lost Harbor write reply.
    # Refuse every subsequent continuation even if the standby looks fenced again.
    advance("writer-intent")
    reachable(route, target.host)
    confirm(target.host)
    try:
        set_mode(target, False)
        reachable(route, target.host)
        require(preflight(target) is False, "Standby writer did not open")
        confirm(target.host, verify_inventory=False)
        advance("verified")
    except BaseException:
        try:
            set_mode(target, True)
        except Exception:
            raise Refused("Writer state uncertain. Keep both sites externally isolated") from None
        raise Refused("Promotion unconfirmed. Re-fenced the standby. Keep the source isolated") from None
    return {"changed": True, "writer": target.host, "approval": approval,
            "incident": checkpoint["incident"], "watermark": checkpoint["watermark"]}


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--route", type=Path, required=True)
    parser.add_argument("--policy", type=Path, required=True)
    modes = parser.add_subparsers(dest="mode", required=True)
    plan = modes.add_parser("plan", allow_abbrev=False)
    plan.add_argument("--source", required=True)
    plan.add_argument("--target", required=True)
    plan.add_argument("--until", required=True, type=int)
    apply = modes.add_parser("recover", allow_abbrev=False)
    apply.add_argument("--plan", type=Path, required=True)
    apply.add_argument("--apply", required=True, help="SHA-256 of the independently reviewed plan")
    apply.add_argument("--watch", action="store_true")
    inspect = modes.add_parser("status", allow_abbrev=False, help="inspect the local journal without site access")
    inspect.add_argument("--plan", type=Path, required=True)
    continuation = modes.add_parser("resume", allow_abbrev=False, help="continue an interrupted pre-writer cut")
    continuation.add_argument("--plan", type=Path, required=True)
    continuation.add_argument("--apply", required=True, help="SHA-256 of the independently reviewed plan")
    continuation.add_argument("--confirm", required=True, help="confirmed authoritative CNAME destination")
    args = parser.parse_args()
    policy, route = Policy.load(args.policy), Route.load(args.route)
    if args.mode == "plan":
        result = prepare(connection("SOURCE", args.source), connection("TARGET", args.target),
                         route, policy, args.until)
        print(json.dumps(result, indent=2))
        return
    reviewed = read_json(args.plan)
    plan = reviewed["plan"]
    if args.mode == "status":
        with transition_lock(reviewed["approval"]):
            print(json.dumps(inspect_journal(route, policy, plan, reviewed["approval"])))
        return
    require(reviewed["approval"] == args.apply, "Incorrect approval")
    target = connection("TARGET", plan["target"])
    if args.mode == "resume":
        with transition_lock(args.apply):
            print(json.dumps(resume(target, route, policy, plan, args.apply, args.confirm)))
        return
    while True:
        with transition_lock(args.apply):
            result = recover(target, route, policy, plan, args.apply)
        print(json.dumps(result), flush=True)
        if not args.watch or result["changed"]:
            break
        time.sleep(15)


if __name__ == "__main__":
    try:
        main()
    except Refused as exc:
        sys.exit(str(exc))
    except (OSError, TypeError, AttributeError, ValueError, KeyError, http.client.HTTPException):
        sys.exit("Invalid plan, connection or verification failure. Check DNS and maintain both fences")
