#!/usr/bin/env python3
"""Verify a cold Kubernetes Harbor transition against both external service estates."""
import argparse
import json
import os
from pathlib import Path
import re
import secrets
import sys
import time
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parent))
from ha_backends import Backends, k8s, s3
from recover_region import HEX, digest, valid_time
from region_controller import approved, directory, read, save
from route import dns_name
from switchover import Refused, require

SCHEMA = "coderpunch.harbor/external-cut-v1"


def validate(topology, plan, binding):
    require(set(topology) == {"source", "target"} and digest(topology) == binding,
            "Use the approved backend topology")
    sites = topology["source"], topology["target"]
    for side, site in topology.items():
        require(set(site) == {"host", "namespace", "namespaceUID", "release", "context", "binding",
                              "postgres", "redis", "s3"}
                and site["host"] == plan[side] and dns_name(site["postgres"]) and dns_name(site["redis"])
                and HEX.fullmatch(site["binding"]) and str(uuid.UUID(site["namespaceUID"])) == site["namespaceUID"]
                and all(re.fullmatch(r"[a-z0-9][a-z0-9-]{0,47}", site[k]) for k in ("namespace", "release"))
                and re.fullmatch(r"[A-Za-z0-9][a-zA-Z0-9_./:-]{0,159}", site["context"]),
                "Unexpected topology or site")
        s3.load_config(site["s3"])
    require(len({s[k] for s in sites for k in ("host", "postgres", "redis")}) == 6
            and all(sites[0][k] != sites[1][k] for k in ("context", "namespaceUID", "binding"))
            and sites[0]["s3"]["bucket"] != sites[1]["s3"]["bucket"],
            "Require two distinct deployments and independent backend endpoints")


def observe(backends, expected, frozen):
    started = time.monotonic()
    identity, lsn, _ = backends.sample(frozen=frozen)
    require(time.monotonic() - started <= 25 and identity["cluster"]["binding"] == expected
            and type(lsn) is int and lsn > 0, "Stale observation or wrong Kubernetes binding")
    return identity, lsn


def measure(backends, expected):
    before, _ = observe(backends, expected, True)
    sample, _, checkpoint = backends.sample(frozen=True, measure=True)
    after, lsn = observe(backends, expected, True)
    require(before == sample == after and checkpoint["redis"] == "empty",
            "Backend evidence changed during the cold checkpoint")
    return after, lsn, checkpoint


def seal(backends, topology, plan, approval):
    valid_time(plan)
    identity, lsn, checkpoint = measure(backends, topology["source"]["binding"])
    valid_time(plan)
    cut = dict(schema=SCHEMA, plan=approval, topology=digest(topology),
               incident=secrets.token_hex(32), fenced_at=int(time.time()), watermark=lsn,
               state=digest(checkpoint), source=identity)
    return dict(kind="fence", cut=cut, member=identity, minimum=lsn)


def replay(backends, topology, plan, approval, source, expected):
    valid_time(plan)
    require(digest(source) == expected and source["kind"] == "fence", "Wrong independent fence digest")
    cut = source["cut"]
    require(cut["schema"] == SCHEMA and cut["plan"] == approval and cut["topology"] == digest(topology)
            and cut["source"] == source["member"] and cut["watermark"] == source["minimum"]
            and cut["source"]["cluster"]["binding"] == topology["source"]["binding"]
            and plan["created"] <= cut["fenced_at"] <= time.time(), "Wrong source checkpoint")
    identity, lsn, checkpoint = measure(backends, topology["target"]["binding"])
    valid_time(plan)
    origin = cut["source"]
    require(origin["database"]["cluster"] != identity["database"]["cluster"]
            and origin["redis"] != identity["redis"]
            and all(origin["cluster"]["credentials"][k] != identity["cluster"]["credentials"][k]
                    for k in origin["cluster"]["credentials"]),
            "Do not share backend identities or application credentials")
    require(cut["state"] == digest(checkpoint), "Standby checkpoint differs from the final source state")
    return dict(kind="replica", cut=cut, member=identity, minimum=lsn)


def witness(backends, topology, plan, approval, record):
    valid_time(plan)
    cut, kind = record["cut"], record["kind"]
    require(record["kind"] in ("fence", "replica") and cut["schema"] == SCHEMA
            and cut["plan"] == approval and cut["topology"] == digest(topology)
            and plan["created"] <= cut["fenced_at"] <= time.time(), "Wrong controller record")
    frozen = kind == "fence"
    side = "source" if frozen else "target"
    identity, lsn = observe(backends, topology[side]["binding"], frozen)
    require(identity == record["member"] and lsn >= record["minimum"], "Backend drift or rollback")
    valid_time(plan)
    flag = "durable_isolation" if frozen else "fully_replayed"
    return dict(kind=kind, source=plan["source"], target=plan["target"], inventory=plan["inventory"],
                plan=approval, incident=cut["incident"], watermark=cut["watermark"],
                state=cut["state"], observed=int(time.time()), fenced_at=cut["fenced_at"], **{flag: True})


def publish(backends, topology, plan, approval, path, expected, spool, watch):
    with directory(spool, lock=True):
        evidence = spool / (approval + ".json")
        evidence.unlink(missing_ok=True)
        try:
            record = read(path)
            require(digest(record) == expected, "Unapproved controller record")
            if record["kind"] == "fence":
                identity, lsn, checkpoint = measure(backends, topology["source"]["binding"])
                require(identity == record["member"] and lsn >= record["minimum"]
                        and digest(checkpoint) == record["cut"]["state"], "Source checkpoint changed")
            while True:
                require(digest(read(path)) == expected, "Controller record changed")
                fresh = witness(backends, topology, plan, approval, record)
                save(evidence, fresh, replace=True)
                if not watch:
                    return
                time.sleep(3)
        except BaseException:
            evidence.unlink(missing_ok=True)
            raise


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ("topology", "access", "plan"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--apply", required=True, help="Independent reviewed plan digest")
    parser.add_argument("--binding", required=True, help="Approved topology digest")
    modes = parser.add_subparsers(dest="mode", required=True)
    for action in ("seal", "replay", "publish"):
        cmd = modes.add_parser(action, allow_abbrev=False)
        cmd.add_argument("--record", type=Path, required=True)
        if action != "seal":
            cmd.add_argument("--expected", required=True)
        if action == "replay":
            cmd.add_argument("--source-record", type=Path, required=True)
        elif action == "publish":
            cmd.add_argument("--spool", type=Path, required=True)
            cmd.add_argument("--watch", action="store_true")
    inspect = modes.add_parser("inspect", allow_abbrev=False)
    inspect.add_argument("--side", choices=("source", "target"), required=True)
    args = parser.parse_args()
    if os.geteuid() == 0:
        parser.error("Use an unprivileged controller account")
    os.umask(0o077)
    plan = approved(args.plan, args.apply)
    topology = read(args.topology)
    validate(topology, plan, args.binding)
    with directory(args.access):
        if args.mode == "inspect":
            result = k8s(topology[args.side], args.access, frozen=True)
            print(json.dumps({"binding": result["binding"]}))
            return
        side = "source" if args.mode == "seal" else "target"
        if args.mode == "publish":
            side = "source" if read(args.record)["kind"] == "fence" else "target"
        backend = Backends(topology[side], args.access)
        common = backend, topology, plan, args.apply
        if args.mode == "publish":
            require(args.spool != args.access and args.spool != args.record.parent,
                    "Use a separate evidence spool")
            publish(*common, args.record, args.expected, args.spool, args.watch)
            return
        with directory(args.record.parent, lock=True):
            if args.mode == "seal":
                record = seal(*common)
            else:
                record = replay(*common, read(args.source_record), args.expected)
            save(args.record, record)
            require(read(args.record) == record, "Controller record readback failed")
            print(json.dumps({"record": digest(record)}))


if __name__ == "__main__":
    try:
        main()
    except Refused as exc:
        sys.exit(str(exc))
    except Exception:
        sys.exit("External backend verification failed. Keep both sites isolated and inspect each controller")
