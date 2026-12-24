#!/usr/bin/env python3
"""Plan or apply a fenced, single-writer regional cutover and signed DNS update."""
import argparse
import hashlib
import http.client
import json
from pathlib import Path
import ssl
import sys
import time

from route import Route, dns_name
from switchover import (API, Refused, assert_fenced, connection, fence, open_writer, parity,
                        preflight, require, transition_lock)


def public_get(alias, path):
    # Never disclose either administrative credential to the traffic alias.
    conn = http.client.HTTPSConnection(alias, context=ssl.create_default_context(), timeout=8)
    return public_probe(conn, alias, path)


def public_probe(conn, alias, path):
    try:
        conn.connect()
        pin = hashlib.sha256(conn.sock.getpeercert(binary_form=True)).hexdigest()
        conn.request("GET", path, headers={"Cache-Control": "no-cache", "Host": alias})
        response = conn.getresponse()
        if path == "/v2/":
            return response.status, response.getheader("WWW-Authenticate"), pin
        if response.status != 200:
            return response.status, None, pin
        body = response.read(1024 * 1024 + 1)
        require(len(body) <= 1024 * 1024, "Oversized route probe response")
        value = json.loads(body)
        require(isinstance(value, dict), "Unexpected route probe response")
        return response.status, value.get("status"), pin
    finally:
        conn.close()


def ingress_failing(route, source):
    # No status, a TLS error or an administrative path failure is not a vote.
    for index in range(3):
        if index:
            time.sleep(5)
        code, health, pin = public_get(route.alias, API + "/health")
        require(pin == route.certificates[source], "Unexpected certificate on source ingress")
        if code == 200 and health == "healthy":
            return False
        require(code in (502, 503, 504), "Unexpected ingress health result. Check both sites")
    return True


def reachable(route, expected, wait=False):
    deadline = time.monotonic() + (route.ttl + 30 if wait else 0)
    challenge = f'Bearer realm="https://{route.alias}/service/token",service="harbor-registry"'
    while True:
        code, auth, pin = public_get(route.alias, "/v2/")
        require(pin in route.certificates.values(), "Unrecognized traffic certificate")
        if pin == route.certificates[expected] and code == 401 and auth == challenge:
            code, health, pin = public_get(route.alias, API + "/health")
            if code == 200 and health == "healthy" and pin == route.certificates[expected]:
                return
        require(time.monotonic() < deadline, "Traffic alias did not reach the healthy intended site")
        time.sleep(3)


def check_window(until):
    if until is not None:
        require(type(until) is int and 0 < until - time.time() <= 86400,
                "Automatic action requires an unexpired window of at most 24 hours")


def cutover(source, target, route, action, apply=None, until=None):
    sites = (source, target)
    require(action in ("promote", "rollback") and all(dns_name(s.host) for s in sites)
            and len({source.host, target.host, route.alias}) == 3, "Use two sites and a distinct traffic alias")
    writer, old = (target, source) if action == "promote" else (source, target)
    require(set(route.certificates) == {source.host, target.host}, "Certificate pins must name both sites")
    check_window(until)
    current = route.current()
    flags = [preflight(site) for site in sites]
    # A prior interrupted cut can leave DNS on either side. Never reopen a
    # site in that state without a new, explicit reviewed recovery plan.
    require(current == old.host or (all(flags) and current == writer.host),
            "Unexpected route or writer. Inspect both sites and authoritative DNS")
    summary = {"operation": action, "source": source.host, "target": target.host, "read_only": flags,
               "dns": route.describe(), "previous": current, "destination": writer.host, "until": until}

    if until is not None:
        require(action == "promote" and flags == [False, True] and current == source.host,
                "Automatic mode requires the source writer, fenced standby and source traffic route")
        if apply is not None and not ingress_failing(route, source.host):
            return {**summary, "dry_run": False, "changed": False, "reason": "no sustained ingress failure"}

    approved_content = parity(sites)
    summary["manifests"] = sum(len(ms) for repos in approved_content.values() for ms in repos.values())
    fingerprint = hashlib.sha256(json.dumps([summary, approved_content], sort_keys=True).encode()).hexdigest()
    if apply is None:
        return {**summary, "dry_run": True, "approval": fingerprint}
    require(apply == fingerprint, "Plan changed or incorrect approval. Review a new plan")
    if until is not None:
        require(ingress_failing(route, source.host), "Ingress recovered during verification")
    require(route.current() == current and [preflight(site) for site in sites] == flags,
            "Site or route changed during verification")
    check_window(until)
    fence(old, writer)
    require(parity(sites) == approved_content, "Inventory changed while fencing. Review both sites")
    assert_fenced(sites)
    check_window(until)
    if current != writer.host:
        route.replace(current, writer.host)
    require(route.current() == writer.host, "DNS is inconsistent. Keep both sites isolated")
    reachable(route, writer.host, wait=True)

    def confirm_route():
        require(route.current() == writer.host, "DNS changed during promotion")
        reachable(route, writer.host)

    assert_fenced(sites)
    check_window(until)
    require(route.current() == writer.host, "DNS changed before promotion")
    open_writer(writer, old, confirm_route)
    return {**summary, "dry_run": False, "changed": True, "writer": writer.host,
            "read_only": [site is old for site in sites]}


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("action", choices=("promote", "rollback"))
    parser.add_argument("--source", required=True)
    parser.add_argument("--target", required=True)
    parser.add_argument("--route", type=Path, required=True)
    parser.add_argument("--apply", metavar="PLAN_APPROVAL")
    parser.add_argument("--on-ingress-failure-until", type=int, metavar="EPOCH",
                        help="only promote on sustained ingress 502/503/504 before this Unix timestamp")
    parser.add_argument("--watch", action="store_true",
                        help="poll once per minute until one automatic promotion, error or expiry")
    args = parser.parse_args()
    if args.watch and (not args.apply or not args.on_ingress_failure_until or args.action != "promote"):
        parser.error("--watch requires promote, --apply and --on-ingress-failure-until")
    try:
        source = connection("SOURCE", args.source)
        target = connection("TARGET", args.target)
        route = Route.load(args.route)
        while True:
            with transition_lock(args.apply):
                result = cutover(source, target, route, args.action, args.apply, args.on_ingress_failure_until)
            print(json.dumps(result, indent=2), flush=True)
            if not args.watch or result["changed"]:
                break
            time.sleep(60)
    except Refused as exc:
        sys.exit(str(exc))
    except (ValueError, TypeError, KeyError, AttributeError, OSError, http.client.HTTPException):
        sys.exit("Invalid input or connection failure. Keep traffic isolated and inspect both sites and DNS")


if __name__ == "__main__":
    main()
