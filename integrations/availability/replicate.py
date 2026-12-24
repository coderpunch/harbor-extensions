#!/usr/bin/env python3
"""Plan, reconcile or check one project mirror on a preconfigured Harbor endpoint."""
import argparse
from datetime import datetime, timezone
import json
import re
from urllib.parse import urlencode

from client import Refused, run
from values import hostname

POLICIES = "/replication/policies"


def policy(project, registry_id, target, minutes, enabled):
    if (not re.fullmatch(r"[a-z0-9]+(?:[._-][a-z0-9]+)*", project) or len(project) > 63
            or registry_id <= 0 or minutes not in (5, 10, 15, 20, 30)):
        raise Refused("Use one literal project, a positive registry ID and a supported interval")
    return {
        "name": f"cp-dr-{project}-r{registry_id}",
        "description": f"Managed by harbor-extensions/availability for {target}",
        "dest_registry": {"id": registry_id},
        "dest_namespace": "", "dest_namespace_replace_count": 0,
        "filters": [{"type": "name", "value": project + "/**"}],
        "trigger": {"type": "scheduled", "trigger_settings": {"cron": f"0 */{minutes} * * * *"}},
        "enabled": enabled, "single_active_replication": True,
        "override": False, "deletion": False, "replicate_deletion": False,
    }


def lookup(api, desired):
    matches = api(POLICIES + "?" + urlencode({"q": "name=" + desired["name"], "page_size": 2}))
    # Harbor can serialize an empty list as null.
    if matches is None or matches == []:
        return None
    if not isinstance(matches, list) or len(matches) != 1:
        raise Refused("Ambiguous policy lookup")
    current = matches[0]
    # Harbor expands registry objects and omits false booleans and empty strings.
    if (current.get("name") != desired["name"] or current.get("description") != desired["description"]
            or (current.get("src_registry") or {}).get("id", 0) != 0
            or (current.get("dest_registry") or {}).get("id") != desired["dest_registry"]["id"]
            or not isinstance(current.get("id"), int) or current["id"] < 1):
        raise Refused("Policy name collision, changed endpoint or unmanaged policy")
    return current


def equivalent(current, desired):
    if not current:
        return False
    # Identity and direction were checked by lookup. Never forward API results
    # containing registry metadata or credentials to a write or to stdout.
    return all(current.get(k, False if v is False else "") == v
               for k, v in desired.items() if k != "dest_registry")


def check_age(api, policy_id, max_age):
    query = urlencode({"policy_id": policy_id, "sort": "-start_time", "status": "Succeed", "page_size": 1})
    rows = api("/replication/executions?" + query)
    if (not rows or rows[0].get("policy_id") != policy_id or rows[0].get("status") != "Succeed"
            or rows[0].get("failed") != 0):
        raise Refused("No successful execution for this project mirror")
    # A long transfer must not make an old snapshot look fresh.
    start = datetime.fromisoformat(rows[0]["start_time"].replace("Z", "+00:00"))
    age = (datetime.now(timezone.utc) - start).total_seconds()
    if age < 0 or age > max_age * 60:
        raise Refused("Last successful replication is stale or the clocks disagree")
    return {"execution": rows[0]["id"], "age_seconds": int(age)}


def reconcile(api, source, target, registry_id, project, minutes=15, pause=False, apply=False, check=None):
    if not hostname(source) or not hostname(target) or source == target:
        raise Refused("Use different source and destination DNS names on HTTPS port 443")
    desired = policy(project, registry_id, target, minutes, not pause)
    endpoint = api(f"/registries/{registry_id}")
    if (endpoint.get("id") != registry_id or endpoint.get("type") != "harbor"
            or endpoint.get("url", "").rstrip("/") != "https://" + target
            or endpoint.get("insecure") or not pause and endpoint.get("status") != "healthy"):
        raise Refused("Verify the remote Harbor endpoint ID, DNS name, certificate settings and health")
    current = lookup(api, desired)
    if pause and not current:
        raise Refused("Cannot pause a policy that does not exist")
    if current:
        # Keep transport tuning and preserve the existing schedule during a pause.
        for key, kind in (("speed", int), ("copy_by_chunk", bool)):
            if current.get(key) is not None:
                if type(current[key]) is not kind:
                    raise Refused("Unsupported transport setting")
                desired[key] = current[key]
        if pause and current.get("trigger") != desired["trigger"]:
            raise Refused("Use the currently scheduled interval to pause this policy")
    if check is not None:
        if apply or pause or check < 1 or not equivalent(current, desired):
            raise Refused("Check requires the matching enabled policy and a positive age limit")
        return check_age(api, current["id"], check)
    action = "unchanged" if equivalent(current, desired) else "update" if current else "create"
    if apply and action != "unchanged":
        if current:
            api(POLICIES + "/" + str(current["id"]), "PUT", desired)
        else:
            api(POLICIES, "POST", desired)
        if not equivalent(lookup(api, desired), desired):
            raise Refused("Policy readback did not match. Inspect the source before retrying")
    return {"dry_run": not apply, "source": source, "target": target, "action": action, "policy": desired}


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--source", required=True, help="source DNS name")
    parser.add_argument("--target", required=True, help="destination DNS name")
    parser.add_argument("--registry-id", required=True, type=int)
    parser.add_argument("--project", required=True)
    parser.add_argument("--minutes", type=int, choices=(5, 10, 15, 20, 30), default=15)
    parser.add_argument("--pause", action="store_true", help="disable scheduling for an existing policy")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--apply", action="store_true", help="allow a policy create or update on the source")
    mode.add_argument("--check", type=int, metavar="MAX_AGE_MINUTES", help="require recent successful replication")
    args = parser.parse_args()
    result = run(args.source, reconcile, args)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
