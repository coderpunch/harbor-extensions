#!/usr/bin/env python3
"""Read one site's health and compare release tags against a trusted digest inventory."""
import argparse
import json
from pathlib import Path
import re
from urllib.parse import quote

from client import Refused, run
from values import read_json


def verify(api, site, inventory):
    entries = read_json(inventory)
    if not isinstance(entries, dict) or not entries:
        raise Refused("Expected a nonempty map of project/repository:tag to sha256 digest")
    if api("/health").get("status") != "healthy":
        raise Refused("Site is unhealthy")
    for name, digest in entries.items():
        path, _, tag = name.rpartition(":")
        parts = path.split("/")
        if (len(parts) < 2 or not all(re.fullmatch(r"[a-z0-9]+(?:[._-]+[a-z0-9]+)*", p) for p in parts)
                or not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}", tag)
                or not isinstance(digest, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", digest)):
            raise Refused("Invalid inventory entry")
        # Harbor requires slashes inside the repository name to be encoded twice.
        repository = quote(quote("/".join(parts[1:]), safe=""), safe="")
        artifact = api(f"/projects/{parts[0]}/repositories/{repository}/artifacts/{tag}")
        if artifact.get("digest") != digest:
            raise Refused(f"Digest mismatch for {name}")
    return {"site": site, "verified_tags": len(entries)}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--site", required=True, help="site DNS name")
    parser.add_argument("--inventory", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(run(args.site, verify, args)))
