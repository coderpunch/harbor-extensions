#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Compare a bounded journal export against independently retrieved Events receipts."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys


def unique(items):
    result = dict(items)
    if len(result) != len(items):
        raise ValueError("duplicate key")
    return result


def entries(path):
    with path.open("rb") as data:
        for _ in range(500000):
            raw = data.readline(4097)
            if not raw:
                return
            if len(raw) > 4096:
                raise ValueError("oversized record")
            item = json.loads(raw.decode("utf-8"), object_pairs_hook=unique)
            if (item["source"] != "audit" or not re.fullmatch("[0-9a-f]{32}", item["stream_id"])
                    or not re.fullmatch("[1-9][0-9]{0,18}", item["sequence"])
                    or not re.fullmatch("[1-9][0-9]{0,18}", item["source_id"])
                    or type(item["successful"]) is not bool or type(item["project_id"]) is not int
                    or type(item["occur_at"]) is not int or not item["type"]
                    or not item["time_unix_nano"] or not item["observed_time_unix_nano"]):
                raise ValueError("invalid record")
            canonical = json.dumps(item, sort_keys=True, allow_nan=False).encode()
            yield item["stream_id"], int(item["sequence"]), hashlib.sha256(canonical).digest()
        if data.read(1):
            raise ValueError("too many records")


def compare(journal, receipts, first, last):
    if not 1 <= first <= last < first + 100000 or last > 2**63 - 1:
        raise ValueError("invalid range")
    stream = None
    expected = {}
    for identity, seq, fingerprint in entries(journal):
        stream = stream or identity
        if stream != identity or seq != first + len(expected) or seq > last:
            raise ValueError("journal gap or conflicting identity")
        expected[seq] = fingerprint
    if len(expected) != last - first + 1:
        raise ValueError("incomplete journal range")

    seen = set()
    duplicates = 0
    for identity, seq, fingerprint in entries(receipts):
        if stream != identity or expected.get(seq) != fingerprint:
            raise ValueError("unexpected or mismatched receipt")
        if seq in seen:
            duplicates += 1
        seen.add(seq)
    missing = sorted(expected.keys() - seen)
    return {"first": first, "last": last, "matched": len(seen), "duplicates": duplicates,
            "missing": len(missing), "first_missing": missing[:20]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--first", type=int, required=True)
    parser.add_argument("--last", type=int, required=True)
    parser.add_argument("journal", type=Path)
    parser.add_argument("receipts", type=Path)
    args = parser.parse_args()
    try:
        if args.journal.samefile(args.receipts):
            raise ValueError("independent receipt export required")
        result = compare(args.journal, args.receipts, args.first, args.last)
    except (OSError, ValueError, TypeError, KeyError, RecursionError):
        sys.exit("Reconciliation failed. Check files, stream, range, journal continuity and receipt contents.")
    print(json.dumps(result))
    return 1 if result["missing"] else 0


if __name__ == "__main__":
    sys.exit(main())
