#!/usr/bin/env python3
"""Offline switchover drill. No network, cluster, local files or Harbor credentials."""
import argparse
from contextlib import contextmanager
import hashlib
import io
import json
import unittest
from urllib.parse import parse_qs, urlsplit

from client import Refused
from switchover import Site, switch


def sha(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def descriptor(data):
    return {"size": len(data), "digest": sha(data)}


def encode(value):
    return json.dumps(value, sort_keys=True).encode()


class Response(io.BytesIO):
    def __init__(self, value, count=None):
        super().__init__(value if isinstance(value, bytes) else encode(value))
        self.count = count

    def getheader(self, name):
        assert name == "X-Total-Count"
        return str(self.count)


class Fixture(Site):
    """Exercise actual pagination, hashing, probes and sequencing with two independent stores."""
    def __init__(self, host, frozen=False):
        self.host = host
        self.frozen = frozen
        self.writes = []
        self.probes = 0
        self.active = False
        self.proxy = False
        self.broken_probe = False
        self.lose_response = False
        self.truncated = False
        self.admin = True
        self.mutate = False
        layer = b"fixture layer"
        config = b"{}"
        image = encode({"schemaVersion": 2, "config": descriptor(config), "layers": [descriptor(layer)]})
        index = encode({"schemaVersion": 2, "manifests": [descriptor(image)]})
        self.tags = {"stable": sha(index), "v1": sha(index)}
        self.manifests = {sha(image): image, sha(index): index}
        self.blobs = {sha(layer): layer, sha(config): config}

    def __call__(self, path, method="GET", body=None):
        if method == "PUT":
            assert path == "/configurations" and set(body) == {"read_only"}
            self.frozen = body["read_only"]
            self.writes.append(self.frozen)
            if self.lose_response and not self.frozen:
                raise TimeoutError()
            return
        assert method == "GET"
        return {
            "/configurations": {"read_only": {"editable": True, "value": self.frozen}},
            "/health": {"status": "healthy"},
            "/users/current": {"sysadmin_flag": self.admin},
            "/systeminfo": {"external_url": "https://" + self.host},
        }[path]

    @contextmanager
    def request(self, path, token=None, probe=False):
        url = urlsplit(path)
        query = parse_qs(url.query)
        if probe:
            assert path == "/api/v2.0/projects"
            self.probes += 1
            message = ("denied" if self.broken_probe or not self.frozen else
                       "The system is in read-only mode. Any modification is prohibited.")
            yield Response({"errors": [{"code": "DENIED", "message": message}]})
        elif path.startswith("/service/token?"):
            assert query["scope"] == ["repository:platform/team/tool:pull"]
            yield Response({"token": "simulation"})
        elif path.startswith("/v2/"):
            assert token == "simulation"
            kind, key = path.split("/")[-2:]
            data = self.blobs[key] if kind == "blobs" else self.manifests[self.tags.get(key, key)]
            yield Response(data)
            if kind == "blobs" and self.mutate:
                self.tags["new"] = self.tags["stable"]
        else:
            rows = {
                "/api/v2.0/replication/policies": [{"enabled": self.active}],
                "/api/v2.0/replication/executions": [],
                "/api/v2.0/projects": [{"name": "platform", "registry_id": int(self.proxy)}],
                "/api/v2.0/projects/platform/repositories": [{"name": "platform/team/tool"}],
                "/api/v2.0/projects/platform/repositories/team%252Ftool/artifacts": [
                    {"digest": key, "tags": [{"name": t} for t, d in self.tags.items() if key == d]}
                    for key in self.manifests],
            }[url.path]
            start = int(query["page"][0]) - 1
            yield Response([] if self.truncated and start else rows[start:start+1], len(rows))


def approved(source, target, action):
    plan = switch(source, target, action)
    return switch(source, target, action, plan["approval"])


def drill(verbose=False):
    east, west = Fixture("east.example.org"), Fixture("west.example.org")
    for action, expected in (("fence", [True, True]), ("promote", [True, False]),
                             ("fence", [True, True]), ("rollback", [False, True])):
        result = approved(east, west, action)
        if result["read_only"] != expected or [east.frozen, west.frozen] != expected:
            raise AssertionError("Incorrect write fence")
        if verbose:
            print(action, "east read-only =", east.frozen, "west read-only =", west.frozen)
    west.blobs[sha(b"fixture layer")] = b"damaged layer"
    approved(east, west, "fence")
    try:
        switch(east, west, "promote")
    except Refused as error:
        if not east.frozen or not west.frozen or "Blob mismatch" not in str(error):
            raise
        if verbose:
            print("Damaged layer detected. Both sites remain read-only.")
    else:
        raise AssertionError("Corrupt standby accepted")


class Switchover(unittest.TestCase):
    def setUp(self):
        self.a = Fixture("a.example.org", True)
        self.b = Fixture("b.example.org", True)

    def test_full_drill(self):
        drill()

    def test_preview_and_wrong_approval_never_write_or_probe(self):
        plan = switch(self.a, self.b, "promote")
        self.assertEqual(plan["manifests"], 2)
        with self.assertRaises(Refused):
            switch(self.a, self.b, "rollback", plan["approval"])
        for site in (self.a, self.b):
            self.assertFalse(site.writes)
            self.assertEqual(site.probes, 0)

    def test_read_only_parity_precheck_permits_active_mirror(self):
        self.a.active = True
        self.a.frozen = False
        self.assertTrue(switch(self.a, self.b, "verify")["parity"])
        with self.assertRaises(Refused):
            switch(self.a, self.b, "verify", "incorrect")
        self.assertFalse(self.a.writes or self.b.writes)

    def test_fence_attempts_both_even_if_first_site_fails(self):
        self.a.frozen = self.b.frozen = False
        self.b.broken_probe = True
        with self.assertRaisesRegex(Refused, "Fence unconfirmed"):
            approved(self.a, self.b, "fence")
        self.assertTrue(self.a.frozen and self.b.frozen)

    def test_old_approval_fails_even_after_both_inventories_change_together(self):
        plan = switch(self.a, self.b, "promote")
        for site in (self.a, self.b):
            site.tags["v2"] = site.tags["stable"]
        with self.assertRaisesRegex(Refused, "Plan changed"):
            switch(self.a, self.b, "promote", plan["approval"])
        self.assertFalse(self.a.writes or self.b.writes)

    def test_cannot_promote_without_complete_visibility_and_fencing(self):
        for key, value in (("admin", False), ("active", True), ("proxy", True),
                           ("truncated", True), ("frozen", False), ("mutate", True)):
            with self.subTest(condition=key), self.assertRaises(Refused):
                site = Fixture("b.example.org", True)
                setattr(site, key, value)
                approved(self.a, site, "promote")
            self.assertEqual(site.writes, [])

    def test_unmatched_tags_untagged_content_and_modified_bytes(self):
        with self.assertRaises(Refused):
            self.b.tags.pop("v1")
            approved(self.a, self.b, "promote")
        for site in (self.a, self.b):
            site.manifests.pop(next(iter(site.manifests)))
        self.b.tags = self.a.tags.copy()
        with self.assertRaisesRegex(Refused, "Missing child"):
            approved(self.a, self.b, "promote")
        self.a, self.b = Fixture("a.example.org", True), Fixture("b.example.org", True)
        self.b.manifests[self.b.tags["stable"]] = b"corrupt"
        with self.assertRaisesRegex(Refused, "Manifest mismatch"):
            approved(self.a, self.b, "promote")

    def test_only_known_harbor_write_denials(self):
        @contextmanager
        def denial(path, probe=False):
            self.assertTrue(probe)
            yield Response({"errors": errors})

        site = Fixture("old.example.org", True)
        site.request = denial
        for spelling in ("read-only", "read only"):
            expected = f"The system is in {spelling} mode. Any modification is prohibited."
            entry = {"code": "DENIED", "message": expected}
            errors = [entry]
            site.probe()
            for errors in ([], [entry, entry], [dict(entry, code="UNAUTHORIZED")],
                           [dict(entry, message="Unrelated error " + expected)], [{"message": expected}],
                           [dict(entry, message="The system is in read-only mode.")]):
                with self.subTest(spelling=spelling, errors=errors), self.assertRaises(Refused):
                    site.probe()

    def test_probe_failure_blocks_opening_writer(self):
        self.a.broken_probe = True
        with self.assertRaises(Refused):
            approved(self.a, self.b, "promote")
        self.assertEqual(self.b.writes, [])

    def test_uncertain_write_is_re_fenced(self):
        self.b.lose_response = True
        with self.assertRaisesRegex(Refused, "Re-fenced"):
            approved(self.a, self.b, "promote")
        self.assertTrue(self.a.frozen and self.b.frozen)
        self.assertEqual(self.b.writes, [False, True])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--drill", action="store_true")
    if parser.parse_args().drill:
        drill(verbose=True)
    else:
        unittest.main()
