# SPDX-License-Identifier: Apache-2.0
"""Offline checks. The separate live.py fixture uses loopback Harbor services."""
import argparse
import base64
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import MagicMock, patch

import registry as client
import replicate as r

ONE = r.sha(b"one")
TWO = r.sha(b"two")
ORIGIN = "https://harbor.example.org"
GRAPH = {"projects": {"root": ["mid", "sibling"], "mid": ["base"], "sibling": ["base"]}}
ORDER = ["root", "mid", "base", "sibling"]


def data(obj):
    return json.dumps(obj, separators=(",", ":")).encode()


def args(**override):
    opts = dict(source=ORIGIN, target="https://mirror.example.org", mode="local", project="root",
                destination="private", map=[], links=None, tag=["stable"], repository=["team/app"],
                source_auth=None, target_auth=None, source_ca=None, target_ca=None, apply=None,
                all_tags=False, all_repositories=False)
    return argparse.Namespace(**dict(opts, **override))


def response(body, status=200, total=None):
    res = MagicMock()
    res.read = io.BytesIO(body).read
    res.status = status
    res.getheader.return_value = total
    return res


def site():
    api = MagicMock()
    api.identity = {"origin": ORIGIN, "user": "tester", "ca": "system"}
    api.project.side_effect = lambda name: {"id": [*ORDER, "private"].index(name) + 1,
                                            "proxy": False, "public": "false"}
    api.resolve.return_value = None
    api.grant.return_value = "grant"
    return api


def image_doc():
    config = {"digest": ONE, "size": 3, "mediaType": "application/vnd.oci.image.config.v1+json"}
    layer = {"digest": TWO, "size": 3, "mediaType": "application/vnd.oci.image.layer.v1.tar"}
    return {"schemaVersion": 2, "config": config, "layers": [layer]}


class Inputs(unittest.TestCase):
    def test_depth_first_unique(self):
        self.assertEqual(r.order(GRAPH, "root"), ORDER)

    def test_duplicate_keys_rejected(self):
        with self.assertRaises(r.Refused):
            r.document(b'{"projects":{}, "projects":{}}')

    def test_invalid_graph(self):
        for graph in ({"root": ["root"]}, {"a": ["b"], "b": ["a"]}, {"root": ["a", "a"]},
                      {"root": ["../other"]}, {"root": []}, {"a": ["b"], "b": ["c"], "c": ["d"],
                      "d": ["e"], "e": ["f"]}, {"a": ["b", "c"], "b": list("defghijklmnopqrs"),
                      "c": list("defghijklmnopqrs")}):
            with self.subTest(graph=graph), self.assertRaises(r.Refused):
                r.order({"projects": graph}, "root")

    def test_bad_path_and_collisions(self):
        for option in (args(project="ROOT"), args(tag=["0", "0"]), args(tag=["a:b"]),
                       args(repository=["../image"]), args(repository=["repo%2Fapp"]),
                       args(target=ORIGIN, destination="root"), args(destination="private/foo"),
                       args(map=["unexpected"]), args(all_repositories=True, repository=[])):
            with self.subTest(option=option), self.assertRaises(r.Refused):
                r.settings(option)

    def test_linked_mode_mapping(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "links.json"
            path.write_bytes(data(GRAPH))
            opt = args(links=path, mode="linked", destination=None)
            for mapping in (["root=main"], [name + "=same" for name in ORDER], []):
                opt.map = mapping
                with self.assertRaises(r.Refused):
                    r.settings(opt)
            opt.map = [name + "=mirror-" + name for name in ORDER]
            self.assertEqual(r.settings(opt)["mapping"]["mid"], "mirror-mid")

    def test_auth_permissions_symlinks_and_fields(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "auth"
            path.write_bytes(data({"username": "user", "password": "pass"}))
            path.chmod(0o600)
            self.assertEqual(client.private_auth(path), ("user", "Basic dXNlcjpwYXNz"))
            link = path.with_suffix(".link")
            link.symlink_to(path)
            with self.assertRaises(OSError):
                client.private_auth(link)
            path.chmod(0o640)
            with self.assertRaises(r.Refused):
                client.private_auth(path)
            path.chmod(0o600)
            path.write_bytes(data({"username": "user:pass", "password": "pass"}))
            with self.assertRaises(r.Refused):
                client.private_auth(path)

    def test_empty_custom_ca_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            ca = Path(directory) / "ca.pem"
            ca.touch()
            with patch.object(client, "private_auth", return_value=("guest", "Basic test")):
                with self.assertRaisesRegex(r.Refused, "Empty trust bundle"):
                    client.Harbor(ORIGIN, None, ca)

    def test_strict_https(self):
        self.assertEqual(client.authority(ORIGIN + ":5443"), "harbor.example.org:5443")
        for origin in ["http://site", ORIGIN + "/", ORIGIN + "?other", ORIGIN + "#", "https://a@b",
                       ORIGIN + ":0", "https://a:b@c", ORIGIN + ":65536", ORIGIN + "\nother"]:
            with self.subTest(origin=origin), self.assertRaises(r.Refused):
                client.authority(origin)

    def test_reject_unrelated_upload_locations(self):
        prefix = "/v2/demo/app/blobs/uploads/"
        good = prefix + "upload-1?_state=abcdef_-=="
        self.assertEqual(client.upload_path(ORIGIN, prefix, ORIGIN + good, ONE), good + "&digest=" + ONE)
        for location in ["//other.org" + good, "https://other.org" + good, prefix + "../bad",
                         prefix + "bad?digest=oops", prefix + "bad?_state=foo&other=x", "/api/v2.0/x"]:
            with self.subTest(location=location), self.assertRaises(r.Refused):
                client.upload_path(ORIGIN, prefix, location, ONE)


class Transport(unittest.TestCase):
    def setUp(self):
        self.h = client.Harbor.__new__(client.Harbor)
        self.h.request = MagicMock()
        self.h.origin = ORIGIN

    def mock(self, *replies):
        self.h.request.side_effect = [MagicMock(__enter__=MagicMock(return_value=res)) for res in replies]

    def test_permission_and_order(self):
        grant = {"access": [{"type": "repository", "name": "root/r", "actions": ["pull"]}],
                 "cp_links": {"root/r": [10, 20]}}
        token = "x." + base64.urlsafe_b64encode(data(grant)).decode() + ".x"
        self.mock(*(response(data({"token": token})) for _ in range(3)))
        self.assertEqual(self.h.grant("root/r", links=[10, 20]), token)
        with self.assertRaises(r.Refused):
            self.h.grant("root/r", links=[20, 10])
        with self.assertRaises(r.Refused):
            self.h.grant("root/r", write=True)

    def test_two_pages_and_unstable_listing(self):
        rows = [{"id": i, "name": "team/app" + str(i)} for i in range(1, 102)]
        self.mock(response(data(rows[:100]), total=101), response(data(rows[100:]), total=101))
        self.assertEqual(list(self.h.repositories("team"))[-1], "app101")
        for page, count in ((rows[:1], 101), ([], 100)):
            self.mock(response(data(rows[:100]), total=101), response(data(page), total=count))
            with self.assertRaises(r.Refused):
                list(self.h.repositories("team"))

    def test_own_content_and_tag_creation_paths(self):
        self.mock(response(data({"digest": ONE})), response(b"", 201))
        self.assertEqual(self.h.resolve("demo/team/app", "v1"), ONE)
        self.h.add_tag("demo/team/app", ONE, "release")
        call = self.h.request.call_args
        self.assertEqual(call.args, ("POST", "/api/v2.0/projects/demo/repositories/team%252Fapp/artifacts/"
                                     + ONE + "/tags"))
        self.assertEqual(call.kwargs["expected"], (201,))

    def test_blob_and_manifest_tampering(self):
        self.mock(response(b"bad"), response(b"only"), response(b"one", total=TWO))
        with self.assertRaises(r.Refused):
            self.h.read_blob("demo/app", ONE, 3, "token")
        with self.assertRaises(r.Refused):
            self.h.read_blob("demo/app", ONE, 3, "token")
        with self.assertRaises(r.Refused):
            self.h.manifest("demo/app", ONE, "token")

    def test_redirect_refused_without_following(self):
        h = client.Harbor.__new__(client.Harbor)
        h.host, h.basic, h.context = "host", "Basic credential", None
        with patch("http.client.HTTPSConnection") as connect:
            connect.return_value.getresponse.return_value.__enter__.return_value.status = 307
            with self.assertRaisesRegex(r.Refused, "307"):
                h.resolve("project/path", "tag")
            connect.return_value.request.assert_called_once()
            connect.return_value.close.assert_called_once()


class Planning(unittest.TestCase):
    def setUp(self):
        self.source, self.target = site(), site()
        self.source.resolve.side_effect = lambda p, _: {"mid": ONE, "base": TWO}.get(p.split("/")[0])
        self.source.manifest.return_value = (ONE, None, None)
        self.plan = dict(r.settings(args()), order=ORDER, mode="flattened",
                         mapping=dict.fromkeys(ORDER, "private"), links=GRAPH["projects"])

    def test_flatten_records_lower_priority_and_checks_view(self):
        plan = r.make_plan(self.plan, self.source, self.target)
        self.assertEqual(plan["copies"][0]["source"], "mid")
        self.assertEqual(plan["shadowed"][0]["digest"], TWO)
        self.source.grant.assert_called_once_with("root/team/app", links=[1, 2, 3, 4])
        self.source.manifest.assert_called_once_with("root/team/app", "stable", "grant")

    def test_all_repositories_preserves_child_only_paths(self):
        self.source.repositories.side_effect = lambda name: ["team/app"] if name != "base" else ["team/child"]
        self.source.tags.side_effect = lambda repo: ["beta"] if repo == "base/team/child" else (
            ["stable"] if repo == "mid/team/app" else [])
        selection = dict(self.plan, repositories=[], tags=[])
        self.assertEqual(list(r.inventory(selection, self.source)), [("team/app", ["stable"]), ("team/child", ["beta"])])

    def test_empty_and_excessive_selection_refused(self):
        for n in (0, 257):
            self.source.tags.return_value = ["v" + str(i) for i in range(n)]
            with self.subTest(tag_count=n), self.assertRaises(r.Refused):
                list(r.inventory(dict(self.plan, tags=[]), self.source))

    def test_proxy_leaf_only_via_root(self):
        original = self.source.project.side_effect
        self.source.project.side_effect = lambda name: dict(original(name), proxy=name == "base")
        r.make_plan(self.plan, self.source, self.target)
        with self.assertRaisesRegex(r.Refused, "Proxy cache"):
            r.make_plan(dict(self.plan, mode="linked"), self.source, self.target)

    def test_mismatched_lookup_refused(self):
        self.source.manifest.return_value = (TWO, None, None)
        with self.assertRaises(r.Refused):
            r.make_plan(self.plan, self.source, self.target)

    def test_target_conflict_and_public_target_refused(self):
        self.target.resolve.return_value = TWO
        with self.assertRaises(r.Refused):
            r.make_plan(self.plan, self.source, self.target)
        self.target.resolve.return_value = None
        self.target.project.side_effect = None
        self.target.project.return_value = dict(id=10, public="true", proxy=False)
        with self.assertRaises(r.Refused):
            r.make_plan(self.plan, self.source, self.target)

    def test_approval_pins_source_and_destination(self):
        self.source.resolve.side_effect = None
        self.source.resolve.return_value = ONE
        with patch.object(r, "Harbor", side_effect=[self.source, self.target] * 3), patch.object(r, "apply") as apply:
            first = r.execute(args())
            self.assertTrue(first["dry_run"])
            apply.assert_not_called()
            opt = args(apply=first["approval"])
            with self.assertRaises(r.Refused):
                r.execute(args(apply=opt.apply, destination="mid"))
            apply.assert_not_called()
            self.assertFalse(r.execute(opt)["dry_run"])
            apply.assert_called_once()

    def test_concurrent_tag_or_source_move_before_publication(self):
        for source_values, target_values in [([ONE, TWO], [None, None]), ([ONE], [None, ONE])]:
            with self.subTest(source=source_values), patch.object(r, "transfer"):
                self.setUp()
                plan = r.make_plan(self.plan, self.source, self.target)
                self.source.resolve.side_effect = source_values
                self.target.resolve.side_effect = target_values
                with self.assertRaises(r.Refused):
                    r.apply(plan, self.source, self.target)
                self.target.add_tag.assert_not_called()

    def test_changed_project_id_stops_before_transfer(self):
        plan = r.make_plan(self.plan, self.source, self.target)
        self.target.project.side_effect = None
        self.target.project.return_value = dict(id=10, public="false", proxy=False)
        with patch.object(r, "transfer") as transfer, self.assertRaisesRegex(r.Refused, "Destination project changed"):
            r.apply(plan, self.source, self.target)
        transfer.assert_not_called()
        self.target.add_tag.assert_not_called()

    def test_verify_never_adds_existing_tag(self):
        self.target.resolve.return_value = ONE
        self.target.manifest.return_value = (ONE, None, None)
        plan = r.make_plan(self.plan, self.source, self.target)
        with patch.object(r, "transfer") as transfer:
            r.apply(plan, self.source, self.target)
            self.assertFalse(transfer.call_args.args[-1])
        self.target.add_tag.assert_not_called()


class Copies(unittest.TestCase):
    def test_index_order_dedup_and_complete_readback(self):
        source, target = site(), site()
        child = data(image_doc())
        item = {"digest": r.sha(child), "size": len(child), "mediaType": r.IMAGES[0]}
        index = data({"schemaVersion": 2, "manifests": [item, item]})
        manifests = {r.sha(index): (r.INDEXES[0], index), r.sha(child): (r.IMAGES[0], child)}
        source.manifest.side_effect = target.manifest.side_effect = lambda _, ref, grant: (ref, *manifests[ref])
        r.transfer(source, target, "root/app", "private/app", r.sha(index), "read", "write", True)
        self.assertEqual([c.args[1] for c in target.push_manifest.call_args_list], [r.sha(child), r.sha(index)])
        self.assertEqual([c.args[1] for c in target.read_blob.call_args_list], [ONE, TWO])
        self.assertEqual(target.manifest.call_count, 2)

    def test_verify_does_not_republish(self):
        source, target = site(), site()
        raw = data(image_doc())
        target.manifest.return_value = source.manifest.return_value = (r.sha(raw), r.IMAGES[0], raw)
        r.transfer(source, target, "root/app", "private/app", r.sha(raw), "read", "write", False)
        target.push_blob.assert_not_called()
        target.push_manifest.assert_not_called()
        self.assertEqual(target.read_blob.call_count, 2)

    def test_nonlocal_blob_rejected(self):
        for field in ({"urls": ["https://example.org"]}, {"data": "external"}, {"size": 1 << 34}):
            with self.assertRaises(r.Refused):
                r.descriptor(dict({"digest": ONE, "size": 42, "mediaType": "application/octet-stream"}, **field))

    def test_remote_readback_failure(self):
        source, target = site(), site()
        raw = data(image_doc())
        source.manifest.return_value = (r.sha(raw), r.IMAGES[0], raw)
        target.manifest.return_value = (TWO, r.IMAGES[0], b"corrupt")
        with self.assertRaises(r.Refused):
            r.transfer(source, target, "root/app", "private/app", r.sha(raw), "read", "write", True)
