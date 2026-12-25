#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Exercise Portal inventory generation with small, offline, multi-platform OCI fixtures."""

import base64
import hashlib
import io
import json
from pathlib import Path
import runpy
import shutil
import tarfile
import tempfile
import unittest
from unittest.mock import patch

SCRIPTS = Path(__file__).resolve().parent
inventory = runpy.run_path(str(SCRIPTS / "portal-inventory.py"))
generate = inventory["generate"]
HTML, BUILD = inventory["HTML"], inventory["EVIDENCE"]
VERSION = "v2.16.0-cp.15"
REVISION = "a" * 40


def sha(data):
    return hashlib.sha256(data).hexdigest()


def encode(obj):
    return json.dumps(obj).encode()


def npm(name, version, dev=False):
    return {
        "version": version, "dev": dev, "license": "MIT",
        "resolved": f"https://registry.npmjs.org/{name}/-/{name.split('/')[-1]}-{version}.tgz",
        "integrity": "sha512-" + base64.b64encode(b"x" * 64).decode(),
    }


def layer(files):
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode="w:gz") as archive:
        for path, content in files.items():
            member = tarfile.TarInfo(path)
            if content is None:
                member.type = tarfile.SYMTYPE
                member.linkname = "/unrelated"
            else:
                member.size = len(content)
            archive.addfile(member, io.BytesIO(content))
    return data.getvalue()


def asset_sums(files):
    return "".join(
        f"{sha(content)}  ./{path[len(HTML):]}\n"
        for path, content in sorted(files.items())
        if path.startswith(HTML) and not path.startswith(HTML + "cp/")
    ).encode()


class PortalInventory(unittest.TestCase):
    def setUp(self):
        tmpdir = tempfile.TemporaryDirectory()
        self.addCleanup(tmpdir.cleanup)
        self.root = Path(tmpdir.name)
        (self.root / "scripts").mkdir()
        (self.root / "portal/build").mkdir(parents=True)
        shutil.copyfile(SCRIPTS / "release-evidence.py", self.root / "scripts/release-evidence.py")
        (self.root / "scripts/prepare.sh").write_text(f"commit={REVISION}\nsource_version=v2.16.0\n")
        self.enterContext(patch.dict(generate.__globals__, ROOT=self.root))
        self.files = {
            HTML + "index.html": b'<script src="main-ABCD1234.js"></script> /cp/panel.js',
            HTML + "main-ABCD1234.js": b'import{a}from"./chunk-ABCD5678.js";',
            HTML + "chunk-ABCD5678.js": b'"ng-version","21.2.28"',
            HTML + "swagger-ui-index.html": b"swagger-ui.bundle.js",
            HTML + "swagger-ui.bundle.js": b'PACKAGE_VERSION:"5.32.15"',
            HTML + "swagger.json": b"{}",
            HTML + "3rdpartylicenses.txt": b"Package: @angular/core\nPackage: @babel/runtime\nMIT\n",
            HTML + "cp/panel.js": b"panel",
            BUILD + "revision": (REVISION + "\n").encode(),
        }
        for app, name, version in (("angular", "@angular/core", "21.2.28"), ("swagger", "swagger-ui", "5.32.15")):
            packages = {
                "": {"dependencies": {name: version}},
                "node_modules/" + name: npm(name, version),
                "node_modules/dev-only": npm("dev-only", "0.0.1", dev=True),
                "node_modules/shared": npm("shared", "1.0.0"),
            }
            if app == "angular":
                packages["node_modules/@babel/runtime"] = npm("@babel/runtime", "7.0.0", dev=True)
                packages["node_modules/shared/node_modules/shared"] = npm("shared", "0.1.0")
            self.files[BUILD + app + "/package-lock.json"] = encode({"lockfileVersion": 3, "packages": packages})
        self.pin()
        self.files[BUILD + "SHA256SUMS"] = asset_sums(self.files)

    def pin(self):
        (self.root / "portal/build/locks.sha256").write_text("".join(
            f"{sha(self.files[BUILD + app + '/package-lock.json'])}  {app}/package-lock.json\n"
            for app in ("angular", "swagger")
        ))

    def image(self, platforms=("amd64", "arm64"), other=None, name="harbor-portal"):
        path = self.root / "image.tar"
        blobs = {}

        def blob(data):
            if isinstance(data, dict):
                data = encode(data)
            digest = sha(data)
            blobs["blobs/sha256/" + digest] = data
            return {"digest": "sha256:" + digest, "size": len(data)}

        manifests = []
        base = blob(layer({HTML + "stale.html": b"old"}))
        for arch in platforms:
            config = blob({"architecture": arch, "os": "linux", "config": {"Labels": {
                "io.coderpunch.harbor.upstream": "https://github.com/goharbor/harbor/tree/v2.16.0",
                "org.opencontainers.image.version": VERSION,
            }}})
            assets = dict(other if other and arch == "arm64" else self.files)
            # A directory whiteout and its opaque counterpart have the same effect here.
            # Even a whiteout after the additions must only erase content from earlier layers.
            assets["usr/share/nginx/.wh.html" if arch == "amd64" else HTML + ".wh..wh..opq"] = b""
            desc = blob({"config": config, "layers": [base, blob(layer(assets))]})
            desc["platform"] = {"architecture": arch, "os": "linux"}
            manifests.append(desc)
        index = blob({"manifests": manifests})
        index["annotations"] = {
            "io.containerd.image.name": f"ghcr.io/test/{name}:{VERSION}",
            "org.opencontainers.image.created": "2026-12-24T13:00:00Z",
        }
        blobs["index.json"] = encode({"manifests": [index]})
        with tarfile.open(path, "w") as archive:
            for key, data in blobs.items():
                member = tarfile.TarInfo(key)
                member.size = len(data)
                archive.addfile(member, io.BytesIO(data))
        return path, index["digest"]

    def test_packages_and_identity(self):
        image = self.image()
        doc = generate(*image)
        self.assertEqual(doc, generate(*image))
        locks = inventory["verified_locks"](*image)
        self.assertEqual(set(locks), {"angular", "swagger"})
        for app, raw in locks.items():
            self.assertEqual(raw, self.files[BUILD + app + "/package-lock.json"])
            self.assertIn("node_modules/dev-only", json.loads(raw)["packages"])
        self.assertIn(image[1], doc["name"])
        self.assertIn(REVISION, doc["creationInfo"]["comment"])
        self.assertIn(sha(self.files[BUILD + "SHA256SUMS"]), doc["creationInfo"]["comment"])
        packages = doc["packages"]
        self.assertCountEqual([p["name"] for p in packages],
                              ["@angular/core", "@babel/runtime", "swagger-ui", "shared", "shared", "shared"])
        ids = {p["SPDXID"] for p in packages}
        self.assertEqual(len(ids), len(packages))
        self.assertEqual(ids, {r["relatedSpdxElement"] for r in doc["relationships"]})
        core, = [p for p in packages if p["name"] == "@angular/core"]
        self.assertTrue(core["SPDXID"].startswith("SPDXRef-frontend-angular-"))
        self.assertEqual(core["externalRefs"][0]["referenceLocator"], "pkg:npm/%40angular/core@21.2.28")
        self.assertEqual(core["checksums"], [{"algorithm": "SHA512", "checksumValue": "78" * 64}])

    def test_image_identity(self):
        with self.assertRaisesRegex(ValueError, "index digest"):
            generate(self.image()[0], "sha256:" + "0" * 64)
        with self.assertRaisesRegex(ValueError, "Portal image"):
            generate(*self.image(name="harbor-core"))
        for platforms in [("arm64",), ("amd64", "amd64"), ("amd64", "s390x")]:
            with self.subTest(platforms=platforms), self.assertRaisesRegex(ValueError, "platform"):
                generate(*self.image(platforms=platforms))
        other = self.files.copy()
        other[HTML + "swagger.json"] = b'{"version":1}'
        other[BUILD + "SHA256SUMS"] = asset_sums(other)
        with self.assertRaisesRegex(ValueError, "different frontend"):
            generate(*self.image(other=other))

    def test_layer_blob_must_match_its_descriptor(self):
        path, digest = self.image()
        with tarfile.open(path) as archive:
            first_layer = archive.next()
        with path.open("r+b") as stream:
            stream.seek(first_layer.offset_data)
            stream.write(b"changed")
        with self.assertRaisesRegex(ValueError, "blob digest mismatch"):
            generate(path, digest)

    def test_unverified_inputs(self):
        for key, content, error in [
            (BUILD + "revision", b"other", "revision"),
            (BUILD + "angular/package-lock.json", b"{}", "lockfile"),
            (BUILD + "swagger/package-lock.json", b"{}", "lockfile"),
            (BUILD + "SHA256SUMS", self.files[BUILD + "SHA256SUMS"] * 2, "duplicate"),
            (HTML + "unexpected.js", b"new", "asset"),
            (HTML + "main-ABCD1234.js", b"edited", "asset"),
            (HTML + "../misplaced", b"invalid", "ambiguous"),
            (HTML + "index.html", None, "non-regular"),
        ]:
            with self.subTest(key=key), patch.dict(self.files, {key: content}), self.assertRaisesRegex(ValueError, error):
                generate(*self.image())
        del self.files[HTML + "swagger.json"]
        with self.assertRaisesRegex(ValueError, "asset"):
            generate(*self.image())

    def test_versions_even_with_new_manifest(self):
        for filename in ("chunk-ABCD5678.js", "swagger-ui.bundle.js"):
            with self.subTest(filename=filename), patch.dict(self.files, {HTML + filename: b"old"}):
                self.files[BUILD + "SHA256SUMS"] = asset_sums(self.files)
                with self.assertRaisesRegex(ValueError, "version"):
                    generate(*self.image())

    def test_ng_version_must_be_in_an_imported_chunk(self):
        self.files[HTML + "chunk-ABCD2222.js"] = b"unrelated"
        self.files[HTML + "main-ABCD1234.js"] = b'import{a}from"./chunk-ABCD2222.js";'
        self.files[BUILD + "SHA256SUMS"] = asset_sums(self.files)
        with self.assertRaisesRegex(ValueError, "version"):
            generate(*self.image())
        del self.files[HTML + "chunk-ABCD2222.js"]
        self.files[BUILD + "SHA256SUMS"] = asset_sums(self.files)
        with self.assertRaisesRegex(ValueError, "imports"):
            inventory["verified_locks"](*self.image())

    def test_invalid_npm_entries_even_with_matching_pin(self):
        key = BUILD + "swagger/package-lock.json"
        for name, field, value, reason in [
            ("swagger-ui", "resolved", "file:./test", "source"),
            ("swagger-ui", "integrity", "sha512-eA==", "integrity"),
            ("dev-only", "integrity", "sha512-eA==", "integrity"),
        ]:
            with self.subTest(name=name, field=field), patch.dict(self.files):
                lock = json.loads(self.files[key])
                lock["packages"]["node_modules/" + name][field] = value
                self.files[key] = encode(lock)
                self.pin()
                with self.assertRaisesRegex(ValueError, reason):
                    generate(*self.image())


if __name__ == "__main__":
    unittest.main()
