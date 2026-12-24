"""Offline renderer checks. Execute with python3 -B deploy/policy/test_render.py."""

import argparse
from pathlib import Path
import subprocess
import tempfile
import unittest

from render import render


class PolicyTests(unittest.TestCase):
    def setUp(self):
        self.args = argparse.Namespace(
            scope="harbor.example.org:8443/team",
            builder="https://build.example.org/ci",
            public_key=None,
            github_workflow="https://github.com/example/repo/.github/workflows/build.yml@refs/heads/main",
            pull_secret="kyverno-registry",
        )

    def test_keyless(self):
        spec = render(self.args)["spec"]
        self.assertEqual(spec["failurePolicy"], "Fail")
        self.assertEqual(spec["validationActions"], ["Deny"])
        self.assertEqual(spec["matchImageReferences"], [{"glob": self.args.scope + "/*"}])
        self.assertEqual(spec["credentials"]["secrets"], ["kyverno-registry"])
        cosign = spec["attestors"][0]["cosign"]
        self.assertEqual(cosign["keyless"]["identities"], [{
            "issuer": "https://token.actions.githubusercontent.com", "subject": self.args.github_workflow,
        }])
        self.assertEqual(cosign["ctlog"], {"url": "https://rekor.sigstore.dev"})
        self.assertEqual({a["intoto"]["type"] for a in spec["attestations"]}, {
            "https://sigstore.dev/cosign/sign/v1",
            "https://slsa.dev/provenance/v1",
            "https://spdx.dev/Document",
        })

    def test_public_key(self):
        self.args.github_workflow = self.args.pull_secret = None
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            key = root / "private"
            subprocess.run(["openssl", "genpkey", "-algorithm", "EC", "-pkeyopt",
                            "ec_paramgen_curve:P-256", "-out", key], check=True)
            self.args.public_key = key
            with self.assertRaises(ValueError):
                render(self.args)
            public = root / "public"
            subprocess.run(["openssl", "pkey", "-in", key, "-pubout", "-out", public], check=True)
            self.args.public_key = public
            spec = render(self.args)["spec"]
            self.assertNotIn("credentials", spec)
            self.assertEqual(spec["attestors"][0]["cosign"]["key"]["data"], public.read_text())
            public.write_text(public.read_text() * 2)
            with self.assertRaises(ValueError):
                render(self.args)

    def test_exact_matching(self):
        for key, val in [
            ("scope", "harbor.example.org/*"),
            ("scope", "harbor.example.org:65536/demo"),
            ("scope", "harbor.example.org/demo/injected"),
            ("scope", "harbor.example.org/"),
            ("scope", "localhost"),
            ("builder", "https://example.org/*"),
            ("builder", "http://example.org/build"),
            ("github_workflow", "https://github.com/example/repo/*"),
            ("pull_secret", "some\nname"),
        ]:
            with self.subTest(field=key), self.assertRaises(ValueError):
                render(argparse.Namespace(**{**vars(self.args), key: val}))


if __name__ == "__main__":
    unittest.main()
