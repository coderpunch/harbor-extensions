"""Offline guardrails for the Keycloak realm example. No Keycloak connection."""

import json
from pathlib import Path
import unittest


def unique_keys(items):
    values = dict(items)
    if len(items) != len(values):
        raise ValueError("duplicate key in realm")
    return values


REALM = json.loads(Path(__file__).with_name("harbor-realm.json").read_text(encoding="utf-8"),
                   object_pairs_hook=unique_keys)


class BrokerExample(unittest.TestCase):
    def test_harbor_policy_and_realm_agree(self):
        policy_file = Path(__file__).resolve().parents[1] / "policy.example.json"
        policy = json.loads(policy_file.read_text(encoding="utf-8"), object_pairs_hook=unique_keys)
        client, = REALM["clients"]
        self.assertEqual(client["clientId"], policy["client_id"])
        self.assertEqual(policy["issuer"], "https://login.example.org/realms/" + REALM["realm"])
        self.assertEqual(client["redirectUris"], [policy["harbor"] + "/c/oidc/callback"])
        managed = {name for project in policy["projects"] for name in project["groups"]}
        self.assertEqual({group["name"] for group in REALM["groups"]}, managed)

    def test_isolated_and_unprivileged(self):
        self.assertEqual(REALM["realm"], "harbor")
        self.assertEqual(REALM["sslRequired"], "all")
        self.assertFalse(REALM["registrationAllowed"])
        self.assertFalse(REALM["editUsernameAllowed"])
        self.assertFalse(REALM["duplicateEmailsAllowed"])
        self.assertTrue(REALM["bruteForceProtected"])
        for setting in ("users", "identityProviders", "defaultGroups", "components", "roles"):
            self.assertFalse(REALM.get(setting))
        names = ("harbor-acme-read", "harbor-acme-write", "harbor-acme-maintain")
        self.assertCountEqual(REALM["groups"], [{"name": name} for name in names])

    def test_disabled_confidential_client(self):
        client, = REALM["clients"]
        self.assertEqual(client["clientId"], "harbor")
        self.assertEqual(client["protocol"], "openid-connect")
        self.assertEqual(client["clientAuthenticatorType"], "client-secret")
        self.assertNotIn("secret", client)
        self.assertTrue(client["standardFlowEnabled"])
        for key in ("enabled", "publicClient", "implicitFlowEnabled", "directAccessGrantsEnabled",
                    "serviceAccountsEnabled", "fullScopeAllowed"):
            self.assertIs(client[key], False, key)
        self.assertEqual(client["webOrigins"], [])
        self.assertEqual(client["redirectUris"], ["https://registry.example.org/c/oidc/callback"])
        self.assertEqual(client["attributes"]["pkce.code.challenge.method"], "S256")

    def test_explicit_group_claim(self):
        client, = REALM["clients"]
        self.assertEqual(REALM["attributes"]["CreateDefaultClientScopes"], "true")
        self.assertEqual(client["defaultClientScopes"], ["basic", "profile", "email"])
        scope, = REALM["clientScopes"]
        self.assertEqual(scope["name"], "groups")
        self.assertEqual(client["optionalClientScopes"], [scope["name"]])
        self.assertEqual(scope["protocol"], client["protocol"])
        mapper, = scope["protocolMappers"]
        self.assertEqual(mapper["protocolMapper"], "oidc-group-membership-mapper")
        self.assertEqual(mapper["protocol"], client["protocol"])
        self.assertEqual(mapper["config"]["claim.name"], "groups")
        self.assertEqual(mapper["config"]["full.path"], "false")
        self.assertEqual(mapper["config"]["id.token.claim"], "true")
        self.assertEqual(mapper["config"]["userinfo.token.claim"], "true")
        self.assertEqual(mapper["config"]["access.token.claim"], "false")


if __name__ == "__main__":
    unittest.main()
