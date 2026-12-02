# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT

"""A second run against an application that exists: /applications/set for a single-valued attribute.

    python3 -m unittest discover -s scripts -p 'test_*.py'
"""

import unittest

import configure_iya_sts

BASE = "https://sts.example/realm/r1"
SINGLE = "the attribute oauthIdTokenSignedResponseAlg is not one of the multi-valued attributes add takes"


def plan():
    return [
        {"when": "create", "path": f"{BASE}/admin-api/applications/create", "why": "register", "body": {}},
        {"when": "exists", "path": f"{BASE}/admin-api/applications/add", "why": "add oauthRedirectUri",
         "body": {"application": "c", "attribute": "oauthRedirectUri", "value": "https://rp/cb"}},
        {"when": "exists", "path": f"{BASE}/admin-api/applications/add", "why": "add oauthIdTokenSignedResponseAlg",
         "body": {"application": "c", "attribute": "oauthIdTokenSignedResponseAlg", "value": "ES256"}},
    ]


class ApplyExistingTests(unittest.TestCase):
    def test_a_single_valued_attribute_is_set_when_add_refuses_it(self):
        sent = []

        def api(path, body):
            sent.append((path, body["attribute"]))
            if path == "/applications/add" and body["attribute"] == "oauthIdTokenSignedResponseAlg":
                return {"body": {"ok": False, "errors": [SINGLE]}}
            if path == "/applications/add":
                return {"body": {"ok": False, "errors": ["the value is already there"]}}
            return {"body": {"ok": True}}

        configure_iya_sts.apply_existing(api, plan(), BASE)
        self.assertEqual(sent, [
            ("/applications/add", "oauthRedirectUri"),
            ("/applications/add", "oauthIdTokenSignedResponseAlg"),
            ("/applications/set", "oauthIdTokenSignedResponseAlg"),
        ])

    def test_a_set_that_is_refused_too_stops_the_run(self):
        def api(path, body):
            if body["attribute"] == "oauthIdTokenSignedResponseAlg":
                return {"body": {"ok": False, "errors": [SINGLE if path.endswith("/add") else "not a known algorithm"]}}
            return {"body": {"ok": True}}

        with self.assertRaises(RuntimeError) as raised:
            configure_iya_sts.apply_existing(api, plan(), BASE)
        self.assertIn("add oauthIdTokenSignedResponseAlg", str(raised.exception))

    def test_any_other_refusal_is_not_retried(self):
        sent = []

        def api(path, body):
            sent.append(path)
            return {"body": {"ok": False, "errors": ["the application does not exist"]}}

        with self.assertRaises(RuntimeError):
            configure_iya_sts.apply_existing(api, plan(), BASE)
        self.assertEqual(sent, ["/applications/add"])


if __name__ == "__main__":
    unittest.main()
