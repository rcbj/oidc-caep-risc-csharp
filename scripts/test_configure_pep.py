# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT

"""--pep defaults and the certificate request's subject.

    python3 -m unittest discover -s scripts -p 'test_*.py'
"""

import subprocess
import tempfile
import unittest
from pathlib import Path

import configure_iya_sts


class ConfigurePepTests(unittest.TestCase):
    def test_a_bare_pep_is_local(self):
        args = configure_iya_sts.parse_args(["--pep"], env={})
        self.assertEqual(args["pep"], "local")
        self.assertEqual(args["pepName"], configure_iya_sts.PEP_NAME)

    def test_the_pep_account_is_this_languages_own(self):
        # A PEP account every language's demo shared was re-bound by whichever installed last.
        self.assertEqual(configure_iya_sts.PEP_NAME, "pep-oidc-caep-risc-csharp-demo")

    def test_central_and_a_name(self):
        args = configure_iya_sts.parse_args(["--pep", "central", "--pep-name", "pep-other"], env={})
        self.assertEqual(args["pep"], "central")
        self.assertEqual(args["pepName"], "pep-other")

    def test_a_bad_mode_is_refused(self):
        with self.assertRaises(RuntimeError) as raised:
            configure_iya_sts.parse_args(["--pep", "edge"], env={})
        self.assertIn("central or local", str(raised.exception))

    def test_the_certificate_request_names_the_pep_account(self):
        with tempfile.TemporaryDirectory() as tmp:
            key = Path(tmp) / "pep-key.pem"
            configure_iya_sts.make_pep_key(key)
            csr = configure_iya_sts.pep_csr(key, "pep-oidc-caep-risc-csharp-demo")
            shown = subprocess.run(
                ["openssl", "req", "-in", "/dev/stdin", "-noout", "-subject"],
                input=csr, check=True, capture_output=True, text=True,
            )
            subject = shown.stdout
            self.assertIn("pep-oidc-caep-risc-csharp-demo", subject)
            self.assertNotIn("localhost", subject.lower())


if __name__ == "__main__":
    unittest.main()
