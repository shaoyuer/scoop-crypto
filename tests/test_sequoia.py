import pathlib
import sys
import unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "scripts"))
import sequoia

class SequoiaTests(unittest.TestCase):
    def test_stable_tag_selection(self):
        oid = "a" * 40
        refs = ["refs/tags/sequoia-sq/v1.5.1", "refs/tags/sequoia-sq/v1.10.0",
                "refs/tags/sequoia-sq/v2.0.0-rc.1", "refs/tags/sqz/v9.0.0"]
        self.assertEqual(sequoia.latest_tag("\n".join(oid + "\t" + r for r in refs))[0], "1.10.0")
    def test_no_stable_tag(self):
        with self.assertRaises(ValueError):
            sequoia.latest_tag("a" * 40 + "\trefs/tags/sqz/v3.0.0")
    def test_signer_pin_and_sha512(self):
        good = ("[GNUPG:] VALIDSIG " + sequoia.POLICY["signing_fingerprint"] +
                " 2026-11-26 1795710081 0 4 0 1 10 00 " + sequoia.POLICY["primary_fingerprint"])
        self.assertEqual(sequoia.check_signature(good)["hash_algorithm_id"], "10")
        for bad in (good.replace(sequoia.POLICY["signing_fingerprint"], "A" * 40),
                    good + "\n[GNUPG:] REVKEYSIG 1234 bad",
                    good.replace(" 10 00 ", " 2 00 "), good + "\n" + good):
            with self.assertRaises(ValueError):
                sequoia.check_signature(bad)
