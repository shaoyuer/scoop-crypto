import copy
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "scripts"))
import rnp_compat as compat


class CompatibilityEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.old = {"package": "rnp", "version": "0.18.1", "sha256": "a" * 64, "pqc_enabled": False}
        self.new = {"package": "rnp", "version": "0.19.0", "sha256": "b" * 64}
        self.report = {
            "schema": compat.SCHEMA, "mode": "strict", "workflow_run": "123", "workflow_commit": "c" * 64,
            "previous": {k: self.old[k] for k in ("package", "version", "sha256")},
            "candidate": self.new.copy(),
            "profiles": {"rsa": list(compat.CHECKS)},
        }

    def validate(self, report=None, old=None, new=None):
        return compat.validate_report(self.report if report is None else report,
                                      self.old if old is None else old,
                                      self.new if new is None else new, "123", "c" * 64)

    def test_complete_strict_report_accepted(self):
        self.assertEqual(self.validate(), self.report)

    def test_fail_closed_on_bad_report(self):
        for key, value in (("mode", "diagnostic"), ("workflow_run", "124"),
                           ("workflow_commit", "d" * 64), ("profiles", {}),
                           ("candidate", {**self.new, "sha256": "f" * 64}),
                           ("previous", {**self.report["previous"], "version": "0.18.0"})):
            with self.subTest(key=key):
                with self.assertRaises(ValueError):
                    self.validate({**self.report, key: value})
        partial = copy.deepcopy(self.report)
        partial["profiles"]["rsa"].pop()
        with self.assertRaises(ValueError):
            self.validate(partial)

    def test_rollback_stale_baseline_and_wrong_channel_rejected(self):
        for new in ({**self.new, "version": "0.17.0"}, {**self.new, "version": "0.18.1"},
                    {**self.new, "package": "rnp-pqc"}, {**self.new, "sha256": self.old["sha256"]}):
            with self.subTest(new=new):
                with self.assertRaises(ValueError):
                    self.validate(new=new)
        with self.assertRaises(ValueError):
            self.validate(old={**self.old, "sha256": "f" * 64})

    def test_preview_and_pqc_enabled_stable_profiles(self):
        self.assertEqual(compat.profiles({**self.old, "pqc_enabled": True}), ("rsa", "hybrid"))
        self.assertEqual(compat.profiles({**self.old, "package": "rnp-pqc", "pqc_enabled": True}), ("hybrid",))
