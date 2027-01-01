import copy
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "scripts"))
import rnp_compat as compat
import rnp_interop as interop
import rnp_key_state as state


class CompatibilityEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.old = {"package": "rnp", "version": "0.18.1", "sha256": "a" * 64, "pqc_enabled": False}
        self.new = {"package": "rnp", "version": "0.19.0", "sha256": "b" * 64}
        self.report = {
            "schema": compat.SCHEMA, "mode": "strict", "workflow_run": "123", "workflow_commit": "c" * 64,
            "previous": {k: self.old[k] for k in ("package", "version", "sha256")},
            "candidate": self.new.copy(),
            "profiles": {"rsa": list(compat.CHECKS)},
            "rsa_regression": dict.fromkeys(("detached_signature", "rsa_decryption",
                                             "subkey_binding", "uid_certification",
                                             "primary_revocation", "subkey_revocation", "uid_revocation",
                                             "primary_renewal", "subkey_renewal",
                                             "signing_subkey_cross_certification",
                                             "third_party_certification", "multiple_signatures"), "passed"),
        }

    def validate(self, report=None, old=None, new=None):
        return compat.validate_report(self.report if report is None else report,
                                      self.old if old is None else old,
                                      self.new if new is None else new, "123", "c" * 64)

    def test_complete_strict_report_accepted(self):
        self.assertEqual(self.validate(), self.report)

    def test_all_twelve_regressions_required_on_both_channels(self):
        for package, profile in (("rnp", "rsa"), ("rnp-pqc", "hybrid")):
            old = {**self.old, "package": package, "pqc_enabled": package == "rnp-pqc"}
            new = {**self.new, "package": package}
            report = {**self.report, "profiles": {profile: list(compat.CHECKS)},
                      "previous": {**self.report["previous"], "package": package}, "candidate": new}
            self.validate(report, old, new)
            for case in report["rsa_regression"]:
                for status in (None, "failed", "skipped"):
                    with self.subTest(package=package, case=case, status=status):
                        bad = copy.deepcopy(report)
                        if status is None:
                            del bad["rsa_regression"][case]
                        else:
                            bad["rsa_regression"][case] = status
                        with self.assertRaises(ValueError):
                            self.validate(bad, old, new)

    def test_fail_closed_on_bad_report(self):
        for key, value in (("schema", 4), ("schema", 3), ("schema", 2), ("rsa_regression", []), ("mode", "diagnostic"), ("workflow_run", "124"),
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

    def test_revision_has_distinct_digest_and_same_cli_version(self):
        revised = {**self.new, "version": "0.18.1-1"}
        self.validate({**self.report, "candidate": revised}, new=revised)
        self.assertEqual(compat.rnp_revision.cli_version(revised["version"]), "0.18.1")
        order = compat.rnp_revision.order
        self.assertLess(order("0.18.1"), order("0.18.1-1"))
        self.assertLess(order("0.18.1-1"), order("0.18.2"))
        with self.assertRaises(ValueError):
            order("0.18.1-2")
        with self.assertRaises(ValueError):
            self.validate({**self.report, "candidate": {**revised, "sha256": self.old["sha256"]}},
                          new={**revised, "sha256": self.old["sha256"]})

    def test_key_listing_requires_valid_uid_and_bound_encryption_subkey(self):
        regression = compat.rnp_regression
        for case, row in regression.key_samples().items():
            primary, subkey, uid = row["primary"], row["subkey"], row["uid"]
            good = (f"pub   2048/RSA {primary[-16:]} 2025-01-01 [SC]\n      {primary}\n"
                    f"uid           {uid}\n"
                    f"sub   2048/RSA {subkey[-16:]} 2025-01-01 [E]\n      {subkey}\n")
            regression.check_listing(good, row, case, broken=False)
            for old, new in ((uid, uid + " [INVALID]"), ("[E]", "[INVALID]"),
                             ("[SC]", "[ESCA]"), ("[E]", "[S]"), (uid, "wrong UID"),
                             (primary, "0" * 24 + primary[-16:]), (subkey, "0" * 24 + subkey[-16:])):
                with self.subTest(case=case, change=new):
                    with self.assertRaises(ValueError):
                        regression.check_listing(good.replace(old, new), row, case, broken=False)
            bad = (good.replace("[E]", "[INVALID]") if case == "subkey_binding"
                   else good.replace(uid, uid + " [INVALID]"))
            regression.check_listing(bad, row, case, broken=True)
            with self.assertRaises(ValueError):
                regression.check_listing(good, row, case, broken=True)

    def test_lifecycle_state_must_change_on_the_right_object(self):
        self.assertEqual(len(state.samples()), 16)
        self.assertEqual(len(state.CASES), 5)
        for case in state.CASES:
            before = "\n".join(state.expected(case, False))
            after = "\n".join(state.expected(case, True))
            with self.subTest(case=case):
                state.check_listing(after, case, True, "correct")
                for bad in (before, after.replace(state.SUBKEY, "0" * 40),
                            after.replace("key@example.invalid", "other@example.invalid"),
                            after.replace("uid RNP Lifecycle", "uid [INVALID] RNP Lifecycle"),
                            after + "\nuid unexpected"):
                    with self.assertRaises(ValueError):
                        state.check_listing(bad, case, True, "stale or wrong object")
                with self.assertRaises(ValueError):
                    state.check_listing(after, case, False, "negative control")

    def test_two_independent_signature_verdicts_required(self):
        rows = interop.samples()
        self.assertEqual(len(rows), 26)
        for pair in interop.PAIRS:
            first, second = pair.split("-")
            packet = rows[first] + rows[second]
            self.assertEqual(rows["detached-" + pair], packet)
            self.assertTrue(rows["attached-" + pair].endswith(packet))
        a, b = interop.ALPHA, interop.BETA
        good = f"Good signature made today\nusing RSA key {a[-16:]}\n{a}\n"
        bad = f"BAD signature made today\nusing RSA key {b[-16:]}\n{b}\n"
        want = [(a, True), (b, False)]
        interop.check_verdicts(good + bad, want, "mixed")
        interop.check_verdicts(bad + good, want, "reversed")
        for wrong in (good, bad, good + good, good + bad + bad,
                      good + bad.replace("BAD", "Good"), good + bad.replace(b, "0" * 40)):
            with self.assertRaises(ValueError):
                interop.check_verdicts(wrong, want, "wrong signer or status")

    def test_third_party_certification_must_be_on_the_expected_uid(self):
        a, b = interop.ALPHA, interop.BETA
        alpha = "Interop Alpha <alpha@example.invalid>"
        beta = "Interop Beta <beta@example.invalid>"
        cert = f"sig {b[-16:]} 2025-01-05 {beta}"
        good = (f"pub 2048/RSA {a[-16:]} 2025-01-01 [SC]\n{a}\nuid {alpha}\n"
                f"sig {a[-16:]} 2025-01-02 {alpha}\n{cert}\n"
                f"pub 2048/RSA {b[-16:]} 2025-01-01 [SC]\n{b}\nuid {beta}\n"
                f"sig {b[-16:]} 2025-01-02 {beta}")
        interop.check_listing(good, False, False, "valid")
        for wrong in ("", cert + " [unverified]", cert + " [invalid]", cert.replace(beta, alpha)):
            with self.assertRaises(ValueError):
                interop.check_listing(good.replace(cert, wrong), False, False, "wrong certification")

    def test_pinned_patch_and_public_samples(self):
        rev = compat.rnp_revision
        self.assertEqual(compat.sha(compat.track.ROOT / rev.PATCH["file"]), rev.PATCH["sha256"])
        self.assertEqual(len(list(compat.rnp_regression.samples())), 11)
        upstream = {"package":"rnp", "version":"0.18.1", "source":{"sha256":rev.PATCH["source_sha256"]}}
        build = {"upstream":upstream, "package_version":"0.18.1-1", "backport":rev.PATCH}
        self.assertEqual(rev.validate_build(build), rev.REVISION)
        for change in ({"backport":None}, {"package_version":"0.18.1"},
                       {"upstream":{**upstream,"version":"0.18.2"}, "package_version":"0.18.2"}):
            with self.assertRaises(ValueError):
                rev.validate_build({**build, **change})
