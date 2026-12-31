import copy
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "scripts"))
import publish
import rnp_layout
import track


class RnpLayoutTests(unittest.TestCase):
    def test_manifest_and_provenance(self):
        aliases = []
        for name in rnp_layout.NAMES:
            m = publish.load(track.ROOT / "bucket" / f"{name}.json")
            e = publish.load(track.ROOT / "provenance" / f"{name}.json")
            publish.validate(name, m, e)
            aliases.extend(entry[1] for entry in m["bin"])
            self.assertEqual(m["pre_install"][0], rnp_layout.GLOBAL_GUARD)
            self.assertNotIn("env_set", m)
            self.assertNotIn("post_uninstall", m)
            if name in ("rnp", "rnp-pqc"):
                self.assertEqual(m["persist"], "home")
                self.assertTrue(all(entry[2] == '--homedir "$persist_dir\\home"' for entry in m["bin"]))
            else:
                self.assertNotIn("persist", m)
        self.assertEqual(len(aliases), 12)
        self.assertEqual(len(set(aliases)), 12)

    def test_aliases_share_exact_verified_stable_asset(self):
        stable = publish.load(track.ROOT / "provenance/rnp.json")
        generated = rnp_layout.variants(stable)
        self.assertEqual([name for name, _, _ in generated], list(rnp_layout.STABLE_VARIANTS))
        for name, m, e in generated:
            self.assertEqual(e, {**stable, "package": name})
            self.assertEqual(e, publish.load(track.ROOT / "provenance" / f"{name}.json"))
            publish.validate(name, m, e)

    def test_preview_is_independent(self):
        e = publish.load(track.ROOT / "provenance/rnp-pqc.json")
        generated = rnp_layout.variants(e)
        self.assertEqual([n for n, _, _ in generated], list(rnp_layout.PREVIEW_VARIANTS))
        for name, manifest, evidence in generated:
            self.assertEqual(evidence, {**e, "package": name})
            self.assertEqual(manifest, publish.load(track.ROOT / "bucket" / f"{name}.json"))
            self.assertEqual(evidence, publish.load(track.ROOT / "provenance" / f"{name}.json"))
            publish.validate(name, manifest, evidence)

    def test_unreviewed_hooks_and_shims_rejected(self):
        for name in rnp_layout.NAMES:
            m = publish.load(track.ROOT / "bucket" / f"{name}.json")
            e = publish.load(track.ROOT / "provenance" / f"{name}.json")
            for field, value in (("pre_install", ["unexpected hook"]),
                                 ("bin", [["rnp.exe", "rnp"]]),
                                 ("env_set", {"HOME": "wrong"}),
                                 ("post_uninstall", ["unexpected hook"])):
                bad = copy.deepcopy(m)
                bad[field] = value
                with self.assertRaises(ValueError):
                    publish.validate(name, bad, e)

    def test_stable_variant_cannot_point_at_preview(self):
        e = publish.load(track.ROOT / "provenance/rnp-pqc.json")
        m = rnp_layout.manifest("rnp-np", e["version"], e["sha256"])
        with self.assertRaises(ValueError):
            publish.validate("rnp-np", m, {**e, "package": "rnp-np"})
