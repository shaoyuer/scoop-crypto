import json
import pathlib
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/"scripts"))
import track
import publish

class TrackingTests(unittest.TestCase):
    def test_semantic_order(self):
        self.assertGreater(track.version_key("2.10.0"),track.version_key("2.9.99"))
        self.assertGreater(track.version_key("0.19.0"),track.version_key("0.19.0-rc.9"))
        self.assertGreater(track.version_key("10.4.0.0p2-preview"),track.version_key("10.4.0.0p1-preview"))
        with self.assertRaises(ValueError): track.version_key("1.2; echo bad")
    def test_gpg_ftp_pair(self):
        html='<a href="gnupg-w32-2.9.0_20260101.exe"></a><a href="gnupg-w32-2.10.0_20260101.exe"></a><a href="gnupg-w32-2.10.0_20260101.exe.sig"></a>'
        self.assertEqual(track.find_gpg(html)[0],"2.10.0")
        with self.assertRaises(RuntimeError): track.find_gpg(html.replace(".exe.sig",".exe.bad"))
    def test_ssh_preview_flag_misclassified_upstream(self):
        r={"tag_name":"10.4.0.0p1-Preview","prerelease":False}
        self.assertIsNone(track.select_ssh([r],"stable"))
        self.assertEqual(track.select_ssh([r],"preview")[1],"10.4.0.0p1-preview")
        stable={"tag_name":"10.4.0.0p1","prerelease":False}
        self.assertIsNone(track.select_ssh([stable],"preview"))
        self.assertEqual(track.select_ssh([stable],"stable")[1],"10.4.0.0p1")
        self.assertEqual(track.SSH_PACKAGE_NAMES,{"preview":"openssh","stable":"openssh-stable"})
    def test_ssh_renamed_manifest_preserves_verified_metadata(self):
        m=publish.load(track.ROOT/"bucket/openssh.json")
        e=publish.load(track.ROOT/"provenance/openssh.json")
        publish.validate("openssh",m,e)
        self.assertNotIn("openssh-preview",publish.NAMES)
        self.assertFalse((track.ROOT/"bucket/openssh-preview.json").exists())
        self.assertFalse((track.ROOT/"provenance/openssh-preview.json").exists())
        with tempfile.TemporaryDirectory() as temp:
            self.assertFalse(track.candidate(pathlib.Path(temp),"openssh",m,e))
    def test_ssh_candidate_channel_binding(self):
        m=publish.load(track.ROOT/"bucket/openssh.json")
        e=publish.load(track.ROOT/"provenance/openssh.json")
        # Both the retired name and a preview mislabeled stable must fail.
        for name in ("openssh-preview","openssh-stable"):
            with self.assertRaises(ValueError):
                publish.validate(name,m,{**e,"package":name})
        # A pending stable candidate produced before the rename must not
        # populate the new preview package under its former stable name.
        tag="10.4.0.0p1"
        url=f"https://github.com/{track.SSH_REPO}/releases/download/{tag}/OpenSSH-Win64.zip"
        old_stable={**m,"version":tag,"architecture":{"64bit":{**m["architecture"]["64bit"],"url":url}}}
        old_e={**e,"version":tag,"tag":tag,"url":url}
        with self.assertRaises(ValueError):
            publish.validate("openssh",old_stable,old_e)
    def test_ssh_candidate_asset_tag_binding(self):
        m=publish.load(track.ROOT/"bucket/openssh.json")
        e=publish.load(track.ROOT/"provenance/openssh.json")
        bad_url=e["url"].replace(e["tag"],"1.2.3.4p1-Preview")
        m["architecture"]["64bit"]["url"]=bad_url
        e["url"]=bad_url
        with self.assertRaises(ValueError):
            publish.validate("openssh",m,e)
    def test_rnp_release_flags(self):
        releases=[{"tag_name":"v0.19.0-rc.2","prerelease":True},{"tag_name":"v0.18.1","prerelease":False}]
        self.assertEqual(track.select_rnp(releases,"stable")["tag_name"],"v0.18.1")
        self.assertEqual(track.select_rnp(releases,"preview")["tag_name"],"v0.19.0-rc.2")
        with self.assertRaises(RuntimeError):track.select_rnp([{"tag_name":"v0.19.0-rc.2","prerelease":False}],"stable")
    def test_bad_hash(self):
        with self.assertRaises(RuntimeError):track.check_hash("1"*64,"2"*64)
        with self.assertRaises(RuntimeError):track.check_hash("abc","abc")
    def test_redirect_authority(self):
        for u in ["http://github.com/x","https://github.com.evil.example/x","https://github.com@evil.example/x"]:
            with self.assertRaises(ValueError):track.allowed_url(u)
    def test_gpg_published_metadata(self):
        name="gpg"
        m=json.loads((track.ROOT/"bucket/gpg.json").read_text())
        e=json.loads((track.ROOT/"provenance/gpg.json").read_text())
        publish.validate(name,m,e)
        m["hash"]="0"*64
        with self.assertRaises(AssertionError):publish.validate(name,m,e)
    def test_pinned_key_file_change(self):
        key=track.ROOT/"trust/gnupg.asc"
        with patch.object(track,"get",return_value=key.read_bytes()):
            track.check_published_key("gnupg",key)
        with patch.object(track,"get",return_value=b"changed"):
            with self.assertRaises(RuntimeError):track.check_published_key("gnupg",key)

    def test_same_version_change_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            p=pathlib.Path(temp)
            m=json.loads((track.ROOT/"bucket/gpg.json").read_text())
            e=json.loads((track.ROOT/"provenance/gpg.json").read_text())
            self.assertFalse(track.candidate(p,"gpg",m,e))
            m["hash"]="0"*64
            with self.assertRaises(RuntimeError):track.candidate(p,"gpg",m,e)

if __name__=="__main__":unittest.main()
