#!/usr/bin/env python3
"""Publish only verified candidate metadata. Never execute downloaded upstream code."""
import argparse
import json
import os
import pathlib
import re
import subprocess
import tempfile
import track
import rnp_layout
import rnp_compat
import rnp_revision

ROOT=track.ROOT
NAMES={"gpg"} | set(rnp_layout.NAMES) | set(track.SSH_PACKAGE_NAMES.values())
def load(path):
    return json.loads(pathlib.Path(path).read_text(encoding="utf-8-sig"))

def checked(*args):
    subprocess.run(args,check=True)

def validate(name,manifest,evidence):
    if name not in NAMES or evidence["package"] != name or manifest["version"] != evidence["version"]:
        raise ValueError("Candidate identity mismatch")
    (rnp_revision.order if name in rnp_layout.NAMES else track.version_key)(manifest["version"])
    if name in rnp_layout.NAMES:
        source = rnp_layout.source_package(name)
        if manifest != rnp_layout.manifest(name, evidence["version"], evidence["sha256"]):
            raise ValueError("RNP layout does not match the reviewed manifest generator")
        if evidence["url"] != rnp_layout.archive_url(name, evidence["version"]):
            raise ValueError("RNP asset URL does not match layout source")
        assert track.SHA256.fullmatch(evidence["sha256"])
        assert evidence["upstream"]["package"] == source
        if evidence["upstream"]["version"] != rnp_revision.cli_version(manifest["version"]):
            raise ValueError("Wrong upstream version")
        if manifest["version"] == rnp_revision.REVISION:
            rnp_revision.validate_build(evidence)
        assert evidence["upstream"]["verification"]["verifier_attestation"] == "verified"
        assert all(evidence["upstream"]["verification"][k] for k in ("classical", "pq"))
        assert evidence["smoke_tests"]
        return
    if name=="gpg":
        assert evidence["verification"]["primary"] in track.POLICY["gnupg"]["primary_fingerprints"]
        assert evidence["verification"]["status"]=="valid"
        assert manifest==track.gpg_manifest(evidence["version"],evidence["url"],evidence["sha256"])
        assert evidence["url"].startswith(track.GPG_BASE)
        assert track.SHA256.fullmatch(manifest["hash"])
    else:
        arch=manifest["architecture"]["64bit"]
        assert track.SHA256.fullmatch(arch["hash"])
        assert arch["hash"]==evidence["sha256"]
        assert arch["url"]==evidence["url"]
        if name in track.SSH_PACKAGE_NAMES.values():
            # Bind the package name to its explicit upstream channel. A stale
            # pre-migration candidate must not publish a stable build under
            # the newly renamed preview package.
            channel = next(c for c, package in track.SSH_PACKAGE_NAMES.items() if package == name)
            selection = track.select_ssh([{"tag_name":evidence["tag"],"prerelease":False}],channel)
            if selection is None or selection[1] != manifest["version"]:
                raise ValueError("OpenSSH candidate channel or tag/version mismatch")
            expected_url = f"https://github.com/{track.SSH_REPO}/releases/download/{evidence['tag']}/OpenSSH-Win64.zip"
            if arch["url"] != expected_url:
                raise ValueError("OpenSSH candidate asset URL does not match the upstream tag")
            assert evidence["verification"]["api_digest"]=="matched"
            assert evidence["verification"]["authenticode"]
            assert all(f["status"]=="Valid" for f in evidence["verification"]["authenticode"])
    # No generic execution hooks may be inserted by an artifact.
    assert not any(k in manifest for k in ("pre_install","post_install","pre_uninstall","post_uninstall","uninstaller","autoupdate","checkver"))
    if name!="gpg": assert "installer" not in manifest

def write_candidate(name,manifest,evidence):
    validate(name,manifest,evidence)
    old_path=ROOT/"bucket"/(name+".json")
    if old_path.exists():
        old=load(old_path); old_e=load(ROOT/"provenance"/(name+".json"))
        order = rnp_revision.order if name in rnp_layout.NAMES else track.version_key
        if order(manifest["version"])<order(old["version"]): raise ValueError("Rollback rejected")
        if manifest["version"]==old["version"]:
            if old != manifest or old_e != evidence: raise ValueError("Same version modification rejected")
            print("Already published")
            return False
    track.json_write(old_path,manifest)
    track.json_write(ROOT/"provenance"/(name+".json"),evidence)
    return True

def publish_manifest(path):
    if not path.is_file():
        print("No newer verified release")
        return
    c=load(path)
    if c["name"] in rnp_layout.NAMES: raise ValueError("RNP requires the binary release gate")
    write_candidate(c["name"],c["manifest"],c["evidence"])

def publish_rnp(path):
    e=load(path/"build.json"); upstream=e["upstream"]; name=upstream["package"]; version=rnp_revision.validate_build(e)
    if name not in {"rnp","rnp-pqc"}: raise ValueError("Unexpected RNP package")
    rnp_revision.order(version)
    tag=f"{name}-{version}"
    zipname=f"{name}-{version}-windows-x64.zip"
    if e["zip_name"]!=zipname: raise ValueError("Unexpected archive path")
    archive=path/zipname
    track.check_hash(track.sha(archive),e["sha256"])
    if e["vcpkg_commit"]!=track.POLICY["rnp"]["vcpkg_commit"]: raise ValueError("Unexpected dependency revision")
    if upstream["verification"]["verifier_attestation"]!="verified" or not all(upstream["verification"][x] for x in ("classical","pq")):
        raise ValueError("Missing upstream verification")
    url=f"https://github.com/shaoyuer/scoop-crypto/releases/download/{tag}/{zipname}"
    evidence={"package":name,"version":version,"url":url,"sha256":e["sha256"],**e,
              "build_workflow_commit":os.environ["GITHUB_SHA"],"build_run":os.environ["GITHUB_RUN_ID"]}
    # Validate compatibility against the current main, not just the workflow
    # checkout. A concurrent predecessor change invalidates the old report.
    previous = load(ROOT/"provenance"/(name+".json"))
    if version == rnp_revision.REVISION and (previous["version"] != "0.18.1" or previous["upstream"] != upstream):
        raise ValueError("Backport requires exactly the previously authenticated source")
    previous_manifest = load(ROOT/"bucket"/(name+".json"))
    validate(name, previous_manifest, previous)
    evidence["compatibility"] = rnp_compat.validate_report(
        load(path/"compatibility.json"), previous, evidence,
        os.environ["GITHUB_RUN_ID"], os.environ["GITHUB_SHA"])
    layouts = rnp_layout.variants(evidence)
    # Validate every derived layout before publishing the immutable asset.
    for package, manifest, variant_evidence in layouts:
        validate(package, manifest, variant_evidence)
        old_path=ROOT/"bucket"/(package+".json")
        if old_path.exists() and rnp_revision.order(version)<=rnp_revision.order(load(old_path)["version"]):
            raise ValueError("Published layout version already exists; no asset overwrite")
    # Artifact attest was generated before this step. Verify the exact local
    # bytes against this repository and workflow before uploading.
    checked("gh","attestation","verify",str(archive),"--repo","shaoyuer/scoop-crypto",
            "--source-digest",os.environ["GITHUB_SHA"],
            "--signer-workflow","shaoyuer/scoop-crypto/.github/workflows/rnp.yml",
            "--deny-self-hosted-runners")
    # Save human-readable provenance as release asset as well as in the bucket.
    record=path/"provenance.json"
    track.json_write(record,evidence)
    args=["gh","release","create",tag,str(archive),str(record),"--repo","shaoyuer/scoop-crypto",
          "--target",os.environ["GITHUB_SHA"],"--title",tag,"--notes",
          "Authenticated upstream source; Windows x64 build. Strict previous-version upgrade/downgrade keyring compatibility passed. See provenance.json and GitHub artifact attestation."]
    if version == rnp_revision.REVISION:
        args[-1] += " Scoop revision 1 of upstream 0.18.1 backports rnpgp/rnp@822838886c6005d5bd1ac8be9ec5679cfa3e5cd0 for RSA verification and decryption with Botan 3.13. Both regressions and the Scoop upgrade were tested. CLI version remains 0.18.1."
    if name=="rnp-pqc":args.append("--prerelease")
    checked(*args)
    # Validate published asset digest (download hash), not merely the local ZIP.
    with tempfile.TemporaryDirectory() as temp:
        checked("gh","release","download",tag,"--repo","shaoyuer/scoop-crypto","--pattern",zipname,"--dir",temp)
        track.check_hash(track.sha(pathlib.Path(temp)/zipname),e["sha256"])
    for package, manifest, variant_evidence in layouts:
        write_candidate(package, manifest, variant_evidence)

def main():
    p=argparse.ArgumentParser()
    p.add_argument("type",choices=["manifest","rnp"])
    p.add_argument("path",type=pathlib.Path)
    a=p.parse_args()
    if a.type=="manifest":publish_manifest(a.path)
    else:publish_rnp(a.path)

if __name__=="__main__":main()
