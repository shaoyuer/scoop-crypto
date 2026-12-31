#!/usr/bin/env python3
"""Authenticate the Sequoia source tag and release only tested Windows ZIPs."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import tomllib

ROOT = Path(__file__).resolve().parents[1]
POLICY = json.loads((ROOT / "trust/sequoia.json").read_text())
NAME = "sequoia-sq"
REPO = "shaoyuer/scoop-crypto"
TAG = re.compile(r"refs/tags/sequoia-sq/v(\d+\.\d+\.\d+)$")
HEX40 = re.compile(r"[a-f0-9]{40}")
HEX64 = re.compile(r"[a-f0-9]{64}")
TESTS = [
    "classic-keygen", "classic-sign-verify", "classic-encrypt-decrypt",
    "pqc-keygen", "pqc-sign-verify", "pqc-encrypt-decrypt",
]
def require(ok, message):
    if not ok:
        raise ValueError(message)

def digest(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()

def write(path, obj):
    path.write_text(json.dumps(obj, indent=2) + "\n", encoding="utf-8")

def run(*args, env=None):
    return subprocess.check_output(args, env=env, stderr=subprocess.PIPE).decode("utf-8", errors="replace").strip()

def version(s):
    require(re.fullmatch(r"\d+\.\d+\.\d+", s), "Unexpected stable version")
    return tuple(map(int, s.split(".")))

def latest_tag(output):
    tags = []
    for line in output.splitlines():
        oid, ref = line.split("\t")
        match = TAG.fullmatch(ref)
        if match:
            require(HEX40.fullmatch(oid), "Unexpected upstream object ID")
            tags.append((version(match[1]), match[1], oid, ref))
    require(tags, "No stable Sequoia tags")
    return max(tags)[1:]

def check_signature(status):
    lines = [line.split() for line in status.splitlines() if line.startswith("[GNUPG:] ")]
    forbidden = {"BADSIG", "ERRSIG", "NO_PUBKEY", "REVKEYSIG", "EXPKEYSIG", "EXPSIG", "KEYREVOKED"}
    require(not any(line[1] in forbidden for line in lines), "Invalid, revoked or expired tag signature")
    valid = [line for line in lines if line[1] == "VALIDSIG"]
    require(len(valid) == 1 and len(valid[0]) >= 12, "Expected exactly one valid tag signature")
    fields = valid[0]
    require(fields[2] == POLICY["signing_fingerprint"] and fields[-1] == POLICY["primary_fingerprint"],
            "Unknown release signer")
    require(fields[9] in {"8", "9", "10", "11", "12", "14"}, "Unexpected signature hash algorithm")
    return {"status": "valid", "signer": fields[2], "primary": fields[-1], "hash_algorithm_id": fields[9]}

def check_upstream(meta):
    require(meta["package"] == NAME and meta["repository"] == POLICY["repository"], "Wrong upstream")
    version(meta["version"])
    require(meta["tag"] == f"sequoia-sq/v{meta['version']}", "Tag/version mismatch")
    require(all(HEX40.fullmatch(meta[k]) for k in ("tag_object", "commit")), "Invalid Git identity")
    require(all(HEX64.fullmatch(meta[k]) for k in ("source_sha256", "lock_sha256")), "Invalid source hashes")
    require(meta["key_sha256"] == POLICY["key_sha256"], "Wrong signing key digest")
    require(meta["verification"]["status"] == "valid" and
            meta["verification"]["signer"] == POLICY["signing_fingerprint"] and
            meta["verification"]["primary"] == POLICY["primary_fingerprint"] and
            meta["verification"]["hash_algorithm_id"] in {"8", "9", "10", "11", "12", "14"}, "Wrong signature evidence")
    require(meta["vcpkg_commit"] == POLICY["vcpkg_commit"], "Wrong dependency revision")

def discover(out):
    out.mkdir(parents=True, exist_ok=True)
    key = ROOT / "trust/sequoia-release.asc"
    require(digest(key) == POLICY["key_sha256"], "Pinned key changed")
    latest, tag_object, ref = latest_tag(run("git", "ls-remote", "--tags", "--refs", POLICY["repository"]))
    with tempfile.TemporaryDirectory() as d:
        d = Path(d)
        home = d / "gpg"
        home.mkdir(mode=0o700)
        env = dict(os.environ, GNUPGHOME=str(home))
        subprocess.run(["gpg", "--batch", "--dearmor", "--output", str(home / "pubring.gpg"), str(key)],
                       env=env, check=True)
        repo = d / "repo"
        run("git", "init", "--object-format=sha1", str(repo))
        run("git", "-C", str(repo), "fetch", "--depth=1", POLICY["repository"], f"{ref}:{ref}")
        require(run("git", "-C", str(repo), "rev-parse", ref) == tag_object, "Upstream tag changed during fetch")
        verify = subprocess.run(["git", "-C", str(repo), "-c", "gpg.program=gpg", "verify-tag", "--raw", ref],
                                env=env, capture_output=True, check=True)
        verification = check_signature(verify.stderr.decode("utf-8", errors="replace"))
        commit = run("git", "-C", str(repo), "rev-parse", f"{ref}^{{commit}}")
        lock = subprocess.check_output(["git", "-C", str(repo), "show", f"{commit}:Cargo.lock"])
        manifest = tomllib.loads(run("git", "-C", str(repo), "show", f"{commit}:tool/Cargo.toml"))
        require(manifest["package"]["version"] == latest, "Source version mismatch")
        lock_data = tomllib.loads(lock.decode())
        for package in lock_data["package"]:
            if "source" in package:
                require(package["source"] == "registry+https://github.com/rust-lang/crates.io-index"
                        and HEX64.fullmatch(package.get("checksum", "")), "Unpinned dependency source")
        with (out / "source.tar").open("wb") as f:
            subprocess.run(["git", "-C", str(repo), "archive", "--format=tar", commit], stdout=f, check=True)
        meta = {"package": NAME, "version": latest, "repository": POLICY["repository"], "tag": ref.removeprefix("refs/tags/"),
                "tag_object": tag_object, "commit": commit, "source_sha256": digest(out / "source.tar"),
                "lock_sha256": hashlib.sha256(lock).hexdigest(), "key_sha256": POLICY["key_sha256"],
                "verification": verification, "vcpkg_commit": POLICY["vcpkg_commit"],
                "openpgp_version": next(p["version"] for p in lock_data["package"] if p["name"] == "sequoia-openpgp")}
        check_upstream(meta)
        prior = ROOT / "provenance" / f"{NAME}.json"
        if prior.exists():
            old = json.loads(prior.read_text())["upstream"]
            require(version(latest) >= version(old["version"]), "Rollback rejected")
            if latest == old["version"]:
                require(meta == old, "Same version source or proof changed")
                (out / "source.tar").unlink()
                print("Sequoia already published; verified source unchanged")
                return
        write(out / "source.json", meta)
        print(f"Verified {NAME} {latest}, {commit}, SHA-256 {meta['source_sha256']}")

def publish(path):
    e = json.loads((path / "build.json").read_text())
    meta = e["upstream"]
    check_upstream(meta)
    v = meta["version"]
    release = f"{NAME}-{v}"
    zip_name = f"{release}-windows-x64.zip"
    require(e["zip_name"] == zip_name and e["vcpkg_commit"] == POLICY["vcpkg_commit"], "Build identity mismatch")
    zip_path = path / zip_name
    require(digest(zip_path) == e["sha256"] and HEX64.fullmatch(e["sha256"]), "ZIP digest mismatch")
    require(e["backend"] == "openssl" and sorted(e["smoke_tests"]) == sorted(TESTS), "Missing functional tests")
    require(e["lock_sha256"] == meta["lock_sha256"], "Build lockfile changed")
    old = ROOT / "bucket" / f"{NAME}.json"
    if old.exists():
        require(version(v) > version(json.loads(old.read_text())["version"]), "Refusing existing version or rollback")
    url = f"https://github.com/{REPO}/releases/download/{release}/{zip_name}"
    evidence = {"package": NAME, "version": v, "url": url, **e,
                "build_workflow_commit": os.environ["GITHUB_SHA"], "build_run": os.environ["GITHUB_RUN_ID"]}
    subprocess.run(["gh", "attestation", "verify", str(zip_path), "--repo", REPO,
                    "--source-digest", os.environ["GITHUB_SHA"], "--signer-workflow",
                    f"{REPO}/.github/workflows/sequoia.yml", "--deny-self-hosted-runners"], check=True)
    # Include authenticated upstream source for the redistributed LGPL binary.
    source = path / "source.tar"
    require(digest(source) == meta["source_sha256"], "Source archive digest mismatch")
    proof = path / "provenance.json"
    write(proof, evidence)
    subprocess.run(["gh", "release", "create", release, str(zip_path), str(source), str(proof), "--repo", REPO,
                    "--target", os.environ["GITHUB_SHA"], "--title", release, "--notes",
                    "Windows x64 OpenSSL build from authenticated upstream tag. See source.tar, provenance.json and GitHub attestation."], check=True)
    with tempfile.TemporaryDirectory() as d:
        subprocess.run(["gh", "release", "download", release, "--repo", REPO, "--pattern", zip_name, "--dir", d], check=True)
        require(digest(Path(d) / zip_name) == e["sha256"], "Published asset mismatch")
        subprocess.run(["gh", "release", "download", release, "--repo", REPO, "--pattern", "source.tar", "--dir", d], check=True)
        require(digest(Path(d) / "source.tar") == meta["source_sha256"], "Published source mismatch")
    manifest = {"version": v, "description": "Sequoia PGP sq CLI (Windows x64, OpenSSL PQC)",
                "homepage": "https://sequoia-pgp.org/", "license": "LGPL-2.0-or-later",
                "architecture": {"64bit": {"url": url, "hash": e["sha256"]}},
                "bin": [["sq.exe", "sequoia-sq"]],
                "notes": "Use sequoia-sq to avoid a shim conflict with Scoop Main's unrelated sq tool. Uses Sequoia's own default key store."}
    write(old, manifest)
    write(ROOT / "provenance" / f"{NAME}.json", evidence)

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=["discover", "publish"])
    parser.add_argument("path", type=Path)
    args = parser.parse_args()
    (discover if args.action == "discover" else publish)(args.path.resolve())
