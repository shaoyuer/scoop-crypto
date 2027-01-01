#!/usr/bin/env python3
"""Exercise actual authenticated Windows RNP archives in an isolated CI home."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import zipfile

import rnp_layout
import rnp_revision
import rnp_regression
import track

SCHEMA = 5
CHECKS = (
    "old-key-and-artifacts-created",
    "candidate-reads-old-key-and-verifies-decrypts-old-artifacts",
    "candidate-signs-encrypts-with-old-key",
    "candidate-writes-keyring-with-additional-key",
    "old-reads-candidate-written-keyring-and-verifies-decrypts-candidate-artifacts",
    "old-signs-encrypts-with-original-and-additional-keys",
    "candidate-verifies-decrypts-after-downgrade",
)
CHANNELS = {"stable": "rnp", "preview": "rnp-pqc"}
VERSION = re.compile(r"\d+\.\d+\.\d+(?:-rc\.\d+)?")


def load(path):
    return json.loads(Path(path).read_text(encoding="utf-8-sig"))


def sha(path):
    with Path(path).open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def identity(package, version, digest):
    if package not in CHANNELS.values() or not VERSION.fullmatch(rnp_revision.cli_version(version)) or not track.SHA256.fullmatch(digest):
        raise ValueError("Invalid archive identity")
    return {"package": package, "version": version, "sha256": digest}


def published(package, dest):
    """Only the exact release already recorded in the checked-out bucket."""
    e = load(track.ROOT / "provenance" / f"{package}.json")
    m = load(track.ROOT / "bucket" / f"{package}.json")
    i = identity(package, e["version"], e["sha256"])
    if (e["package"] != package or m != rnp_layout.manifest(package, i["version"], i["sha256"])
            or e["url"] != rnp_layout.archive_url(package, i["version"])
            or e["upstream"]["package"] != package):
        raise ValueError("Published baseline metadata mismatch")
    name = f"{package}-{i['version']}-windows-x64.zip"
    if e["zip_name"] != name:
        raise ValueError("Published baseline archive name mismatch")
    dest.mkdir(parents=True, exist_ok=True)
    subprocess.run(["gh", "release", "download", f"{package}-{i['version']}", "--repo",
                    "shaoyuer/scoop-crypto", "--pattern", name, "--dir", str(dest)], check=True)
    path = dest / name
    if sha(path) != i["sha256"]:
        raise ValueError("Published baseline archive hash mismatch")
    subprocess.run(["gh", "attestation", "verify", str(path), "--repo", "shaoyuer/scoop-crypto",
                    "--source-digest", e["build_workflow_commit"], "--signer-workflow",
                    "shaoyuer/scoop-crypto/.github/workflows/rnp.yml", "--deny-self-hosted-runners"], check=True)
    return i, path, e["pqc_enabled"]


def candidate(package, directory):
    e = load(directory / "build.json")
    i = identity(package, rnp_revision.validate_build(e), e["sha256"])
    name = f"{package}-{i['version']}-windows-x64.zip"
    if e["upstream"]["package"] != package or e["zip_name"] != name:
        raise ValueError("Candidate archive identity mismatch")
    path = directory / name
    if sha(path) != i["sha256"]:
        raise ValueError("Candidate ZIP digest mismatch")
    return i, path


def profiles(previous):
    # The existing stable 0.18 package generated RSA keys; the preview
    # generated hybrid signing/encryption keys. Keep testing both in future
    # PQC-enabled stable releases until an explicit reviewed policy change.
    return ("rsa", "hybrid") if previous["package"] == "rnp" and previous["pqc_enabled"] else (
        ("hybrid",) if previous["package"] == "rnp-pqc" else ("rsa",))


def validate_report(report, previous, new, run, commit):
    expected_old = identity(previous["package"], previous["version"], previous["sha256"])
    expected_new = identity(new["package"], new["version"], new["sha256"])
    if (expected_old["package"] != expected_new["package"]
            or expected_old["sha256"] == expected_new["sha256"]
            or rnp_revision.order(expected_new["version"]) <= rnp_revision.order(expected_old["version"])):
        raise ValueError("Not a real forward version transition")
    expected = {
        "schema": SCHEMA, "mode": "strict", "workflow_run": str(run), "workflow_commit": commit,
        "previous": expected_old, "candidate": expected_new,
        "profiles": {p: list(CHECKS) for p in profiles(previous)},
        "rsa_regression": rnp_regression.REQUIRED,
    }
    if report != expected:
        raise ValueError("Missing, stale, incomplete or non-strict RNP compatibility evidence")
    return report


def run_cli(exe, home, *args):
    # No shell, no implicit key home, no inherited password or personal keys.
    completed = subprocess.run([str(exe), "--homedir", str(home), "--notty", *map(str, args)],
                               check=False, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    out = completed.stdout.decode("utf-8", errors="replace")
    print(out, end="", flush=True)
    completed.check_returncode()
    return out


def check_version(directory, version):
    version = rnp_revision.cli_version(version)
    for tool in ("rnp.exe", "rnpkeys.exe"):
        out = subprocess.check_output([str(directory / tool), "--version"], stderr=subprocess.STDOUT)
        text = out.decode("utf-8", errors="replace")
        print(text, end="", flush=True)
        if not re.search(r"(?<![\w.])" + re.escape(version) + r"(?![\w.-])", text):
            raise ValueError(f"{tool} is not the expected version {version}")


def unpack(path, directory):
    directory.mkdir()
    with zipfile.ZipFile(path) as z:
        for entry in z.infolist():
            parts = Path(entry.filename.replace("\\", "/")).parts
            if not parts or ".." in parts or Path(entry.filename).is_absolute() or ":" in entry.filename:
                raise ValueError("Invalid archive path")
        z.extractall(directory)
    for name in ("rnp.exe", "rnpkeys.exe"):
        if not (directory / name).is_file():
            raise ValueError(f"Missing {name}")


PASSWORD = "disposable-ci-password"


def generate(directory, version, home, uid, profile):
    if profile == "hybrid":
        alg = ["--alg", "ML-DSA-65+ED25519", "--sub-alg", "ML-KEM-768+X25519"]
    else:
        alg = ["--numbits", "2048"]
        if rnp_revision.order(version) >= rnp_revision.order("0.19.0-rc.1"):
            alg += ["--alg", "RSA", "--sub-alg", "RSA"]
    run_cli(directory / "rnpkeys.exe", home, "--password", PASSWORD, "--userid", uid,
            *alg, "--generate-key")


def list_keys(directory, home, *uids):
    listing = run_cli(directory / "rnpkeys.exe", home, "--list-keys")
    for uid in uids:
        if uid not in listing:
            raise ValueError(f"Missing key: {uid}")


def produce(directory, home, uid, plain, *, diagnostic_legacy=False):
    exe = directory / "rnp.exe"
    sig, cipher = Path(str(plain) + ".sig"), plain.with_suffix(".pgp")
    run_cli(exe, home, "--password", PASSWORD, "--userid", uid, "--sign", "--detach",
            "--output", sig, plain)
    extra = ["--allow-legacy-encryption"] if diagnostic_legacy else []
    run_cli(exe, home, *extra, "--recipient", uid, "--encrypt", "--output", cipher, plain)
    return plain, sig, cipher


def consume(directory, home, artifact, output):
    plain, sig, cipher = artifact
    exe = directory / "rnp.exe"
    run_cli(exe, home, "--verify", sig)
    run_cli(exe, home, "--password", PASSWORD, "--decrypt", "--output", output, cipher)
    if sha(plain) != sha(output):
        raise ValueError("Decrypted plaintext differs byte-for-byte")


def suite(old, new, old_version, new_version, root, profile, diagnostic_legacy=False):
    root.mkdir()
    home = root / "key home"
    home.mkdir()
    uid = f"Old {profile} <old-{profile}@example.invalid>"
    added = f"Added {profile} <added-{profile}@example.invalid>"
    def message(name):
        p = root / (name + ".txt")
        p.write_bytes((name + "\r\n").encode() + bytes(range(256)))
        return p
    generate(old, old_version, home, uid, profile)
    list_keys(old, home, uid)
    old_artifact = produce(old, home, uid, message("old"))
    consume(old, home, old_artifact, root / "old-self.out")
    print("PASS:", CHECKS[0], flush=True)

    # Reuse the exact on-disk home, rather than migrating via exports.
    list_keys(new, home, uid)
    consume(new, home, old_artifact, root / "candidate-reads-old.out")
    print("PASS:", CHECKS[1], flush=True)
    new_artifact = produce(new, home, uid, message("candidate-old-key"),
                           diagnostic_legacy=diagnostic_legacy)
    print("PASS:", CHECKS[2], flush=True)
    generate(new, new_version, home, added, profile)
    list_keys(new, home, uid, added)
    added_artifact = produce(new, home, added, message("candidate-added-key"),
                             diagnostic_legacy=diagnostic_legacy)
    print("PASS:", CHECKS[3], flush=True)

    # Downgrade after the candidate rewrote both public and secret keyrings.
    list_keys(old, home, uid, added)
    for i, artifact in enumerate((old_artifact, new_artifact, added_artifact)):
        consume(old, home, artifact, root / f"downgraded-{i}.out")
    print("PASS:", CHECKS[4], flush=True)
    from_old = produce(old, home, uid, message("downgraded-old-key"))
    from_added = produce(old, home, added, message("downgraded-added-key"))
    print("PASS:", CHECKS[5], flush=True)
    for i, artifact in enumerate((from_old, from_added)):
        consume(new, home, artifact, root / f"reupgraded-{i}.out")
    print("PASS:", CHECKS[6], flush=True)
    return list(CHECKS)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--channel", choices=CHANNELS)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--diagnostic", action="store_true",
                        help="Test published stable -> published preview with explicit legacy RSA encryption; never publishable")
    args = parser.parse_args()
    if os.environ.get("GITHUB_ACTIONS") != "true" or os.environ.get("RUNNER_OS") != "Windows":
        raise RuntimeError("Run with disposable keys on ephemeral Windows CI only")
    if args.diagnostic:
        if args.channel or args.candidate:
            parser.error("Diagnostic uses the two already-published archives")
        package = "rnp"
    else:
        if not args.channel or not args.candidate:
            parser.error("Strict mode needs --channel and --candidate")
        package = CHANNELS[args.channel]
    with tempfile.TemporaryDirectory(prefix="RNP compatibility ", dir=os.environ["RUNNER_TEMP"]) as temp:
        root = Path(temp)
        prev, old_zip, enabled = published(package, root / "released")
        if args.diagnostic:
            new, new_zip, _ = published("rnp-pqc", root / "preview")
        else:
            new, new_zip = candidate(package, args.candidate)
        if rnp_revision.order(new["version"]) <= rnp_revision.order(prev["version"]) or prev["sha256"] == new["sha256"]:
            raise ValueError("Expected two different versions and archive digests")
        old, newer = root / "old binaries", root / "candidate binaries"
        unpack(old_zip, old)
        unpack(new_zip, newer)
        check_version(old, prev["version"])
        check_version(newer, new["version"])
        results = {}
        if not args.diagnostic:
            # Use a known RSA-capable generator even when a future CLI no
            # longer creates legacy ciphertext. Never relax candidate policy.
            baseline = prev["package"] == "rnp" and prev["version"] == "0.18.1"
            generator = old if baseline else rnp_regression.reference(root)
            checks = rnp_regression.regression(generator, newer, root / "regression",
                                               package=package, reproduce=baseline)
        for profile in profiles({**prev, "pqc_enabled": enabled}):
            results[profile] = suite(old, newer, prev["version"], new["version"], root / profile,
                                     profile, diagnostic_legacy=args.diagnostic)
        report = {"schema": SCHEMA, "mode": "diagnostic" if args.diagnostic else "strict",
                  "workflow_run": os.environ["GITHUB_RUN_ID"], "workflow_commit": os.environ["GITHUB_SHA"],
                  "previous": prev, "candidate": new, "profiles": results}
        if not args.diagnostic:
            report["rsa_regression"] = checks
            validate_report(report, {**prev, "pqc_enabled": enabled}, new,
                            os.environ["GITHUB_RUN_ID"], os.environ["GITHUB_SHA"])
        args.report.parent.mkdir(parents=True, exist_ok=True)
        track.json_write(args.report, report)
        print(json.dumps(report, indent=2), flush=True)


if __name__ == "__main__":
    main()
