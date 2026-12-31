# scoop-crypto

A security-first, Windows x64 Scoop bucket owned by `shaoyuer`. It tracks **official** upstream releases and publishes only after explicit verification. It does not store personal SSH, OpenPGP, smart-card or X.509 credentials.

## Install

```powershell
scoop bucket add crypto https://github.com/shaoyuer/scoop-crypto
scoop install crypto/gpg
scoop install crypto/openssh
```

This repository uses Git SHA-256 object format: use a Git build that supports cloning SHA-256 repositories. Actions initialize the corresponding object format and verify the exact workflow commit.

Use `scoop install crypto/sequoia-sq` once its first build succeeds; the command is `sequoia-sq` (the unrelated Main package uses the `sq` shim). No existing stores are imported or changed by installation.

Other packages become available only after the corresponding Actions workflow succeeds; see [Actions](../../actions) and [bucket/](bucket/).

| Package | Channel | Source and verification |
|---|---|---|
| `gpg` | Stable | GnuPG FTP release directory, pinned OpenPGP release key, SHA-256 |
| `openssh` | Preview (same channel and package name as Scoop Main) | Microsoft Win32-OpenSSH official Windows x64 ZIP, API SHA-256 and Authenticode; upstream labels Preview/Beta explicitly, regardless of GitHub prerelease flag |
| `openssh-stable` | Stable | Same checks, stable-only upstream releases |
| `rnp` | Stable, portable | Signed source archive, classical and PQ detached signatures, upstream SHA-256, Windows x64 build |
| `rnp-pqc` | Preview, portable | Same checks, explicit PQC feature enablement and PQC CLI smoke tests |
| `rnp-np` | Stable, non-portable | Same authenticated stable ZIP; Windows local profile home |
| `rnp-posix` | Stable, upstream home | Same authenticated stable ZIP; upstream `~/.rnp` convention |
| `sequoia-sq` | Stable | Signed upstream Git tag, SHA-256 of source archive and Cargo.lock, Windows x64 OpenSSL build, classical and PQC smoke tests |

Microsoft may have no recent stable tagged release with a SHA-256 asset digest. The `openssh-stable` package will remain unavailable until the required conditions are met. Preview and stable are never substituted for each other. The former `openssh-preview` manifest was renamed to `openssh` to match Scoop Main's existing package name and preserve `apps/openssh/current` during a source migration. Do not install the former preview name alongside the renamed package, because their shims can conflict. OpenSSH does not install or enable sshd or ssh-agent services. RNP is not a drop-in replacement for all GnuPG CLI operations.

Before migrating an existing installation, inspect `scoop list`, back up the actual GnuPG home and verify `gpgconf --list-dirs homedir`. The GnuPG manifest preserves Scoop's existing package name and `home` persistence; it does not silently copy old AppData keys or revoke anything. Use `scoop install crypto/<package>` for clean installations.

### RNP layouts and coexistence

All four are Windows x64 packages. The stable variants reuse the **exact same** authenticated release ZIP and SHA-256; no duplicate or modified upstream binary is published. The preview uses its own authenticated ZIP. Each package has two distinct native Scoop shims:

| Package | Commands | Default key home |
|---|---|---|
| rnp | rnp, rnpkeys | Scoop root / persist / rnp / home |
| rnp-pqc | rnp-pqc, rnpkeys-pqc | Scoop root / persist / rnp-pqc / home |
| rnp-np | rnp-np, rnpkeys-np | %LOCALAPPDATA%\RNP |
| rnp-posix | rnp-posix, rnpkeys-posix | %USERPROFILE%\.rnp |

The portable packages use Scoop persist directories (including custom Scoop roots). Ordinary updates, uninstall and reinstall retain their own data; **scoop uninstall --purge rnp** or the equivalent preview command explicitly deletes that package's persisted home. Back up keys independently before purging, moving a Scoop root or downgrading across incompatible RNP formats. These packages are **per-user only**, not global installations: a shared persist directory is not suitable for private keys.

The non-portable package binds LOCALAPPDATA when installed using the existing native Scoop shim executable, without a PowerShell or CMD data pipeline. It creates its empty directory if missing, never copies existing keys, and does not change HOME or other profile environment variables. Reinstall if the Windows profile path changes; uninstall and purge do not remove the external key home. POSIX here means the upstream dot-directory convention, not a Unix binary. It binds %USERPROFILE%\.rnp explicitly (rather than depending on HOME resolution in the Windows CLI). It creates an empty directory only if missing. Its install/update/uninstall never migrate or delete existing ~/.rnp; intentionally using its commands can read or modify that keyring. Do not install it merely to migrate keys automatically.

The manifest change does not replace upstream ZIPs or increment the upstream version. If an older copy of this bucket's rnp or rnp-pqc is already installed, refresh the bucket and force-refresh **each installed package** once:

~~~powershell
scoop update
scoop update --force rnp
scoop update --force rnp-pqc
~~~

Skip force-refresh for a package that is not installed; install the desired additional layouts using scoop install crypto/rnp-pqc, scoop install crypto/rnp-np or scoop install crypto/rnp-posix. Check with Get-Command rnp, rnpkeys, rnp-pqc, rnpkeys-pqc, rnp-np, rnpkeys-np, rnp-posix, rnpkeys-posix -All. A regular update may not reinstall a same-version manifest. Old raw binary paths bypass the shim defaults; call the named commands, or pass an explicit --homedir. An explicit --homedir deliberately selects a different directory. Do not point the portable or preview tool at a real legacy keyring unless you have independently backed up and verified it.

The reviewed manifest generator is scripts/rnp_layout.py. Publication generates the stable layouts together from the same verified build; arbitrary candidate hooks are rejected. The Windows RNP Scoop lifecycle workflow exercises real Scoop with released ZIPs, synthetic keyrings, both historical shim installation orders, same-version force refresh, manifest-version updates, reset, uninstall/reinstall, and preview-only purge. Its fixture version increment intentionally does not simulate a new upstream cryptographic implementation or guarantee cross-version key format compatibility. No personal keys are needed.

## Maintainer workflow

- `track.yml` polls GnuPG and Win32-OpenSSH every six hours.
- `rnp.yml` polls stable and RC RNP every twelve hours and builds only newly verified sources on a Windows 2022 x64 runner. It uses the Botan backend, pinned vcpkg revision, and explicit PQC configuration for the RC and stable releases >= 0.19.
- `sequoia.yml` tracks signed stable Sequoia CLI tags every twelve hours and builds the authenticated workspace using its original Cargo.lock, an explicitly pinned vcpkg revision, and OpenSSL. Both RSA and ML-DSA/ML-KEM round-trip tests must pass before publishing.
- Every newly verified manifest is published automatically on `main` after the read-only verification job. RNP ZIP files and provenance are attached to versioned GitHub Releases. The publishing job checks the GitHub attestation and re-downloads the published ZIP to validate its SHA-256.
- Workflows are also manually dispatchable. Third-party Actions pin full commit SHAs. Verification/build jobs have read-only repository permissions and do not persist checkout credentials. Publication is separate and does not run upstream binaries.
- No Scoop `autoupdate` or `checkver` hooks can bypass the validation workflow.
- Missing signatures, unknown signing keys, changed same-version assets/evidence, rollbacks, unsupported release formats, dependency build failures and invalid signatures fail closed. No existing version is silently overwritten.

Initial seed: `gpg` 2.5.25 was verified locally using the official detached signature and pinned fingerprint. The currently identified RNP targets are 0.18.1 and 0.19.0-rc.2. Their source archives' classical and PQ signatures were checked locally with the separately pinned 0.19.0-rc.1 Botan verifier library. The workflow additionally verifies the library's GitHub attestation before linking it. Windows builds and Authenticode must pass on GitHub Actions before publication.

## Trust policy

See [trust/policy.json](trust/policy.json). Trust roots were obtained from [GnuPG's release keys](https://gnupg.org/signature_key.html) and [RNP's public release keys](https://www.rnpgp.org/openpgp-keys/), and their fingerprints are pinned. The RNP verifier is a previously published fixed static library, not the candidate under test. Its digest, upstream source revision, reusable signer workflow and GitHub-hosted runner requirement are pinned. The verified classical and PQ signatures must chain to the approved RNP primary fingerprint and use the appropriate algorithm. The workflows compare the current upstream-published key files with the reviewed copies (normalizing line endings only). Any difference or missing file stops the update; the replacement is never trusted automatically. Any key rotation needs a reviewed policy update. Revocation/expiry still must be re-evaluated when maintaining frozen trust roots: an upstream URL may not reflect all revocations.

Sequoia trusts the release-signing subkey identified in the [upstream announcement](https://lists.sequoia-pgp.org/hyperkitty/list/devel%40lists.sequoia-pgp.org/thread/SC2ENWK533IA36EWVVEGSCSKNDG2QGNU/) and checks its full signing and primary fingerprints against [trust/sequoia.json](trust/sequoia.json). The signed annotated Git tag authenticates the commit, including Cargo.lock; Git object IDs retain the upstream SHA-1 format while source, lockfile and ZIP use SHA-256. Cargo verifies the locked registry checksums, and the build records its compiler and OpenPGP library versions. The actual signed lockfile is not automatically upgraded to unrelated registry releases. Signer rotation needs manual review. The Windows ZIP is built by this bucket, not signed by Sequoia upstream; provenance attestation and corresponding source are published with it.

OpenSSH authenticates all PE executables and libraries using Windows Authenticode's trust provider and specific Microsoft signer identities. The release ZIP's GitHub API SHA-256 covers the remaining files; these files do not independently have an Authenticode guarantee. No service installation script is executed. GitHub's API digest is a consistency check, not a publisher signature.

The workflows produce provenance records, not reproducibility guarantees or security audits. vcpkg port definitions and the vcpkg commit are pinned, but GitHub runner images, system tooling and the vcpkg bootstrap toolchain remain part of the trust boundary. RNP is source-built, tested using disposable keys, and not Authenticode-signed by the bucket owner. Do not treat these binaries as independently audited.

When a version or signature is unexpectedly changed, inspect the Actions log and upstream release before changing policy. If a release already exists after a partial publication, the workflow deliberately refuses to overwrite it; inspect its attestation, metadata and ZIP before manual recovery. For public repositories, GitHub may disable scheduled workflows after prolonged inactivity; check the Actions page.

## Local tests

```sh
python3 -m unittest discover -s tests -v
```

See also [provenance/](provenance/) and the workflow logs. No secrets or user keys are needed.
