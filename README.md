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
| `rnp-pqc-np` | Preview, non-portable | Same authenticated preview ZIP; separate Windows local profile home |
| `rnp-pqc-posix` | Preview, dot-directory home | Same authenticated preview ZIP; separate `~/.rnp-pqc` |
| `sequoia-sq` | Stable | Signed upstream Git tag, SHA-256 of source archive and Cargo.lock, Windows x64 OpenSSL build, classical and PQC smoke tests |

Microsoft may have no recent stable tagged release with a SHA-256 asset digest. The `openssh-stable` package will remain unavailable until the required conditions are met. Preview and stable are never substituted for each other. The former `openssh-preview` manifest was renamed to `openssh` to match Scoop Main's existing package name and preserve `apps/openssh/current` during a source migration. Do not install the former preview name alongside the renamed package, because their shims can conflict. OpenSSH does not install or enable sshd or ssh-agent services. RNP is not a drop-in replacement for all GnuPG CLI operations.

Before migrating an existing installation, inspect `scoop list`, back up the actual GnuPG home and verify `gpgconf --list-dirs homedir`. The GnuPG manifest preserves Scoop's existing package name and `home` persistence; it does not silently copy old AppData keys or revoke anything. Use `scoop install crypto/<package>` for clean installations.

### RNP stable 0.18.1-1 (Windows x64)

The three stable packages (`rnp`, `rnp-np`, `rnp-posix`) use Scoop revision **0.18.1-1** for the [upstream RSA fix](https://github.com/rnpgp/rnp/commit/822838886c6005d5bd1ac8be9ec5679cfa3e5cd0). The original 0.18.1 build with Botan 3.13.0 can report a valid RSA signature as BAD or fail to decrypt a valid message when OpenPGP omits leading zero bytes. Treat any verification failure as unresolved until you recheck the original file and signature with a corrected build. Retain your original keys and ciphertext. This update requires no key migration.

The [same issue](https://github.com/shaoyuer/scoop-crypto/actions/runs/52962703458) can make a valid encryption subkey appear `[INVALID]` and cause `Failed to add recipient`. A valid user ID (UID) can also appear `[INVALID]` even when encryption succeeds. Check the primary fingerprint, UID and subkey status with the matching `rnpkeys` command on a corrected build. Other causes of these errors remain possible.

The [key lifecycle comparison](https://github.com/shaoyuer/scoop-crypto/actions/runs/53045832710/job/164256102698) also found that the original build can report a successful import while missing a primary key, subkey or UID revocation, or retaining a previous expiration date. After upgrading, reopen the same keyring and check the relevant fingerprint, UID, revocation status and dates. The corrected build recognized all 14 tested updates in keyrings written by the original build without reimporting them.

Update only the stable packages you have installed. For example, for the portable package:

~~~powershell
scoop update
scoop update rnp
scoop list rnp
~~~

For the other layouts, substitute `rnp-np` or `rnp-posix`. Check the **Scoop package version**. Both CLI tools still report upstream `0.18.1`. The earlier release remains available for comparison. Downgrading to it restores the known failures. The PQC channel already contains the upstream change.

[Windows release checks for 0.18.1-1](https://github.com/shaoyuer/scoop-crypto/actions/runs/52953213585/job/163957727867) replayed all 11 signatures and tested both ciphertext lengths against the original and rebuilt executables. The corrected build accepted all valid inputs and rejected the altered messages. The same job checked upgrade and downgrade compatibility, then installed the candidate via Scoop and matched both installed executable hashes against the ZIP for each stable layout.

The workflow verifies the original upstream source and its signatures before applying the [pinned patch](patches/rnp-0.18.1-82283888.patch). The patch is restricted to the exact stable 0.18.1 source digest. The bucket records the package revision, upstream version, patch commit and SHA-256 separately in provenance. Upstream signatures cover the original source only. The Windows ZIP has a separate GitHub build attestation.

### RNP layouts and coexistence

All six are Windows x64 packages. The stable variants reuse the **exact same** authenticated release ZIP and SHA-256; the bucket builds this archive once per revision. The three preview layouts likewise reuse their own authenticated ZIP and SHA-256. Each package has two distinct native Scoop shims:

| Package | Commands | Default key home |
|---|---|---|
| rnp | rnp, rnpkeys | Scoop root / persist / rnp / home |
| rnp-pqc | rnp-pqc, rnpkeys-pqc | Scoop root / persist / rnp-pqc / home |
| rnp-np | rnp-np, rnpkeys-np | %LOCALAPPDATA%\RNP |
| rnp-posix | rnp-posix, rnpkeys-posix | %USERPROFILE%\.rnp |
| rnp-pqc-np | rnp-pqc-np, rnpkeys-pqc-np | %LOCALAPPDATA%\RNP-PQC |
| rnp-pqc-posix | rnp-pqc-posix, rnpkeys-pqc-posix | %USERPROFILE%\.rnp-pqc |

The portable packages use Scoop persist directories (including custom Scoop roots). Ordinary updates, uninstall and reinstall retain their own data; **scoop uninstall --purge rnp** or the equivalent preview command explicitly deletes that package's persisted home. Back up keys independently before purging, moving a Scoop root or downgrading across incompatible RNP formats. These packages are **per-user only**, not global installations: a shared persist directory is not suitable for private keys.

The NP packages bind their respective LOCALAPPDATA folder when installed using the existing native Scoop shim executable, without a PowerShell or CMD data pipeline. Each creates its empty directory if missing, never copies existing keys, and does not change HOME or other profile environment variables. Reinstall if the Windows profile path changes; uninstall and purge do not remove the external key home. POSIX here means the upstream dot-directory convention, not a Unix binary. The stable POSIX layout binds %USERPROFILE%\.rnp explicitly (rather than depending on HOME resolution in the Windows CLI). It creates an empty directory only if missing. The preview POSIX layout instead binds %USERPROFILE%\.rnp-pqc, never the stable directory. Installation/update/uninstall never migrate or delete either existing dot-directory; intentionally using each layout’s commands can read or modify its own keyring. Do not install it merely to migrate keys automatically.

Only for a legacy installation with conflicting shims at the **same package version**, force-refresh each affected installed package once:

~~~powershell
scoop update
scoop update --force rnp
scoop update --force rnp-pqc
~~~

Skip force-refresh for a package that is not installed; install the desired additional layouts using scoop install crypto/rnp-pqc, scoop install crypto/rnp-np, scoop install crypto/rnp-posix, scoop install crypto/rnp-pqc-np or scoop install crypto/rnp-pqc-posix. Check with Get-Command rnp, rnpkeys, rnp-pqc, rnpkeys-pqc, rnp-np, rnpkeys-np, rnp-posix, rnpkeys-posix, rnp-pqc-np, rnpkeys-pqc-np, rnp-pqc-posix, rnpkeys-pqc-posix -All. A regular update may not reinstall a same-version manifest. Old raw binary paths bypass the shim defaults; call the named commands, or pass an explicit --homedir. An explicit --homedir deliberately selects a different directory. Do not point the portable or preview tool at a real legacy keyring unless you have independently backed up and verified it.

The reviewed manifest generator is scripts/rnp_layout.py. Publication generates all three layouts of each channel together from its own verified build; arbitrary candidate hooks are rejected. The Windows RNP Scoop lifecycle workflow exercises real Scoop with released ZIPs, synthetic keyrings, both historical shim installation orders, same-version force refresh, manifest-version updates, reset, uninstall/reinstall, and purge of both portable packages while preserving all four external homes. Its fixture version increment intentionally does not simulate a new upstream cryptographic implementation or guarantee cross-version key format compatibility. No personal keys are needed.

### Actual upgrade and downgrade compatibility gate

Before releasing any new RNP ZIP, the read-only Windows compatibility job downloads the exact previously published ZIP for the **same channel**, checks its committed SHA-256 and GitHub attestation, and checks the new candidate ZIP against its build metadata. It verifies both actual CLI version strings, requires increasing package versions and different ZIP digests, and uses disposable password-protected keys in a temporary directory (never a user profile).

- The predecessor creates the keyring, detached signatures and encrypted binary test messages. The candidate reads the unchanged on-disk keyring, verifies earlier signatures and decrypts earlier ciphertext byte-for-byte; it also signs/encrypts using the existing key.
- The candidate generates another key with the same tested algorithm in that same home, exercising keyring writes, not an export/import migration. The predecessor is then run against the candidate-written home; it must read both keys, verify/decrypt artifacts made by the candidate, and sign/encrypt using both keys. The candidate must verify and decrypt the post-downgrade artifacts.
- Stable tests the RSA key profile used by 0.18.1 (and hybrid once the preceding stable build supports PQC); preview tests ML-DSA-65+Ed25519 signing and ML-KEM-768+X25519 encryption. This is representative coverage, not a proof of all OpenPGP packet formats, historical keys, algorithms or configurations. A newer-only algorithm cannot be assumed usable on an old version.

#### Twelve required RSA regressions

Both the [Windows release gate](.github/workflows/rnp.yml) and [weekly lifecycle checks](.github/workflows/rnp-lifecycle.yml) run the [same suite](scripts/rnp_regression.py) for stable and preview. Each candidate must pass **all twelve**. The publisher requires a strict schema 5 report with a separate passing result for every row below. A missing, skipped or failed check, an older report or a diagnostic run cannot authorize publication.

| Case | Required result |
| --- | --- |
| Detached signatures | Verify all 11 [public test signatures](tests/fixtures/rnp/short-signatures.json) from the [original diagnostic](https://github.com/shaoyuer/scoop-crypto/actions/runs/52948800389). Reject each modified message. |
| RSA decryption | Decrypt both 256-byte and 255-byte RSA encrypted session key values to the exact original plaintext. Reject a damaged message. Failure to generate both lengths within 4,096 encryptions stops the test. |
| Subkey binding (`0x18`) | Accept a 255-byte binding signature with a 256-byte UID certification. The expected encryption subkey must be valid and marked `[E]`. On stable, encryption by UID and by primary key ID must both address that subkey in the encrypted session key packet. |
| UID self-certification (`0x13`) | Accept a 255-byte positive certification with a 256-byte binding signature. The UID must match exactly and the primary key must retain `[SC]`. Encryption success alone cannot establish UID validity. |
| Primary key revocation (`0x20`) | Mark the primary key `[REVOKED]` and its encryption subkey `[INVALID]`. |
| Subkey revocation (`0x28`) | Mark only the targeted subkey `[REVOKED]`. Keep the primary key and UID valid. |
| UID revocation (`0x30`) | Mark only the secondary UID `[REVOKED]`. Keep the first UID and both keys valid. |
| Primary key renewal (`0x13`) | Move the primary expiration from 2029-01-01 to 2031-01-01. Preserve the UID, key usage flags and subkey expiration. |
| Subkey renewal (`0x18`) | Move the subkey expiration from 2029-01-01 to 2031-01-01. Preserve the encryption flag and primary expiration. |
| Signing subkey cross-certification (`0x19`) | Accept an embedded back signature in either the hashed or unhashed area of a full-width `0x18` binding. Require a valid `[S]` subkey and verify its document signature. |
| Third-party UID certification (`0x10`, `0x13`) | Verify Beta's certification of Alpha's UID in addition to both self-signatures. A missing, invalid or unverified certification fails the check even if import succeeded. |
| Multiple signatures | Verify both RSA signers on attached and detached messages. Check each signer's result and the overall exit code. Reject both signatures after changing the payload. |

The two [public-only certificates](tests/fixtures/rnp/key-signatures.json) were generated with disposable RSA-2048 keys using PGPy and checked with GnuPG. Each has one short signature. Tests check the pinned fixture digest, both full fingerprints, the UID, key usage flags and absence of `[INVALID]` in isolated keyrings. The original hash-checked, attested 0.18.1 CLI must reproduce the corresponding invalid subkey or UID and the subkey case must reproduce the recipient error. Preview verifies both certificates without enabling legacy RSA encryption. The original CLI also generates disposable ciphertext for the decryption test. Private test keys stay out of the repository and uploaded artifacts.

The [five lifecycle checks](scripts/rnp_key_state.py) use a [hash-pinned set of public certificates](tests/fixtures/rnp/key-lifecycle.json) verified with GnuPG. The 14 updates cover both 256-byte controls and 255-byte RSA signatures. Each renewal is tested with both signatures present and with only the latest one. Only these fixture checks set the RNP clock to 2027-01-01 UTC so the test dates remain meaningful.

For every update the tested CLI must read the standalone certificate, import it into an existing keyring and show the correct state in a new process. The original 0.18.1 control must recognize full-length updates and reproduce stale metadata on short ones. The tested CLI must then reopen the original build's updated keyring and recognize the change without a second import. Each comparison checks both full fingerprints, all UIDs, usage flags, expiration dates and revocation status.

The [three signature interoperability checks](scripts/rnp_interop.py) replay [GnuPG-verified public samples](tests/fixtures/rnp/signature-interop.json) from the [Windows comparison](https://github.com/shaoyuer/scoop-crypto/actions/runs/53054103089/job/164283206329). The first two check both direct loading and import into an existing keyring. The two-signer test covers ten combinations across both formats, including reversed signer order, full-width signatures, mixed widths and two short signatures. These are RSA tests in both channels. They do not establish mixed-algorithm support or Web of Trust decisions.

Before publishing, a separate Scoop check upgrades the three affected layouts from the installed predecessor using the candidate ZIP in Scoop's cache and checks all six key homes.

The production gate uses default encryption policy, with **no automatic compatibility fallback**. If any operation fails (including disabled legacy algorithms or unsupported formats), publication stops; changing policy requires a reviewed decision. The publish job requires successful source/build/compatibility jobs and an exact strict report matching the workflow run, tested archive digests, versions, profiles and the current published predecessor on main. It records the compatibility report in release provenance; no private keys or plaintext test files are uploaded. Missing or stale reports block publication.

While these upstream versions are current, the lifecycle workflow exercises the stable 0.18.1 (including Scoop revision 1) -> 0.19.0-rc.2 -> stable Windows binaries as a **cross-channel diagnostic** with explicit legacy RSA encryption enabled only for the candidate. This diagnostic is not a production gate or authorization to use legacy encryption; it is separate from same-channel default-policy testing and cannot satisfy the publishing evidence contract. The diagnostic is specific to that historical pair; subsequent updates use the per-channel gate.

## Maintainer workflow

- `track.yml` polls GnuPG and Win32-OpenSSH every six hours.
- `rnp.yml` polls stable and RC RNP every twelve hours and builds new verified releases or reviewed package revisions on a Windows 2022 x64 runner. It uses the Botan backend, pinned vcpkg revision, and explicit PQC configuration for the RC and stable releases >= 0.19.
- `sequoia.yml` tracks signed stable Sequoia CLI tags every twelve hours and builds the authenticated workspace using its original Cargo.lock, an explicitly pinned vcpkg revision, and OpenSSL. Both RSA and ML-DSA/ML-KEM round-trip tests must pass before publishing.
- Every newly verified manifest is published automatically on `main` after the read-only verification job; RNP additionally requires strict cross-version compatibility against the previously published same-channel build. RNP ZIP files and provenance are attached to versioned GitHub Releases. The publishing job checks the GitHub attestation and re-downloads the published ZIP to validate its SHA-256.
- Workflows are also manually dispatchable. Third-party Actions pin full commit SHAs. Verification/build jobs have read-only repository permissions and do not persist checkout credentials. Publication is separate and does not run upstream binaries.
- No Scoop `autoupdate` or `checkver` hooks can bypass the validation workflow.
- Missing signatures, unknown signing keys, changed same-version assets/evidence, rollbacks, unsupported release formats, dependency build failures and invalid signatures fail closed. No existing version is silently overwritten.

Initial seed: `gpg` 2.5.25 was verified locally using the official detached signature and pinned fingerprint. The initial upstream RNP versions were 0.18.1 and 0.19.0-rc.2. Their source archives' classical and PQ signatures were checked locally with the separately pinned 0.19.0-rc.1 Botan verifier library. The workflow additionally verifies the library's GitHub attestation before linking it. Windows builds and Authenticode must pass on GitHub Actions before publication.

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
