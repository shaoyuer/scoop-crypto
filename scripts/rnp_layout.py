"""Deterministic RNP Scoop packaging. Release ZIPs remain immutable."""

STABLE_VARIANTS = ("rnp", "rnp-np", "rnp-posix")
PREVIEW_VARIANTS = ("rnp-pqc", "rnp-pqc-np", "rnp-pqc-posix")
NAMES = STABLE_VARIANTS + PREVIEW_VARIANTS
GLOBAL_GUARD = "if ($global) { throw 'RNP key-management packages must be installed per user, without --global.' }"
PORTABLE_INIT = "New-Item -ItemType Directory -Path (Join-Path $dir 'home') -Force -ErrorAction Stop | Out-Null"

# Use the installed Scoop native shim, not cmd.exe/PowerShell as a data
# transport. Bind the Windows profile path at installation; create an empty
# home only if missing. Never read keys, migrate keys or change environment.
def profile_init(env, folder, suffix):
    return [
        f"$rnpProfile = $env:{env}",
        f"if ([string]::IsNullOrWhiteSpace($rnpProfile) -or ![IO.Path]::IsPathRooted($rnpProfile)) {{ throw '{env} must be an absolute directory.' }}",
        f"$rnpHome = Join-Path $rnpProfile '{folder}'",
        "if (!(Test-Path -LiteralPath $rnpHome)) { New-Item -ItemType Directory -Path $rnpHome -ErrorAction Stop | Out-Null }",
        "if (!(Test-Path -LiteralPath $rnpHome -PathType Container)) { throw 'RNP home must be a directory.' }",
        "$rnpShim = get_shim_path",
        "if (!(Test-Path -LiteralPath $rnpShim -PathType Leaf)) { throw 'Scoop native shim is unavailable.' }",
        "foreach ($rnpTool in @('rnp','rnpkeys')) {",
        f"    $rnpLauncher = Join-Path $dir ($rnpTool + '{suffix}-launch')",
        "    Copy-Item -LiteralPath $rnpShim -Destination ($rnpLauncher + '.exe') -Force -ErrorAction Stop",
        "    $rnpTarget = Join-Path $dir ($rnpTool + '.exe')",
        "    [IO.File]::WriteAllLines(($rnpLauncher + '.shim'), [string[]]@(('path = \"{0}\"' -f $rnpTarget), ('args = --homedir \"{0}\"' -f $rnpHome)), [Text.UTF8Encoding]::new($false))",
        "}",
    ]

def source_package(name):
    if name not in NAMES:
        raise ValueError("Unknown RNP layout")
    return "rnp-pqc" if name in PREVIEW_VARIANTS else "rnp"

def archive_url(name, version):
    source = source_package(name)
    return f"https://github.com/shaoyuer/scoop-crypto/releases/download/{source}-{version}/{source}-{version}-windows-x64.zip"

def manifest(name, version, digest):
    source_package(name)
    suffix = name[3:]
    labels = {
        "rnp": "stable, portable",
        "rnp-pqc": "PQC preview, portable",
        "rnp-np": "stable, Windows local profile",
        "rnp-posix": "stable, upstream home convention",
        "rnp-pqc-np": "PQC preview, Windows local profile",
        "rnp-pqc-posix": "PQC preview, isolated dot-directory convention",
    }
    m = {
        "version": version,
        "description": f"RNP OpenPGP CLI (Windows x64, {labels[name]})",
        "homepage": "https://www.rnpgp.org/",
        "license": "BSD-2-Clause",
        "architecture": {"64bit": {"url": archive_url(name, version), "hash": digest}},
        "pre_install": [GLOBAL_GUARD],
    }
    if name in ("rnp", "rnp-pqc"):
        m["pre_install"].append(PORTABLE_INIT)
        m["persist"] = "home"
        m["bin"] = [[tool + ".exe", tool + suffix, '--homedir "$persist_dir\\home"'] for tool in ("rnp", "rnpkeys")]
        m["notes"] = ['Default key home: $persist_dir\\home. Ordinary uninstall retains it; uninstall --purge deletes it.',
                      'Existing ~/.rnp is not migrated. Back up keys separately.']
    elif name.endswith("-np"):
        folder = "RNP-PQC" if name in PREVIEW_VARIANTS else "RNP"
        m["pre_install"].extend(profile_init("LOCALAPPDATA", folder, suffix))
        m["bin"] = [[tool + suffix + "-launch.exe", tool + suffix] for tool in ("rnp", "rnpkeys")]
        m["notes"] = [f'Default key home: %LOCALAPPDATA%\\{folder} (bound when installed). Uninstall does not delete it.',
                      'Existing ~/.rnp is not migrated. Reinstall after changing the Windows profile path.']
    else:
        folder = ".rnp-pqc" if name in PREVIEW_VARIANTS else ".rnp"
        m["pre_install"].extend(profile_init("USERPROFILE", folder, suffix))
        m["bin"] = [[tool + suffix + "-launch.exe", tool + suffix] for tool in ("rnp", "rnpkeys")]
        m["notes"] = [f'Default key home: %USERPROFILE%\\{folder} ({"isolated" if name in PREVIEW_VARIANTS else "upstream"} dot-directory convention). Installation does not read, copy, or delete existing keys.',
                      'Invoking these commands can read or change that existing keyring.']
    return m

def variants(evidence):
    """All layouts consume the one already-verified upstream asset."""
    name = evidence["package"]
    packages = STABLE_VARIANTS if name == "rnp" else PREVIEW_VARIANTS
    if name not in ("rnp", "rnp-pqc"):
        raise ValueError("Unexpected source package")
    return [(p, manifest(p, evidence["version"], evidence["sha256"]), {**evidence, "package": p}) for p in packages]
