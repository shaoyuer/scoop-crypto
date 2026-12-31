param([Parameter(Mandatory)][string]$InputDir, [Parameter(Mandatory)][string]$OutputDir)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
. (Join-Path $PSScriptRoot 'sequoia-version.ps1')
function Invoke-Checked {
    param([string]$Executable,[string[]]$Arguments)
    & $Executable @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$Executable failed ($LASTEXITCODE)" }
}
function Sha256([string]$Path) { return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant() }
$InputDir = [IO.Path]::GetFullPath($InputDir)
$OutputDir = [IO.Path]::GetFullPath($OutputDir)
$policy = Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot '../trust/sequoia.json') | ConvertFrom-Json
$meta = Get-Content -Raw -LiteralPath (Join-Path $InputDir source.json) | ConvertFrom-Json
$archive = Join-Path $InputDir source.tar
if ($meta.package -cne 'sequoia-sq' -or $meta.version -notmatch '^\d+\.\d+\.\d+$' -or
    $meta.tag -cne "sequoia-sq/v$($meta.version)" -or $meta.repository -cne $policy.repository -or
    $meta.verification.status -cne 'valid' -or $meta.verification.signer -cne $policy.signing_fingerprint -or
    $meta.verification.primary -cne $policy.primary_fingerprint -or $meta.key_sha256 -cne $policy.key_sha256 -or
    $meta.vcpkg_commit -cne $policy.vcpkg_commit -or (Sha256 $archive) -cne $meta.source_sha256) {
    throw 'Unexpected source metadata or digest mismatch'
}
$root = Join-Path $env:RUNNER_TEMP ('sequoia-build-' + [guid]::NewGuid().ToString('N'))
$sourceDir = Join-Path $root source
$pkg = Join-Path $root package
$testDir = Join-Path $root test
New-Item -ItemType Directory -Path $sourceDir,$pkg,$testDir,$OutputDir -Force | Out-Null
Invoke-Checked tar @('-xf',$archive,'-C',$sourceDir)
$lock = Join-Path $sourceDir Cargo.lock
if ((Sha256 $lock) -cne $meta.lock_sha256) { throw 'Signed Cargo.lock changed' }

# Pinned vcpkg native dependencies. The upstream signed Cargo.lock pins Rust dependencies.
$vcpkg = Join-Path $root vcpkg
Invoke-Checked git @('init',$vcpkg)
Invoke-Checked git @('-C',$vcpkg,'remote','add','origin','https://github.com/microsoft/vcpkg.git')
Invoke-Checked git @('-C',$vcpkg,'fetch','--depth=1','origin',$policy.vcpkg_commit)
Invoke-Checked git @('-C',$vcpkg,'checkout','--detach','FETCH_HEAD')
$actual = (& git -C $vcpkg rev-parse HEAD).Trim()
if ($LASTEXITCODE -ne 0 -or $actual -cne $policy.vcpkg_commit) { throw 'Wrong vcpkg revision' }
$env:VCPKG_DISABLE_METRICS = '1'
$env:VCPKG_BINARY_SOURCES = 'clear'
Invoke-Checked (Join-Path $vcpkg 'bootstrap-vcpkg.bat') @('-disableMetrics')
$triplet = 'x64-windows-static-md'
Invoke-Checked (Join-Path $vcpkg 'vcpkg.exe') @('install','--triplet',$triplet,'openssl','capnproto','sqlite3')
$installed = Join-Path $vcpkg "installed/$triplet"
$env:VCPKG_ROOT = $vcpkg
$env:VCPKGRS_TRIPLET = $triplet
$env:OPENSSL_DIR = $installed
$env:OPENSSL_STATIC = '1'
$env:SQLITE3_LIB_DIR = Join-Path $installed lib
$env:SQLITE3_STATIC = '1'
$capnp = @(Get-ChildItem -LiteralPath (Join-Path $installed tools) -Recurse -File -Filter capnp.exe)
if ($capnp.Count -ne 1) { throw 'Expected exactly one pinned capnp executable' }
$env:Path = $capnp[0].DirectoryName + ';' + $env:Path
$env:CARGO_HOME = Join-Path $root cargo
$env:CARGO_TARGET_DIR = Join-Path $root target
$env:ASSET_OUT_DIR = Join-Path $root assets
$target = 'x86_64-pc-windows-msvc'
$buildArgs = @('--locked','--target',$target)
Push-Location $sourceDir
try {
    Invoke-Checked cargo (@('fetch') + $buildArgs)
    Invoke-Checked cargo (@('build','--offline','--release','-p','sequoia-sq','--no-default-features','--features','crypto-openssl') + $buildArgs)
    if ((Sha256 $lock) -cne $meta.lock_sha256) { throw 'Cargo.lock modified during build' }
} finally { Pop-Location }
$sq = Join-Path $pkg sq.exe
Copy-Item -LiteralPath (Join-Path $env:CARGO_TARGET_DIR "$target/release/sq.exe") -Destination $sq
Copy-Item -LiteralPath (Join-Path $sourceDir LICENSE.txt),$lock -Destination $pkg
$licenses = Join-Path $pkg licenses
New-Item -ItemType Directory -Path $licenses | Out-Null
Get-ChildItem -LiteralPath (Join-Path $installed share) -Directory | ForEach-Object {
    $copyright = Join-Path $_.FullName copyright
    if (Test-Path -LiteralPath $copyright) {
        Copy-Item -LiteralPath $copyright -Destination (Join-Path $licenses ($_.Name + '.txt'))
    }
}
# Collect Rust registry license texts, including downloaded transitive dependencies.
$registryDir = Join-Path $env:CARGO_HOME registry/src
Get-ChildItem -LiteralPath $registryDir -Directory | ForEach-Object {
    Get-ChildItem -LiteralPath $_.FullName -Directory | ForEach-Object {
        $dep = $_
        $notices = @(Get-ChildItem -LiteralPath $dep.FullName -File | Where-Object Name -match '^(LICENSE|LICENCE|COPYING|NOTICE|COPYRIGHT)([._-]|$)')
        if ($notices.Count) {
            $dest = Join-Path $licenses $dep.Name
            New-Item -ItemType Directory -Path $dest -Force | Out-Null
            $notices | Copy-Item -Destination $dest
        }
    }
}

$rustVersion = (& rustc -Vv) -join "`n"
if ($LASTEXITCODE -ne 0) { throw 'Cannot identify rustc' }
$cargoVersion = (& cargo -V) -join "`n"
if ($LASTEXITCODE -ne 0) { throw 'Cannot identify cargo' }
$versionOutput = Get-VerifiedSequoiaVersion -Executable $sq -ExpectedVersion $meta.version -ExpectedOpenPgpVersion $meta.openpgp_version
Write-Host $versionOutput
# No system keys or passwords are used. Confirm normal stateful key management for both profiles.
$tests = @()
foreach ($case in @(
    @{Name='classic'; Suite='rsa4k'; Profile='rfc4880'},
    @{Name='pqc'; Suite='mldsa87-ed448'; Profile='rfc9580'}
)) {
    $caseDir = Join-Path $testDir $case.Name
    $testHome = Join-Path $caseDir home
    New-Item -ItemType Directory -Path $caseDir,$testHome | Out-Null
    $g = @('--home',$testHome,'--batch')
    $email = "$($case.Name)@example.invalid"
    $message = Join-Path $caseDir message.txt
    $certificate = Join-Path $caseDir public.pgp
    $signature = Join-Path $caseDir message.sig
    $cipher = Join-Path $caseDir encrypted.pgp
    $clear = Join-Path $caseDir decrypted.txt
    Set-Content -LiteralPath $message -Value 'Sequoia build smoke test' -Encoding utf8
    Invoke-Checked $sq ($g+@('key','generate','--own-key','--email',$email,'--cipher-suite',$case.Suite,'--profile',$case.Profile,'--without-password'))
    Invoke-Checked $sq ($g+@('key','list'))
    Invoke-Checked $sq ($g+@('cert','export','--cert-email',$email,'--output',$certificate))
    $tests += "$($case.Name)-keygen"
    Invoke-Checked $sq ($g+@('sign','--signer-email',$email,'--signature-file',$signature,$message))
    Invoke-Checked $sq ($g+@('verify','--signer-file',$certificate,'--signature-file',$signature,$message))
    $tests += "$($case.Name)-sign-verify"
    # sq requires an explicit signer (or an explicit opt-out). Test signed
    # encryption and require one valid signature when decrypting.
    Invoke-Checked $sq ($g+@('encrypt','--for-file',$certificate,'--signer-email',$email,'--output',$cipher,$message))
    Invoke-Checked $sq ($g+@('decrypt','--signer-file',$certificate,'--signatures','1','--output',$clear,$cipher))
    if ((Sha256 $message) -cne (Sha256 $clear)) { throw "$($case.Name) round trip mismatch" }
    $tests += "$($case.Name)-encrypt-decrypt"
}
$zipName = "sequoia-sq-$($meta.version)-windows-x64.zip"
$zip = Join-Path $OutputDir $zipName
Compress-Archive -Path (Join-Path $pkg '*') -DestinationPath $zip
Copy-Item -LiteralPath $archive -Destination (Join-Path $OutputDir source.tar)
$evidence = [ordered]@{
    upstream=$meta; zip_name=$zipName; sha256=(Sha256 $zip)
    vcpkg_commit=$actual; lock_sha256=(Sha256 $lock)
    backend='openssl'; version_output=$versionOutput
    rustc=$rustVersion; cargo=$cargoVersion; smoke_tests=$tests
}
ConvertTo-Json -InputObject $evidence -Depth 30 | Set-Content -LiteralPath (Join-Path $OutputDir 'build.json') -Encoding utf8
