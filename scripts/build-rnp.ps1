param([Parameter(Mandatory)][string]$InputDir, [Parameter(Mandatory)][string]$OutputDir)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
function Invoke-Checked {
    param([string]$Executable,[string[]]$Arguments)
    & $Executable @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$Executable failed ($LASTEXITCODE)" }
}
$InputDir = [IO.Path]::GetFullPath($InputDir)
$OutputDir = [IO.Path]::GetFullPath($OutputDir)
$src = Join-Path $InputDir source.tar.gz
$meta = Get-Content -Raw -LiteralPath (Join-Path $InputDir source.json) | ConvertFrom-Json
if ((Get-FileHash -LiteralPath $src -Algorithm SHA256).Hash.ToLowerInvariant() -cne $meta.source.sha256) { throw 'Source digest mismatch' }
$policy = (Get-Content -Raw (Join-Path $PSScriptRoot '../trust/policy.json') | ConvertFrom-Json).rnp
if ($meta.vcpkg_commit -cne $policy.vcpkg_commit -or $meta.version -notmatch '^\d+\.\d+\.\d+(-rc\.\d+)?$') { throw 'Unexpected verified source metadata' }
if ($meta.package -cnotin @('rnp','rnp-pqc')) { throw 'Unexpected RNP package' }
$root = Join-Path $env:RUNNER_TEMP rnp-build
New-Item -ItemType Directory -Path $root,$OutputDir -Force | Out-Null
# Release source has already been authenticated in the read-only Linux job.
$sourceDir = Join-Path $root source
New-Item -ItemType Directory -Path $sourceDir | Out-Null
Invoke-Checked tar @('-xf',$src,'-C',$sourceDir)
$top = @(Get-ChildItem -LiteralPath $sourceDir -Directory)
if ($top.Count -ne 1 -or !(Test-Path (Join-Path $top[0].FullName CMakeLists.txt))) { throw 'Unexpected source layout' }
$sourceDir = $top[0].FullName
$revisionJson = & python (Join-Path $PSScriptRoot 'rnp_revision.py') (Join-Path $InputDir 'source.json') $sourceDir
if ($LASTEXITCODE -ne 0) { throw 'RNP source revision check or patch failed' }
$revision = $revisionJson | ConvertFrom-Json
Write-Host "Building RNP package $($revision.package_version) from verified upstream $($meta.version)"
$vcpkg = Join-Path $root vcpkg
Invoke-Checked git @('init',$vcpkg)
Invoke-Checked git @('-C',$vcpkg,'remote','add','origin','https://github.com/microsoft/vcpkg.git')
Invoke-Checked git @('-C',$vcpkg,'fetch','--depth=1','origin',$policy.vcpkg_commit)
Invoke-Checked git @('-C',$vcpkg,'checkout','--detach','FETCH_HEAD')
$actual = (& git -C $vcpkg rev-parse HEAD).Trim()
if ($actual -cne $policy.vcpkg_commit) { throw 'Wrong vcpkg revision' }
Invoke-Checked (Join-Path $vcpkg 'bootstrap-vcpkg.bat') @('-disableMetrics')
$env:VCPKG_DISABLE_METRICS = '1'
$env:VCPKG_BINARY_SOURCES = 'clear'
$ports = @('bzip2','zlib','getopt','dirent','botan')
# 0.18 uses JSON-C; 0.19 vendors nlohmann-json.
if ($meta.version -match '^0\.18\.') { $ports += 'json-c' }
Invoke-Checked (Join-Path $vcpkg 'vcpkg.exe') (@('install','--triplet','x64-windows')+$ports)
$build = Join-Path $root build
$stage = Join-Path $root stage
$bin = Join-Path $stage bin
$preview = $meta.package -eq 'rnp-pqc'
$pqc = if ($preview -or [version]($meta.version -replace '-.*$','') -ge [version]'0.19.0') { 'ON' } else { 'OFF' }
# The Botan backend avoids an external OpenSSL provider module at runtime.
$env:Path = (Join-Path $vcpkg 'installed/x64-windows/bin') + ';' + $env:Path
Invoke-Checked cmake @(
    '-S',$sourceDir,'-B',$build,'-G','Visual Studio 17 2022','-A','x64',
    "-DCMAKE_TOOLCHAIN_FILE=$vcpkg/scripts/buildsystems/vcpkg.cmake",
    '-DVCPKG_TARGET_TRIPLET=x64-windows','-DBUILD_SHARED_LIBS=OFF',
    '-DBUILD_TESTING=OFF','-DDOWNLOAD_GTEST=OFF','-DENABLE_DOC=OFF',
    '-DCRYPTO_BACKEND=botan',"-DENABLE_CRYPTO_REFRESH=$pqc","-DENABLE_PQC=$pqc"
)
Invoke-Checked cmake @('--build',$build,'--config','Release','--parallel','2')
Invoke-Checked cmake @('--install',$build,'--config','Release','--prefix',$stage)
foreach ($exe in @('rnp.exe','rnpkeys.exe')) {
    if (!(Test-Path (Join-Path $bin $exe))) { throw "Missing $exe" }
}
# Include dependency runtime DLLs from the pinned dependency installation.
Get-ChildItem -LiteralPath (Join-Path $vcpkg 'installed/x64-windows/bin') -File -Filter *.dll |
    Copy-Item -Destination $bin -Force
$pkg = Join-Path $root pkg
New-Item -ItemType Directory -Path $pkg | Out-Null
Get-ChildItem -LiteralPath $bin -File | Where-Object Extension -in '.exe','.dll' | Copy-Item -Destination $pkg
$licenseFiles = @(Get-ChildItem -LiteralPath $sourceDir -File | Where-Object Name -match '^(LICENSE|COPYING|NOTICE|OCB-LICENSE|THIRD-PARTY-NOTICES)(\.|$)')
if (!$licenseFiles.Count) { throw 'Missing upstream license notices' }
$licenseFiles | Copy-Item -Destination $pkg
$licenses = Join-Path $pkg 'licenses'
New-Item -ItemType Directory -Path $licenses | Out-Null
Get-ChildItem -LiteralPath (Join-Path $vcpkg 'installed/x64-windows/share') -Directory | ForEach-Object {
    $copyright = Join-Path $_.FullName copyright
    if (Test-Path -LiteralPath $copyright) {
        Copy-Item -LiteralPath $copyright -Destination (Join-Path $licenses ($_.Name+'.txt'))
    }
}
# Run with the bundled DLLs only, using a disposable home and test password.
$env:Path = (($env:Path -split ';') | Where-Object { $_ -notlike "$vcpkg*" }) -join ';'
$rnp = Join-Path $pkg rnp.exe
$keys = Join-Path $pkg rnpkeys.exe
Invoke-Checked $rnp @('--version')
Invoke-Checked $keys @('--version')
$testHome = Join-Path $root test-home
New-Item -ItemType Directory -Path $testHome | Out-Null
$plain = Join-Path $root message.txt
$cipher = Join-Path $root message.pgp
$decrypted = Join-Path $root decrypted.txt
$sig = Join-Path $root message.txt.sig
$pw = 'disposable-ci-password'
$uid = 'CI test <ci@example.invalid>'
Set-Content -LiteralPath $plain -Value 'Scoop crypto round trip' -Encoding utf8
$keyargs = @('--homedir',$testHome,'--notty','--password',$pw,'--userid',$uid)
if ($pqc -eq 'ON') {
    Invoke-Checked $keys ($keyargs+@('--alg','ML-DSA-65+ED25519','--sub-alg','ML-KEM-768+X25519','--generate-key'))
} else {
    Invoke-Checked $keys ($keyargs+@('--numbits','2048','--generate-key'))
}
Invoke-Checked $rnp @('--homedir',$testHome,'--notty','--password',$pw,'--userid',$uid,'--sign','--detach','--output',$sig,$plain)
Invoke-Checked $rnp @('--homedir',$testHome,'--notty','--verify',$sig)
Invoke-Checked $rnp @('--homedir',$testHome,'--notty','--recipient',$uid,'--encrypt','--output',$cipher,$plain)
Invoke-Checked $rnp @('--homedir',$testHome,'--notty','--password',$pw,'--decrypt','--output',$decrypted,$cipher)
if ((Get-FileHash $plain).Hash -cne (Get-FileHash $decrypted).Hash) { throw 'Round-trip mismatch' }
# Keep test keys and all development files out of the redistributed ZIP.
$zipName = "$($meta.package)-$($revision.package_version)-windows-x64.zip"
$zip = Join-Path $OutputDir $zipName
Compress-Archive -Path (Join-Path $pkg '*') -DestinationPath $zip
$evidence = [ordered]@{
    upstream=$meta
    package_version=$revision.package_version
    zip_name=$zipName
    sha256=(Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash.ToLowerInvariant()
    vcpkg_commit=$actual
    backend='botan'
    pqc_enabled=($pqc -eq 'ON')
    smoke_tests=@('rnp --version','rnpkeys --version','key generation','detached sign/verify','public-key encrypt/decrypt')
}
if ($revision.PSObject.Properties['backport']) { $evidence['backport'] = $revision.backport }
ConvertTo-Json -InputObject $evidence -Depth 30 | Set-Content -LiteralPath (Join-Path $OutputDir 'build.json') -Encoding utf8
