# Disposable Windows CI only. Verify the actual published archives through
# Scoop's normal hash-checked installation; never use a personal key store.
param([ValidateSet('stable-first','preview-first')][string]$Order = 'stable-first', [string]$CandidateDir)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_OS -ne 'Windows') { throw 'Ephemeral Windows CI only' }
$project = Split-Path $PSScriptRoot
$root = Join-Path $env:RUNNER_TEMP ('RNP lifecycle ' + [guid]::NewGuid().ToString('N'))
$env:SCOOP = Join-Path $root 'scoop'
$env:SCOOP_CACHE = Join-Path $root 'cache'
$env:LOCALAPPDATA = Join-Path $root 'Local AppData'
$fixture = Join-Path $root 'bucket-source'
$posixHome = Join-Path $env:USERPROFILE '.rnp'
$pqcPosixHome = Join-Path $env:USERPROFILE '.rnp-pqc'
if ((Test-Path -LiteralPath $posixHome) -or (Test-Path -LiteralPath $pqcPosixHome)) { throw 'Runner already has an RNP home; refusing to use it.' }
New-Item -ItemType Directory -Path $root,$env:SCOOP,$env:LOCALAPPDATA,$fixture,$posixHome,$pqcPosixHome -Force | Out-Null
foreach ($folder in @('shims','buckets','apps','cache','persist')) {
    New-Item -ItemType Directory -Path (Join-Path $env:SCOOP $folder) -Force | Out-Null
}
Set-Content -LiteralPath (Join-Path $posixHome 'unchanged-marker.txt') -Value 'Synthetic existing home' -Encoding utf8

Set-Content -LiteralPath (Join-Path $pqcPosixHome 'unchanged-marker.txt') -Value 'Synthetic existing PQC home' -Encoding utf8

function Invoke-Checked([string]$Exe,[string[]]$Arguments) {
    $global:LASTEXITCODE = 0
    & $Exe @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$Exe failed (exit $LASTEXITCODE)" }
}
function Invoke-Scoop([string[]]$Arguments) { Invoke-Checked $script:ScoopScript $Arguments }
function Snapshot([string]$Path) {
    if (!(Test-Path -LiteralPath $Path -PathType Container)) { return '<missing>' }
    return (@(Get-ChildItem -LiteralPath $Path -File -Recurse -Force | Sort-Object FullName | ForEach-Object {
        '{0}:{1}' -f $_.FullName.Substring($Path.Length), (Get-FileHash -LiteralPath $_.FullName).Hash
    }) -join '|')
}
function Assert-Equal($Actual,$Expected,[string]$Why) {
    if ($Actual -cne $Expected) { throw "Failed: $Why" }
}
function Shim([string]$Name) {
    $p = Join-Path $env:SCOOP "shims\$Name.exe"
    if (!(Test-Path -LiteralPath $p -PathType Leaf)) { throw "Missing native shim $Name" }
    return $p
}
function Write-Fixture([string]$Package,$Manifest) {
    $Manifest | ConvertTo-Json -Depth 20 | Set-Content -LiteralPath (Join-Path $fixture "bucket/$Package.json") -Encoding utf8
}
function Commit-Fixture([string]$Message) {
    Invoke-Checked git @('-C',$fixture,'add','bucket')
    Invoke-Checked git @('-C',$fixture,'-c','user.name=Lifecycle','-c','user.email=lifecycle@example.invalid','commit','-m',$Message)
}
function Pull-Fixture {
    Invoke-Checked git @('-C',(Join-Path $env:SCOOP 'buckets/lifecycle'),'pull','--ff-only')
}
$packages = @('rnp','rnp-pqc','rnp-np','rnp-posix','rnp-pqc-np','rnp-pqc-posix')
$portable = if ($Order -eq 'stable-first') { @('rnp','rnp-pqc') } else { @('rnp-pqc','rnp') }
$homes = @{
    rnp = Join-Path $env:SCOOP 'persist/rnp/home'
    'rnp-pqc' = Join-Path $env:SCOOP 'persist/rnp-pqc/home'
    'rnp-np' = Join-Path $env:LOCALAPPDATA 'RNP'
    'rnp-posix' = $posixHome
    'rnp-pqc-np' = Join-Path $env:LOCALAPPDATA 'RNP-PQC'
    'rnp-pqc-posix' = $pqcPosixHome
}
$records = @{}
$manifests = @{}
foreach ($p in $packages) {
    $manifests[$p] = Get-Content -Raw -LiteralPath (Join-Path $project "bucket/$p.json") | ConvertFrom-Json -AsHashtable
    $suffix = $p.Substring(3)
    $records[$p] = @{ Rnp="rnp$suffix"; Keys="rnpkeys$suffix"; Uid="CI $p <$p@example.invalid>"; Version=($manifests[$p].version -replace '^0\.18\.1-1$','0.18.1') }
}
function Test-Aliases([string[]]$Installed) {
    foreach ($p in $packages) {
        foreach ($name in @($records[$p].Rnp,$records[$p].Keys)) {
            if ($p -in $Installed) {
                $version = @(Invoke-Checked (Shim $name) @('--version') 2>&1) -join ' '
                if ($version -notmatch [regex]::Escape($records[$p].Version)) { throw "$name selected wrong version: $version" }
            } else {
                if (Test-Path -LiteralPath (Join-Path $env:SCOOP "shims\$name.exe")) { throw "Unexpected shim $name" }
            }
        }
    }
}
function New-TestKey([string]$Package,[string[]]$Extra=@(),[string]$Uid=$records[$Package].Uid) {
    $a = @('--notty','--password','disposable-ci-password','--userid',$Uid)
    if ($Package -like 'rnp-pqc*') { $a += @('--alg','ML-DSA-65+ED25519','--sub-alg','ML-KEM-768+X25519') }
    else { $a += @('--numbits','2048') }
    Invoke-Checked (Shim $records[$Package].Keys) ($Extra+$a+@('--generate-key'))
}
function Test-Keys([string[]]$Installed,[switch]$RoundTrip) {
    foreach ($p in $Installed) {
        $rec = $records[$p]
        $listing = @(Invoke-Checked (Shim $rec.Keys) @('--list-keys') 2>&1) -join ' '
        foreach ($other in $packages) {
            $found = $listing -match [regex]::Escape($records[$other].Uid)
            if ($found -ne ($other -eq $p)) { throw "$p key isolation failed for $other" }
        }
        if ($RoundTrip) {
            # Separate every cryptographic round: reuse the keyring, not old
            # output files. This tests compatibility, not --overwrite behavior.
            $round = Join-Path $root ("round " + [guid]::NewGuid().ToString('N'))
            New-Item -ItemType Directory -Path $round | Out-Null
            $plain = Join-Path $round "$p plaintext.txt"
            $cipher = Join-Path $round "$p ciphertext.pgp"
            $decrypted = Join-Path $round "$p decrypted.txt"
            $sig = "$plain.sig"
            Set-Content -LiteralPath $plain -Value "RNP test $p" -Encoding utf8
            $key = @('--notty','--password','disposable-ci-password')
            $r = Shim $rec.Rnp
            Invoke-Checked $r ($key+@('--userid',$rec.Uid,'--sign','--detach','--output',$sig,$plain))
            Invoke-Checked $r @('--notty','--verify',$sig)
            Invoke-Checked $r @('--notty','--recipient',$rec.Uid,'--encrypt','--output',$cipher,$plain)
            Invoke-Checked $r ($key+@('--decrypt','--output',$decrypted,$cipher))
            Assert-Equal (Get-FileHash -LiteralPath $plain).Hash (Get-FileHash -LiteralPath $decrypted).Hash "$p round trip"
        }
    }
}
function Assert-Homes($Snapshots) {
    foreach ($p in $packages) { Assert-Equal (Snapshot $homes[$p]) $Snapshots[$p] "$p home bytes unchanged" }
}

# Pin official Scoop source; do not run a downloaded bootstrap script.
$scoopDir = Join-Path $env:SCOOP 'apps/scoop/current'
Invoke-Checked git @('init',$scoopDir)
Invoke-Checked git @('-C',$scoopDir,'remote','add','origin','https://github.com/ScoopInstaller/Scoop.git')
$pinnedScoop = 'fdd8f6a77e42e9650a53b0a6f033b92f263e6dc5'
Invoke-Checked git @('-C',$scoopDir,'fetch','--depth=1','origin',$pinnedScoop)
Invoke-Checked git @('-C',$scoopDir,'checkout','--detach','FETCH_HEAD')
Assert-Equal ((& git -C $scoopDir rev-parse HEAD).Trim()) $pinnedScoop 'Scoop source revision'
$script:ScoopScript = Join-Path $scoopDir 'bin/scoop.ps1'
$env:Path = (Join-Path $env:SCOOP 'shims') + ';' + $env:Path
Invoke-Checked git @('init',$fixture)
New-Item -ItemType Directory -Path (Join-Path $fixture 'bucket') | Out-Null
if ($CandidateDir) {
    # Run Scoop itself against a real unpublished ZIP via its verified cache.
    $build = Get-Content -Raw -LiteralPath (Join-Path $CandidateDir 'build.json') | ConvertFrom-Json
    $version = $build.package_version
    $archive = Join-Path $CandidateDir $build.zip_name
    Assert-Equal (Get-FileHash -LiteralPath $archive).Hash.ToLowerInvariant() $build.sha256 'candidate ZIP digest'
    $expanded = Join-Path $root 'expected'
    Expand-Archive -LiteralPath $archive -DestinationPath $expanded
    $target = if ($build.upstream.package -eq 'rnp') { @('rnp','rnp-np','rnp-posix') } else { @('rnp-pqc','rnp-pqc-np','rnp-pqc-posix') }
    foreach ($p in $packages) { Write-Fixture $p $manifests[$p] }
    Commit-Fixture 'Authenticated predecessor layouts'
    Invoke-Checked git @('clone','--no-hardlinks',$fixture,(Join-Path $env:SCOOP 'buckets/lifecycle'))
    foreach ($p in $packages) {
        Invoke-Scoop @('install','--no-update-scoop',"lifecycle/$p")
        New-TestKey $p
    }
    Test-Aliases $packages
    Test-Keys $packages
    $snapshots = @{}
    foreach ($p in $packages) { $snapshots[$p] = Snapshot $homes[$p] }
    foreach ($p in $target) {
        $next = $manifests[$p]
        $next.version = $version
        $url = "https://github.com/shaoyuer/scoop-crypto/releases/download/$($build.upstream.package)-$version/$($build.zip_name)"
        $next.architecture.'64bit'.url = $url
        $next.architecture.'64bit'.hash = $build.sha256
        Write-Fixture $p $next
        # The pinned Scoop accepts the legacy cache name when already present.
        $cacheName = $p + '#' + $version + '#' + ($url -replace '[^\w\.\-]+', '_')
        Copy-Item -LiteralPath $archive -Destination (Join-Path $env:SCOOP_CACHE $cacheName)
    }
    Commit-Fixture 'Candidate layouts'
    Pull-Fixture
    foreach ($p in $target) {
        Invoke-Scoop @('update',$p)
        if (!(Test-Path -LiteralPath (Join-Path $env:SCOOP "apps/$p/$version") -PathType Container)) { throw "$p upgrade missing" }
        foreach ($exe in @('rnp.exe','rnpkeys.exe')) {
            $expected = (Get-FileHash -LiteralPath (Join-Path $expanded $exe)).Hash
            $actual = (Get-FileHash -LiteralPath (Join-Path $env:SCOOP "apps/$p/current/$exe")).Hash
            Assert-Equal $actual $expected "$p current/$exe must match candidate"
        }
        $records[$p].Version = $build.upstream.version
        Test-Aliases $packages
        Test-Keys $packages
        Assert-Homes $snapshots
    }
    Test-Keys $target -RoundTrip
    Assert-Homes $snapshots
    Write-Host "PASS: real Scoop upgrade to $version, all three layouts, six distinct homes"
    return
}
# Start with the historical, conflicting shim names and the same actual ZIPs.
foreach ($p in $portable) {
    $old = ($manifests[$p] | ConvertTo-Json -Depth 20 | ConvertFrom-Json -AsHashtable)
    $old.Remove('pre_install')
    $old.Remove('persist')
    $old.bin = @('rnp.exe','rnpkeys.exe')
    $old.notes = 'Uses upstream default home (legacy fixture)'
    Write-Fixture $p $old
}
Commit-Fixture 'Legacy layout'
Invoke-Checked git @('clone','--no-hardlinks',$fixture,(Join-Path $env:SCOOP 'buckets/lifecycle'))
$before = Snapshot $posixHome
$pqcBefore = Snapshot $pqcPosixHome
foreach ($p in $portable) { Invoke-Scoop @('install','--no-update-scoop',"lifecycle/$p") }
Assert-Equal (Snapshot $posixHome) $before 'legacy install leaves existing .rnp intact'
foreach ($p in $packages) { Write-Fixture $p $manifests[$p] }
Commit-Fixture 'Current isolated layout'
Pull-Fixture
foreach ($p in $portable) { Invoke-Scoop @('update','--force',$p) }
Test-Aliases $portable
foreach ($p in @('rnp-np','rnp-posix','rnp-pqc-np','rnp-pqc-posix')) { Invoke-Scoop @('install','--no-update-scoop',"lifecycle/$p") }
Test-Aliases $packages
Assert-Equal (Snapshot $posixHome) $before 'all six installs leave .rnp intact'
Assert-Equal (Snapshot $pqcPosixHome) $pqcBefore 'all six installs leave .rnp-pqc intact'
Assert-Equal (Snapshot $homes['rnp-np']) '' 'NP install creates only an empty home'
Assert-Equal (Snapshot $homes['rnp-pqc-np']) '' 'PQC NP install creates only an empty home'
foreach ($p in @('rnp','rnp-pqc','rnp-np','rnp-pqc-np')) { New-TestKey $p }
Assert-Equal (Snapshot $posixHome) $before 'other key generation leaves .rnp intact'
Assert-Equal (Snapshot $pqcPosixHome) $pqcBefore 'other key generation leaves .rnp-pqc intact'
New-TestKey 'rnp-posix'
Assert-Equal (Snapshot $pqcPosixHome) $pqcBefore 'stable POSIX does not touch preview POSIX'
New-TestKey 'rnp-pqc-posix'
Test-Keys $packages -RoundTrip

# Explicit override must be honored without changing the default home.
foreach ($p in $packages) {
    $alt = Join-Path $root "$p alternate home"
    New-Item -ItemType Directory -Path $alt | Out-Null
    $old = Snapshot $homes[$p]
    $uid = "Override $p <override-$p@example.invalid>"
    New-TestKey $p -Extra @('--homedir',$alt) -Uid $uid
    $listed = @(Invoke-Checked (Shim $records[$p].Keys) @('--homedir',$alt,'--list-keys') 2>&1) -join ' '
    if ($listed -notmatch [regex]::Escape($uid)) { throw "$p explicit home not honored" }
    Assert-Equal (Snapshot $homes[$p]) $old "$p default home unchanged by override"
}
$snapshots = @{}
foreach ($p in $packages) { $snapshots[$p] = Snapshot $homes[$p] }

# A fixture-only version change tests actual Scoop update semantics without
# claiming an upstream version transition. ZIP URL and hash remain identical.
foreach ($p in $packages) {
    $next = ($manifests[$p] | ConvertTo-Json -Depth 20 | ConvertFrom-Json -AsHashtable)
    $next.version = '9999.0.1'
    Write-Fixture $p $next
}
Commit-Fixture 'Lifecycle test version increment'
Pull-Fixture
foreach ($p in $packages) {
    Invoke-Scoop @('update',$p)
    if (!(Test-Path -LiteralPath (Join-Path $env:SCOOP "apps/$p/9999.0.1") -PathType Container)) { throw "$p was not updated" }
    Test-Aliases $packages
    Test-Keys $packages
    Assert-Homes $snapshots
    Invoke-Scoop @('reset',$p)
    Test-Aliases $packages
    Test-Keys $packages
    Assert-Homes $snapshots
}
foreach ($p in $packages) {
    Invoke-Scoop @('uninstall',$p)
    $other = @($packages | Where-Object { $_ -ne $p })
    Test-Aliases $other
    Test-Keys $other
    Assert-Homes $snapshots
    Invoke-Scoop @('install','--no-update-scoop',"lifecycle/$p")
    Test-Aliases $packages
    Test-Keys $packages -RoundTrip
    Assert-Homes $snapshots
}
Invoke-Scoop @('uninstall','--purge','rnp-pqc')
Assert-Equal (Snapshot $homes['rnp-pqc']) '<missing>' 'preview purge removes its own home'
$survivors = @($packages | Where-Object { $_ -ne 'rnp-pqc' })
Test-Aliases $survivors
Test-Keys $survivors
foreach ($p in $survivors) { Assert-Equal (Snapshot $homes[$p]) $snapshots[$p] "$p survives preview purge" }
foreach ($p in @('rnp-np','rnp-posix','rnp-pqc-np','rnp-pqc-posix')) {
    Invoke-Scoop @('uninstall','--purge',$p)
    $survivors = @($survivors | Where-Object { $_ -ne $p })
    Test-Aliases $survivors
    Test-Keys $survivors
    foreach ($other in $packages | Where-Object { $_ -ne 'rnp-pqc' }) {
        Assert-Equal (Snapshot $homes[$other]) $snapshots[$other] "$other survives external-layout purge"
    }
}
Invoke-Scoop @('uninstall','--purge','rnp')
Assert-Equal (Snapshot $homes['rnp']) '<missing>' 'stable purge removes its own home'
Test-Aliases @()
foreach ($p in @('rnp-np','rnp-posix','rnp-pqc-np','rnp-pqc-posix')) {
    Assert-Equal (Snapshot $homes[$p]) $snapshots[$p] "$p survives both portable purges"
}
Write-Host "PASS: $Order; legacy shim migration; six isolated homes; genuine Scoop update/reset/uninstall/reinstall; portable-only data purge."
