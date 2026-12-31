$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
foreach ($name in @('build-sequoia.ps1', 'sequoia-version.ps1')) {
    $tokens = $null
    $errors = $null
    [void][System.Management.Automation.Language.Parser]::ParseFile(
        (Join-Path $PSScriptRoot "../scripts/$name"), [ref]$tokens, [ref]$errors)
    if ($errors.Count) { throw ($errors -join [Environment]::NewLine) }
}
. (Join-Path $PSScriptRoot '../scripts/sequoia-version.ps1')
$pwshPath = (Get-Process -Id $PID).Path
$tempDir = Join-Path ([IO.Path]::GetTempPath()) ('sq-version-test-' + [guid]::NewGuid().ToString('N'))
New-Item -Path $tempDir -ItemType Directory | Out-Null
$fixture = Join-Path $tempDir 'mock-sq.ps1'
try {
    # Match the upstream sq version implementation, which writes to stderr.
    @'
param([string]$CliVersion, [string]$LibraryVersion, [string]$Backend, [int]$Code)
[Console]::Error.WriteLine("sq $CliVersion")
[Console]::Error.WriteLine("using sequoia-openpgp $LibraryVersion")
[Console]::Error.WriteLine("with cryptographic backend $Backend")
exit $Code
'@ | Set-Content -LiteralPath $fixture -Encoding utf8
    $prefix = @('-NoProfile', '-File', $fixture)
    $expect = @{Executable=$pwshPath; ExpectedVersion='1.5.1'; ExpectedOpenPgpVersion='2.5.0'}
    $result = Get-VerifiedSequoiaVersion @expect -Arguments ($prefix + @('1.5.1','2.5.0','OpenSSL 3.5.10','0'))
    if ($result -cnotmatch '(?m)^sq 1\.5\.1\s*$') { throw 'Missing captured stderr' }
    foreach ($case in @(
        @{Args=@('1.5.0','2.5.0','OpenSSL 3.5.10','0'); Why='wrong CLI'},
        @{Args=@('1.5.1','2.4.0','OpenSSL 3.5.10','0'); Why='wrong library'},
        @{Args=@('1.5.1','2.5.0','CNG','0'); Why='wrong backend'},
        @{Args=@('1.5.1','2.5.0','OpenSSL 3.5.10','1'); Why='nonzero exit'}
    )) {
        $rejected = $false
        try { $null = Get-VerifiedSequoiaVersion @expect -Arguments ($prefix + $case.Args) }
        catch { $rejected = $true }
        if (-not $rejected) { throw "Accepted $($case.Why)" }
    }
    Write-Host 'Sequoia native version capture and rejection checks passed.'
} finally {
    Remove-Item -LiteralPath $tempDir -Recurse -Force
}
exit 0
