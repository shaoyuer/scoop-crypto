# sq version writes its detailed version report to stderr, even on success.
function Get-VerifiedSequoiaVersion {
    param(
        [Parameter(Mandatory)][string]$Executable,
        [Parameter(Mandatory)][string]$ExpectedVersion,
        [Parameter(Mandatory)][string]$ExpectedOpenPgpVersion,
        [string[]]$Arguments = @('version')
    )
    $lines = @(& $Executable @Arguments 2>&1 | ForEach-Object { $_.ToString() })
    $exitCode = $LASTEXITCODE
    $report = $lines -join "`n"
    if ($exitCode -ne 0) { throw "sq version failed ($exitCode): $report" }
    if ($report -cnotmatch ('(?m)^sq ' + [regex]::Escape($ExpectedVersion) + '\s*$') -or
        $report -cnotmatch ('(?m)^using sequoia-openpgp ' + [regex]::Escape($ExpectedOpenPgpVersion) + '\s*$') -or
        $report -cnotmatch '(?m)^with cryptographic backend OpenSSL(?: [^\r\n]+)?\s*$') {
        throw "Unexpected Sequoia version or cryptographic backend: $report"
    }
    return $report
}
