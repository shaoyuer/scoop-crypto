param(
    [Parameter(Mandatory)][string]$Directory,
    [Parameter(Mandatory)][string]$Policy,
    [Parameter(Mandatory)][string]$Report
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$p = (Get-Content -Raw -LiteralPath $Policy | ConvertFrom-Json).openssh
$required = @('ssh.exe','ssh-keygen.exe','ssh-add.exe','ssh-agent.exe','scp.exe','sftp.exe','ssh-keyscan.exe')
foreach ($file in $required) {
    if (!(Test-Path -LiteralPath (Join-Path $Directory $file) -PathType Leaf)) { throw "Missing $file" }
}
$results = @()
# PE files are required to have valid Authenticode signatures from Microsoft.
# Scripts and data are not executed; the archive SHA-256 covers them.
$files = @(Get-ChildItem -LiteralPath $Directory -File -Recurse | Where-Object Extension -in '.exe','.dll')
if (!$files.Count) { throw 'No executable files found' }
foreach ($file in ($files | Sort-Object FullName)) {
    $sig = Get-AuthenticodeSignature -LiteralPath $file.FullName
    if ($sig.Status -ne 'Valid' -or $null -eq $sig.SignerCertificate) {
        throw "Authenticode failed: $($file.Name): $($sig.Status)"
    }
    $cert = $sig.SignerCertificate
    $cn = $cert.GetNameInfo([System.Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false)
    if ($cn -cnotin $p.signer_common_names -or $cert.Subject -notmatch '(?:^|,\s*)O=Microsoft Corporation(?:,|$)') {
        throw "Unexpected publisher: $($cert.Subject)"
    }
    # The Windows trust provider evaluates Authenticode and its timestamp.
    # Do not reinterpret an expired certificate as valid without a timestamp.
    if ($cert.NotAfter -lt (Get-Date) -and $null -eq $sig.TimeStamperCertificate) {
        throw "Expired signer without time stamp: $($file.Name)"
    }
    $results += [ordered]@{
        path = [IO.Path]::GetRelativePath($Directory, $file.FullName).Replace('\','/')
        sha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $file.FullName).Hash.ToLowerInvariant()
        signer = $cert.Subject
        thumbprint = $cert.Thumbprint
        timestamped = ($null -ne $sig.TimeStamperCertificate)
        status = $sig.Status.ToString()
    }
}
ConvertTo-Json -InputObject @($results) -Depth 5 | Set-Content -LiteralPath $Report -Encoding utf8
