# Check syntax and assignments before paying the cost of the Windows build.
$ErrorActionPreference = 'Stop'
$scriptPath = Join-Path $PSScriptRoot '../scripts/build-rnp.ps1'
$tokens = $null
$parseErrors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile(
    $scriptPath, [ref]$tokens, [ref]$parseErrors)
if ($parseErrors.Count) {
    throw ($parseErrors -join [Environment]::NewLine)
}
$readOnlyMask = [System.Management.Automation.ScopedItemOptions]::ReadOnly -bor
    [System.Management.Automation.ScopedItemOptions]::Constant
$readOnlyNames = @(Get-Variable | Where-Object { $_.Options -band $readOnlyMask } |
    Select-Object -ExpandProperty Name)
# PowerShell names, including $HOME, are case-insensitive.
$assignments = $ast.FindAll({
    param($node)
    $node -is [System.Management.Automation.Language.AssignmentStatementAst] -and
        $node.Left -is [System.Management.Automation.Language.VariableExpressionAst]
}, $true)
foreach ($assignment in $assignments) {
    $name = $assignment.Left.VariablePath.UserPath
    if ($name -in $readOnlyNames) {
        throw "Assignment to read-only variable '$name' at line $($assignment.Extent.StartLineNumber)"
    }
}
Write-Host 'RNP build script syntax and read-only variable checks passed.'
