param(
    [string]$OutputDirectory = (Join-Path $PSScriptRoot "backups")
)

$ErrorActionPreference = "Stop"

if ([string]::IsNullOrWhiteSpace($env:DATABASE_URL)) {
    throw "Set DATABASE_URL in this PowerShell session before running the backup."
}

$pgDump = Get-Command pg_dump -CommandType Application -ErrorAction SilentlyContinue
if (-not $pgDump) {
    throw "pg_dump was not found. Install PostgreSQL command-line tools and add them to PATH."
}

$OutputDirectory = [System.IO.Path]::GetFullPath($OutputDirectory)
New-Item -ItemType Directory -Path $OutputDirectory -Force | Out-Null
$timestamp = Get-Date -Format "yyyyMMdd-HHmmss"
$backupPath = Join-Path $OutputDirectory "elimupass-$timestamp.dump"

& $pgDump.Source --format=custom --no-owner --no-acl --file="$backupPath" "$env:DATABASE_URL"
$exitCode = $LASTEXITCODE
if ($exitCode -ne 0) {
    if (Test-Path -LiteralPath $backupPath) {
        Remove-Item -LiteralPath $backupPath -Force
    }
    throw "pg_dump failed with exit code $exitCode."
}

Write-Output "Backup saved to: $backupPath"
