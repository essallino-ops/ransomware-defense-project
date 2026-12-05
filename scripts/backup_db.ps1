<#
.SYNOPSIS
  Backs up the platform's PostgreSQL database (read-only operation) with pg_dump.
.DESCRIPTION
  Reads DATABASE_URL from .env (or the environment) and writes a compressed
  custom-format dump to backups\rdf_<db>_<timestamp>.dump plus a SHA-256 file.
  The password is passed to pg_dump through the PGPASSWORD environment
  variable of this process only; it is never printed.
  Restore (into an EMPTY database):  pg_restore -d <target_db> <file>.dump
#>
param([string]$PgBin = "C:\Program Files\PostgreSQL\18\bin")
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$url = $env:DATABASE_URL
if (-not $url -and (Test-Path "$root\.env")) {
  $line = Get-Content "$root\.env" | Where-Object { $_ -match '^DATABASE_URL=' } | Select-Object -First 1
  if ($line) { $url = $line.Substring(13) }
}
if ($url -notmatch '^postgres(ql)?://([^:]+):([^@]+)@([^:/]+):?(\d*)/(\w+)') { throw "DATABASE_URL is not a PostgreSQL URL" }
$user, $pw, $h, $port, $db = $Matches[2], $Matches[3], $Matches[4], $Matches[5], $Matches[6]
if (-not $port) { $port = "5432" }
New-Item -ItemType Directory -Force "$root\backups" | Out-Null
$file = "$root\backups\rdf_${db}_$(Get-Date -Format yyyyMMdd_HHmmss).dump"
$env:PGPASSWORD = $pw
try {
  & (Join-Path $PgBin "pg_dump.exe") -h $h -p $port -U $user -d $db -Fc -f $file
  if ($LASTEXITCODE -ne 0) { throw "pg_dump failed" }
} finally { Remove-Item Env:\PGPASSWORD -ErrorAction SilentlyContinue }
(Get-FileHash $file -Algorithm SHA256).Hash | Set-Content "$file.sha256"
Write-Host "Backup written: $file"
Write-Host "Also back up the evidence storage folder (EVIDENCE_STORAGE_DIR) - database rows reference those files."
