<#
.SYNOPSIS
  Start / stop / status of the project's development PostgreSQL 18.4 inside Laragon
  (C:\laragon\bin\postgresql\postgresql-18.4, data in C:\laragon\data\postgresql, port 5434,
  listening on localhost only). Runs as a normal user process - no Windows service, no admin rights.
.EXAMPLE
  powershell -ExecutionPolicy Bypass -File scripts\pg_laragon.ps1 start
#>
param(
  [ValidateSet("start", "stop", "status")] [string]$Action = "status",
  [string]$PgBin = "C:\laragon\bin\postgresql\postgresql-18.4\bin",
  [string]$DataDir = "C:\laragon\data\postgresql"
)
$ErrorActionPreference = "Stop"
$pgctl = Join-Path $PgBin "pg_ctl.exe"
if (-not (Test-Path $pgctl)) { throw "pg_ctl.exe not found in $PgBin" }
switch ($Action) {
  "start"  { & $pgctl -D $DataDir -l "$DataDir\server.log" -w start }
  "stop"   { & $pgctl -D $DataDir -m fast stop }   # fast = clean shutdown, no data loss
  "status" { & $pgctl -D $DataDir status }
}
