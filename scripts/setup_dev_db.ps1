<#
.SYNOPSIS
  Creates the DEVELOPMENT PostgreSQL role + databases for this project and writes .env.

.DESCRIPTION
  - Asks psql to prompt you (hidden input) for the password of the PostgreSQL
    superuser "postgres". That password is never stored or shown.
  - Creates role  rdf_app  with a NEW random password (only if it does not exist).
  - Creates databases  rdf_dev  (development) and  rdf_test  (automated tests)
    owned by rdf_app, only if they do not exist.
  - Writes .env (git-ignored) with DATABASE_URL, TEST_DATABASE_URL and a random SECRET_KEY.
  - Never drops, truncates or modifies any other database or role.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File scripts\setup_dev_db.ps1
#>
param(
  [string]$PgBin = "C:\Program Files\PostgreSQL\18\bin",
  [string]$PgHost = "localhost",
  [int]$Port = 5432,
  [string]$SuperUser = "postgres"
)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$envFile = Join-Path $root ".env"
$psql = Join-Path $PgBin "psql.exe"
if (-not (Test-Path $psql)) { throw "psql.exe not found in $PgBin (use -PgBin)" }
if (Test-Path $envFile) {
  Write-Host ".env already exists - nothing changed. Delete or rename it yourself if you really want to recreate it."
  exit 0
}

function New-Secret([int]$bytes) {
  $b = New-Object byte[] $bytes
  [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b)
  return ([Convert]::ToBase64String($b)).Replace("+", "A").Replace("/", "B").Replace("=", "")
}
$appPw = New-Secret 24
$secretKey = New-Secret 48

$sql = @"
\set ON_ERROR_STOP on
SELECT 'role exists: ' || (SELECT count(*) FROM pg_roles WHERE rolname = 'rdf_app') AS info;
DO `$`$ BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'rdf_app') THEN
    RAISE EXCEPTION 'Role rdf_app already exists. Not touching it. Create .env manually with its existing password.';
  END IF;
  CREATE ROLE rdf_app LOGIN PASSWORD '$appPw' NOSUPERUSER NOCREATEDB NOCREATEROLE;
END `$`$;
SELECT 'CREATE DATABASE rdf_dev OWNER rdf_app ENCODING ''UTF8''' WHERE NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = 'rdf_dev') \gexec
SELECT 'CREATE DATABASE rdf_test OWNER rdf_app ENCODING ''UTF8''' WHERE NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = 'rdf_test') \gexec
REVOKE ALL ON DATABASE rdf_dev FROM PUBLIC;
REVOKE ALL ON DATABASE rdf_test FROM PUBLIC;
"@

$tmp = Join-Path $env:TEMP ("rdf_setup_" + [guid]::NewGuid().ToString("N") + ".sql")
try {
  Set-Content -Path $tmp -Value $sql -Encoding UTF8
  Write-Host "psql will now ask for the password of PostgreSQL user '$SuperUser' (typing is hidden)."
  & $psql -h $PgHost -p $Port -U $SuperUser -d postgres -X -q -f $tmp
  if ($LASTEXITCODE -ne 0) { throw "psql failed (exit $LASTEXITCODE). Nothing was written to .env." }
} finally {
  Remove-Item $tmp -Force -ErrorAction SilentlyContinue
}

$base = "postgresql://rdf_app:$appPw@${PgHost}:$Port"
@"
# Local development secrets - NEVER commit this file (it is in .gitignore).
APP_ENV=development
SECRET_KEY=$secretKey
DATABASE_URL=$base/rdf_dev
TEST_DATABASE_URL=$base/rdf_test
SESSION_COOKIE_SECURE=false
"@ | Set-Content -Path $envFile -Encoding UTF8
Write-Host "Done. Databases rdf_dev and rdf_test are ready; credentials saved to .env (not displayed)."
