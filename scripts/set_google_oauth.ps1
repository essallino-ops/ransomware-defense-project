<#
.SYNOPSIS
  Saves the Google OAuth Client ID / Client Secret for "Masuk dengan Google" into .env.
.DESCRIPTION
  - Client ID is typed normally; the Client Secret is typed HIDDEN and never printed.
  - Only the GOOGLE_* lines in .env are added/replaced; nothing else is changed.
  - .env is git-ignored. Restart the dashboard afterwards.
  Create the client first: Google Cloud Console -> APIs & Services -> Credentials ->
  Create credentials -> OAuth client ID -> "Web application", with the redirect URI below.
.EXAMPLE
  powershell -ExecutionPolicy Bypass -File scripts\set_google_oauth.ps1
#>
param([string]$RedirectUri = "http://localhost:5001/auth/google/callback")
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$envFile = Join-Path $root ".env"
if (-not (Test-Path $envFile)) { throw ".env not found - run scripts\setup_dev_db.ps1 first" }

Write-Host "Authorized redirect URI yang harus didaftarkan di Google: $RedirectUri"
$id = (Read-Host "Google Client ID (...apps.googleusercontent.com)").Trim()
if ($id -notmatch '^[0-9A-Za-z\-_.]+\.apps\.googleusercontent\.com$') { throw "Client ID tidak valid" }
$sec = Read-Host "Google Client Secret (tersembunyi)" -AsSecureString
$bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec)
try { $plain = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr).Trim() }
finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
if ($plain.Length -lt 10) { throw "Client Secret kosong / terlalu pendek" }

$lines = Get-Content $envFile | Where-Object { $_ -notmatch '^GOOGLE_(CLIENT_ID|CLIENT_SECRET|REDIRECT_URI)=' }
$lines += "GOOGLE_CLIENT_ID=$id"
$lines += "GOOGLE_CLIENT_SECRET=$plain"
$lines += "GOOGLE_REDIRECT_URI=$RedirectUri"
$lines | Set-Content -Path $envFile -Encoding UTF8
$plain = $null
Write-Host "Tersimpan di .env (secret tidak ditampilkan). Restart dashboard agar aktif."
