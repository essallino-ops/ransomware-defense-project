<#
  make_agent_package.ps1 - ZIP berisi HANYA yang dibutuhkan agent di komputer lain.

      powershell -ExecutionPolicy Bypass -File scripts\make_agent_package.ps1

  Hasil: dist\rdf-agent-<tanggal>.zip
  Isi diambil dari file yang tercatat di Git (agent, shared, simulator) + file packaging,
  ditambah sertifikat CA publik instance\tls\rdf-lan-ca.crt (bila ada).
  Tidak pernah ikut: .env, .venv, agent_data, instance\tls\*.key, database, bukti, log.
#>
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location -LiteralPath $root

$stamp = Get-Date -Format "yyyyMMdd-HHmm"
$stage = Join-Path $root "dist\rdf-agent"
$zip = Join-Path $root "dist\rdf-agent-$stamp.zip"
if (Test-Path $stage) { Remove-Item -Recurse -Force $stage }
New-Item -ItemType Directory -Force $stage | Out-Null

$files = git ls-files agent shared simulator
if ($LASTEXITCODE -ne 0 -or -not $files) { throw "git ls-files failed" }
foreach ($f in $files) {
    $dest = Join-Path $stage $f
    New-Item -ItemType Directory -Force (Split-Path -Parent $dest) | Out-Null
    Copy-Item -LiteralPath $f -Destination $dest
}
Copy-Item requirements-agent.txt, packaging\agent\install_agent.ps1, packaging\agent\BACA_DULU.txt $stage
$ca = Join-Path $root "instance\tls\rdf-lan-ca.crt"
if (Test-Path $ca) { Copy-Item $ca $stage } else { Write-Host "Catatan: rdf-lan-ca.crt belum ada (jalankan scripts\lan_cert.ps1)." }

# safety net: refuse to ship anything that looks secret
$bad = Get-ChildItem -Recurse -File $stage | Where-Object {
    $_.Name -match '\.(key|pem|env|db|sqlite3?)$' -or $_.Name -in @('.env', 'agent_config.json') }
if ($bad) { throw "Refusing to package secret-looking files: $($bad.Name -join ', ')" }

Compress-Archive -Path (Join-Path $stage "*") -DestinationPath $zip -Force
Remove-Item -Recurse -Force $stage
$n = (Get-ChildItem $zip).Length
Write-Host ("Paket siap: {0}  ({1:N0} KB, {2} file kode)" -f $zip, ($n / 1KB), $files.Count)
