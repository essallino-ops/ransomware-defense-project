<#
  install_agent.ps1 - pasang RDF Windows Agent di komputer ini (tanpa hak Administrator).

  Jalankan dari folder hasil ekstrak ZIP:
      powershell -ExecutionPolicy Bypass -File .\install_agent.ps1

  Yang dilakukan (semuanya di folder ini, kecuali yang disebut):
    1. membuat .venv dan memasang watchdog + requests
    2. memasangkan agent ke dashboard (kode aktivasi dari dashboard)
    3. menambahkan folder yang dilindungi (default: Documents)
    4. (opsional) membuat folder uji C:\RDF-Sandbox untuk simulasi aman
    5. (opsional) menjalankan agent otomatis saat login (tugas Task Scheduler milik user ini)
  Tidak ada pengaturan Windows / Defender / firewall yang diubah.
#>
$ErrorActionPreference = "Stop"
Set-Location -LiteralPath $PSScriptRoot
$py = ".\.venv\Scripts\python.exe"

function Ask($question, $default) {
    $a = Read-Host "$question [$default]"
    if ([string]::IsNullOrWhiteSpace($a)) { return $default } else { return $a.Trim() }
}

Write-Host "== RDF Windows Agent: instalasi ==" -ForegroundColor Cyan

# 1. Python + venv
if (-not (Test-Path $py)) {
    $base = $null
    foreach ($cand in @(@("py", "-3.11"), @("py", "-3"), @("python"))) {
        try {
            $v = & $cand[0] $cand[1..9] -c "import sys; print('%d.%d' % sys.version_info[:2])" 2>$null
            if ($LASTEXITCODE -eq 0 -and [version]$v -ge [version]"3.10") { $base = $cand; break }
        } catch { }
    }
    if (-not $base) {
        Write-Host "Python 3.10+ belum terpasang. Pasang dari https://www.python.org/downloads/ (centang 'Add python.exe to PATH'), lalu jalankan skrip ini lagi." -ForegroundColor Yellow
        exit 1
    }
    Write-Host "Membuat .venv ..."
    & $base[0] $base[1..9] -m venv .venv
}
Write-Host "Memasang library (watchdog, requests) ..."
& $py -m pip install --disable-pip-version-check -q -r requirements-agent.txt
if ($LASTEXITCODE -ne 0) { throw "pip install gagal" }

# 2. Pairing
$status = & $py -m agent status | ConvertFrom-Json
if ($status.paired) {
    Write-Host "Agent sudah terpasang ke $($status.server) sebagai '$($status.device_name)'. Pairing dilewati."
} else {
    Write-Host ""
    Write-Host "Buka dashboard -> Perangkat Saya -> Tambah perangkat, lalu salin KODE AKTIVASI-nya."
    $server = Ask "Alamat dashboard" "https://P-BALAP:8443"
    $code = Read-Host "Kode aktivasi (contoh 7G7E-GEF9-E8XW)"
    $pairArgs = @("-m", "agent", "pair", "--server", $server, "--code", $code)
    if ((Test-Path ".\rdf-lan-ca.crt") -and $server -like "https://*") { $pairArgs += @("--ca-bundle", ".\rdf-lan-ca.crt") }
    & $py @pairArgs
    if ($LASTEXITCODE -ne 0) {
        Write-Host "Pairing gagal. Pastikan: satu Wi-Fi dengan laptop dashboard, dashboard HTTPS menyala, kode belum kedaluwarsa." -ForegroundColor Yellow
        exit 1
    }
}

# 3. Folder yang dilindungi
$docs = [Environment]::GetFolderPath("MyDocuments")
$folder = Ask "Folder yang dilindungi" $docs
& $py -m agent add-path $folder

# 4. Folder uji simulasi
if ((Ask "Buat folder uji simulasi C:\RDF-Sandbox? (y/n)" "y") -eq "y") {
    if (-not (Test-Path "C:\RDF-Sandbox\.rdf_sandbox")) {
        & $py -m simulator.ransomware_behavior_simulator --init "C:\RDF-Sandbox"
    }
    & $py -m agent add-path "C:\RDF-Sandbox"
}

# 5. Autostart
if ((Ask "Jalankan agent otomatis setiap login Windows? (y/n)" "y") -eq "y") {
    & $py -m agent autostart install
} else {
    Write-Host "Jalankan manual dengan: .\.venv\Scripts\python.exe -m agent run"
}

Write-Host ""
Write-Host "Selesai. Backup pertama dibuat di latar belakang (beberapa menit untuk folder besar)." -ForegroundColor Green
Write-Host "Cek status : .\.venv\Scripts\python.exe -m agent status"
Write-Host "Uji pop-up : .\.venv\Scripts\python.exe -m agent notify-test"
