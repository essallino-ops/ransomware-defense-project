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
    $ca = if (Test-Path ".\rdf-lan-ca.crt") { (Resolve-Path ".\rdf-lan-ca.crt").Path } else { "" }
    Write-Host ""
    Write-Host "Langkah A - alamat dashboard." -ForegroundColor Cyan
    Write-Host "  Cukup tekan ENTER untuk memakai alamat bawaan. Untuk menempel teks: KLIK KANAN (bukan Ctrl+V)."
    while ($true) {
        $server = (Read-Host "Alamat dashboard [https://P-BALAP:8443]") -replace '[\x00-\x1F]', ''
        $server = $server.Trim().TrimEnd('/')
        if (-not $server) { $server = "https://P-BALAP:8443" }
        if ($server -match '^[A-Za-z0-9]{4}-[A-Za-z0-9]{4}-[A-Za-z0-9]{4}$') {
            Write-Host "  Itu KODE AKTIVASI, bukan alamat. Alamat contohnya https://P-BALAP:8443 (atau tekan ENTER)." -ForegroundColor Yellow
            continue
        }
        if ($server -notmatch '^https?://') { $server = "https://$server" }
        if ($server -notmatch '^https://[A-Za-z0-9.\-]+(:\d+)?$') {
            Write-Host "  Alamat tidak valid. Contoh: https://P-BALAP:8443 atau https://192.168.1.9:8443" -ForegroundColor Yellow
            continue
        }
        if ($server -notmatch ':\d+$') { $server = "$server`:8443" }
        Write-Host "  Mengecek koneksi ke $server ..."
        $check = & $py -c "import sys, requests
try:
    ca = sys.argv[2] if len(sys.argv) > 2 else ''
    r = requests.get(sys.argv[1] + '/login', verify=ca or True, timeout=8)
    print('OK' if r.status_code == 200 else 'HTTP %s' % r.status_code)
except requests.exceptions.SSLError:
    print('SSL')
except Exception as e:
    print('NET ' + type(e).__name__)" $server $ca 2>$null
        if ($check -eq "OK") { Write-Host "  Terhubung." -ForegroundColor Green; break }
        if ($check -eq "SSL") {
            Write-Host "  Sertifikat tidak cocok. Pastikan file rdf-lan-ca.crt ada di folder ini dan berasal dari laptop dashboard." -ForegroundColor Yellow
        } else {
            Write-Host "  Tidak bisa menghubungi $server ($check)." -ForegroundColor Yellow
            Write-Host "  Cek: satu Wi-Fi dengan laptop dashboard, jendela 'RDF Dashboard HTTPS' menyala di sana."
            Write-Host "  Kalau nama komputer tidak dikenali, coba alamat IP-nya, misalnya https://192.168.1.9:8443"
        }
        if ((Ask "Coba lagi? (y/n)" "y") -ne "y") { exit 1 }
    }

    Write-Host ""
    Write-Host "Langkah B - kode aktivasi." -ForegroundColor Cyan
    Write-Host "  Di dashboard: Perangkat Saya -> Tambah perangkat (atau buka perangkat -> kode baru). Berlaku 30 menit."
    while ($true) {
        $code = ((Read-Host "Kode aktivasi (contoh 7G7E-GEF9-E8XW)") -replace '[\x00-\x1F\s]', '').ToUpper()
        if ($code -notmatch '^[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}$') {
            Write-Host "  Format kode salah. Harus 3 kelompok 4 huruf/angka, contoh 7G7E-GEF9-E8XW." -ForegroundColor Yellow
            continue
        }
        $pairArgs = @("-m", "agent", "pair", "--server", $server, "--code", $code)
        if ($ca) { $pairArgs += @("--ca-bundle", $ca) }
        & $py @pairArgs
        if ($LASTEXITCODE -eq 0) { break }
        if ((Ask "Coba dengan kode lain? (y/n)" "y") -ne "y") { exit 1 }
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
