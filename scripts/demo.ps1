<#
.SYNOPSIS
  Helper for the live presentation demo (see docs/DEMO_SCRIPT.md).

  siapkan   - start PostgreSQL, the dashboard (5001) and the agent, reset the demo sandbox,
              copy the demo admin password to the clipboard and open the dashboard
  serang    - run the SAFE simulator on the demo sandbox (15 dummy files, reversible)
  pulihkan  - undo the simulation (dummy files back to normal, ransom note removed)
  status    - show what is running

  The simulator only touches dummy_document_<n>.txt inside a folder marked .rdf_sandbox.
  Nothing here changes Windows, Defender or firewall settings.
.EXAMPLE
  powershell -ExecutionPolicy Bypass -File scripts\demo.ps1 siapkan
#>
param(
  [ValidateSet("siapkan", "serang", "pulihkan", "status")] [string]$Langkah = "status",
  [switch]$Lan   # with 'siapkan': also start the HTTPS dashboard for other devices (port 8443)
)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location -LiteralPath $root
$py = Join-Path $root ".venv\Scripts\python.exe"
$sandbox = Join-Path $root "agent_sandbox"
$dashboard = "http://localhost:5001"

function Say($text, $color = "Gray") { Write-Host $text -ForegroundColor $color }
function Test-Url($url) {
  try { (Invoke-WebRequest -Uri $url -UseBasicParsing -TimeoutSec 3).StatusCode -eq 200 } catch { $false }
}
function Test-Port($port) {   # the LAN dashboard uses our own CA, so check the port instead of HTTPS
  $c = New-Object System.Net.Sockets.TcpClient
  try { $c.ConnectAsync("127.0.0.1", $port).Wait(1500) -and $c.Connected } catch { $false } finally { $c.Close() }
}
function Test-Postgres {
  $ErrorActionPreference = "Continue"   # pg_ctl writes to stderr when stopped; PS 5.1 would throw
  &"C:\laragon\bin\postgresql\postgresql-18.4\bin\pg_ctl.exe" -D "C:\laragon\data\postgresql" status *> $null
  return ($LASTEXITCODE -eq 0)
}
function Get-AgentTask { Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object TaskName -like "RDF Windows Agent*" | Select-Object -First 1 }
function Get-SandboxState {
  if (-not (Test-Path (Join-Path $sandbox ".rdf_sandbox"))) { return "belum dibuat" }
  $locked = @(Get-ChildItem $sandbox -Filter "*.locked" -ErrorAction SilentlyContinue).Count
  if ($locked -gt 0) { return "TERSERANG ($locked file .locked)" } else { return "normal" }
}
function Show-Status {
  $task = Get-AgentTask
  Say ""
  Say "PostgreSQL         : $(if (Test-Postgres) { 'menyala' } else { 'MATI' })"
  Say "Dashboard 5001     : $(if (Test-Url "$dashboard/readyz") { 'menyala' } else { 'MATI' })"
  Say "Dashboard LAN 8443 : $(if (Test-Port 8443) { 'menyala' } else { 'mati (opsional)' })"
  Say "Agent              : $(if ($task) { $task.State } else { 'tugas autostart tidak ditemukan' })"
  Say "Sandbox demo       : $(Get-SandboxState)"
  Say ""
}

switch ($Langkah) {
  "status" { Show-Status }

  "siapkan" {
    Say "== Menyiapkan demo ==" Cyan
    if (-not (Test-Postgres)) {
      Say "Menyalakan PostgreSQL ..."
      & powershell -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot "pg_laragon.ps1") start | Out-Null
    }
    if (-not (Test-Url "$dashboard/readyz")) {
      Say "Menyalakan dashboard di $dashboard (jendela baru, jangan ditutup) ..."
      $cmd = "`$host.UI.RawUI.WindowTitle = 'RDF Dashboard 5001'; `$env:PORT = '5001'; .\.venv\Scripts\python.exe serve.py"
      Start-Process powershell.exe -WorkingDirectory $root -ArgumentList "-NoExit", "-Command", $cmd
      foreach ($i in 1..20) { if (Test-Url "$dashboard/readyz") { break }; Start-Sleep -Seconds 1 }
    }
    if ($Lan -and -not (Test-Port 8443)) {
      Say "Menyalakan dashboard HTTPS untuk perangkat lain (port 8443) ..."
      $cmd = "`$host.UI.RawUI.WindowTitle = 'RDF Dashboard HTTPS (jaringan rumah)'; .\.venv\Scripts\python.exe serve_lan.py"
      Start-Process powershell.exe -WorkingDirectory $root -ArgumentList "-NoExit", "-Command", $cmd
    }
    $task = Get-AgentTask
    if ($task -and $task.State -ne "Running") { Say "Menyalakan agent ..."; Start-ScheduledTask -TaskName $task.TaskName }
    if (-not (Test-Path (Join-Path $sandbox ".rdf_sandbox"))) {
      & $py -m simulator.ransomware_behavior_simulator --init $sandbox | Out-Null
    } elseif ((Get-SandboxState) -ne "normal") {
      Say "Sandbox masih dalam keadaan terserang dari demo sebelumnya, dipulihkan dulu ..."
      & $py -m simulator.ransomware_behavior_simulator --restore --sandbox $sandbox | Out-Null
    }
    # demo admin password -> clipboard (never printed)
    $credFile = Join-Path $root "data\DEV_CREDENTIALS.txt"
    if (Test-Path $credFile) {
      $lines = Get-Content $credFile
      $start = ($lines | Select-String -SimpleMatch "PostgreSQL rdf_dev" | Select-Object -First 1).LineNumber
      if ($start) {
        $row = $lines[$start..($lines.Count - 1)] | Where-Object { $_ -like "admin@example.test*" } | Select-Object -First 1
        if ($row) { Set-Clipboard -Value (($row -split "`t")[-1].Trim()); Say "Password admin@example.test disalin ke clipboard (tempel dengan Ctrl+V)." Green }
      }
    }
    Show-Status
    if (Test-Url "$dashboard/readyz") { Start-Process "$dashboard/login" }
    Say "Agent butuh +/- 1 menit setelah menyala sebelum siap mendeteksi. Lalu jalankan:" Yellow
    Say "  powershell -ExecutionPolicy Bypass -File scripts\demo.ps1 serang" Yellow
  }

  "serang" {
    if ((Get-SandboxState) -ne "normal") { Say "Sandbox belum normal. Jalankan dulu: scripts\demo.ps1 pulihkan" Yellow; exit 1 }
    Say "== SIMULASI AMAN: meniru pola ransomware pada 15 file dummy di agent_sandbox ==" Red
    & $py -m simulator.ransomware_behavior_simulator --run --sandbox $sandbox
    Say ""
    Say "Tunggu 5-15 detik: pop-up Windows muncul, lalu buka Dashboard -> Insiden." Yellow
  }

  "pulihkan" {
    Say "== Memulihkan file dummy ==" Green
    & $py -m simulator.ransomware_behavior_simulator --restore --sandbox $sandbox
    Say "Sandbox: $(Get-SandboxState)"
  }
}
