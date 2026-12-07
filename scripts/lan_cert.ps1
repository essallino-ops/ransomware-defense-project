<#
  lan_cert.ps1 - HTTPS certificate for using the dashboard on the LOCAL network (testing).

  Creates (in instance\tls\, never committed to Git):
    rdf-lan-ca.crt   your own small certificate authority (copy THIS file to other devices)
    rdf-lan-ca.key   CA private key  - stays on this laptop, never share
    server.crt/.key  certificate for this laptop's LAN address(es)

  The CA is created once; the server certificate is re-issued every time you run
  the script (run it again when this laptop gets a different IP address).
  Uses the openssl.exe that comes with Git for Windows. Changes no Windows settings.

    powershell -ExecutionPolicy Bypass -File scripts\lan_cert.ps1
    powershell -ExecutionPolicy Bypass -File scripts\lan_cert.ps1 -IP 192.168.1.9
#>
param([string[]]$IP = @())

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$dir = Join-Path $root "instance\tls"
New-Item -ItemType Directory -Force $dir | Out-Null

$openssl = (Get-Command openssl -ErrorAction SilentlyContinue).Source
if (-not $openssl) {
    foreach ($c in "C:\Program Files\Git\usr\bin\openssl.exe", "C:\Program Files\Git\mingw64\bin\openssl.exe") {
        if (Test-Path $c) { $openssl = $c; break }
    }
}
if (-not $openssl) { throw "openssl.exe not found (install Git for Windows)." }

if (-not $IP) {
    $IP = @(Get-NetIPAddress -AddressFamily IPv4 | Where-Object {
        $_.PrefixOrigin -eq "Dhcp" -and $_.IPAddress -notlike "169.254*" } | Select-Object -ExpandProperty IPAddress)
}
if (-not $IP) { throw "No LAN IPv4 address found. Pass one with -IP 192.168.x.x" }
$hostName = $env:COMPUTERNAME

function Protect-Key($path) {
    # only the current user (plus SYSTEM/Administrators) may read private keys
    icacls $path /inheritance:r /grant:r "$($env:USERNAME):(R,W)" "SYSTEM:(F)" "Administrators:(F)" | Out-Null
}

$caKey = Join-Path $dir "rdf-lan-ca.key"
$caCrt = Join-Path $dir "rdf-lan-ca.crt"
if (-not (Test-Path $caCrt)) {
    & $openssl ecparam -name prime256v1 -genkey -noout -out $caKey
    Protect-Key $caKey
    & $openssl req -x509 -new -key $caKey -sha256 -days 1095 -out $caCrt `
        -subj "/CN=RDF Local Network CA ($hostName)" `
        -addext "basicConstraints=critical,CA:TRUE,pathlen:0" -addext "keyUsage=critical,keyCertSign,cRLSign"
    if ($LASTEXITCODE -ne 0) { throw "CA creation failed" }
    Write-Host "Created CA: $caCrt"
}

$san = @("DNS:$hostName", "DNS:$($hostName.ToLower()).local", "DNS:localhost", "IP:127.0.0.1") + ($IP | ForEach-Object { "IP:$_" })
$ext = Join-Path $dir "server.ext"
@"
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=$($san -join ',')
"@ | Set-Content -Encoding ascii $ext

$srvKey = Join-Path $dir "server.key"
$csr = Join-Path $dir "server.csr"
& $openssl ecparam -name prime256v1 -genkey -noout -out $srvKey
Protect-Key $srvKey
& $openssl req -new -key $srvKey -out $csr -subj "/CN=$hostName"
& $openssl x509 -req -in $csr -CA $caCrt -CAkey $caKey -CAcreateserial -sha256 -days 397 `
    -extfile $ext -out (Join-Path $dir "server.crt")
if ($LASTEXITCODE -ne 0) { throw "server certificate creation failed" }
Remove-Item $csr, $ext -ErrorAction SilentlyContinue

Write-Host "Server certificate for: $($san -join ', ')"
Write-Host "Copy this file to other devices (public, safe to share): $caCrt"
