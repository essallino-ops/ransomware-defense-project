# Sistem Deteksi & Pelacakan Serangan Ransomware (Tugas Keamanan Jaringan)

Proyek ini adalah sistem pertahanan web yang **nyata dan berfungsi**, dirancang untuk:
1. Mencegah/menghambat serangan umum ke web (WAF ringan + rate limiting)
2. Mendeteksi aktivitas mirip ransomware di sistem file (file integrity monitor + honeytoken)
3. Mencatat dan memperkaya informasi jaringan sumber penyerang (IP, ASN, ISP, negara, skor reputasi)
4. Menampilkan semuanya secara real-time di dashboard

## Yang PENTING untuk dipahami (batasan & etika)

- Sistem ini mengidentifikasi **jejak jaringan** (IP address, ASN/ISP, fingerprint perilaku), **bukan identitas pribadi** penyerang. IP bisa berasal dari VPN/Tor/proxy, dan mengungkap identitas asli di baliknya memerlukan proses hukum (subpoena ke ISP) - ini bukan sesuatu yang bisa dilakukan sistem teknis sendirian.
- Pengujian sistem ini **tidak** menggunakan ransomware fungsional asli. Folder `simulator/` hanya memanipulasi file dummy yang dibuatnya sendiri, dengan "enkripsi" XOR yang reversibel dan ada mode `--restore`. Ini meniru *pola perilaku* (mass file change, perubahan ekstensi, ransom note) tanpa risiko kehilangan data.
- Jangan deploy ini ke jaringan/server orang lain tanpa izin, dan jangan arahkan ke sistem produksi nyata tanpa review keamanan tambahan - ini proyek edukasi.

## Struktur Proyek

```
app.py                              # Flask app utama (routing, pipeline keamanan)
modules/
  db.py                             # Penyimpanan SQLite untuk semua log/event
  waf.py                            # Deteksi pola serangan (SQLi, XSS, path traversal, dll) + rate limit
  honeytoken.py                     # Rute file umpan (canary files)
  threat_intel.py                   # Enrichment IP via ipinfo.io & AbuseIPDB
  alerts.py                         # Pengiriman alert (console + opsional Telegram)
  file_integrity_monitor.py         # Watcher pola mirip ransomware (mass file change)
simulator/
  ransomware_behavior_simulator.py  # Simulator AMAN untuk testing (--run / --restore)
templates/, static/                 # Dashboard web
```

## Cara Menjalankan

### 1. Install dependencies
```bash
pip install -r requirements.txt
```

### 2. (Opsional) Konfigurasi threat intel & alert
```bash
export ABUSEIPDB_API_KEY="your_key_here"      # daftar gratis di abuseipdb.com
export TELEGRAM_BOT_TOKEN="your_bot_token"    # opsional, untuk alert ke HP
export TELEGRAM_CHAT_ID="your_chat_id"
```
Tanpa ini, sistem tetap jalan penuh - hanya skor abuse & alert Telegram yang di-skip.

### 3. Jalankan server web
```bash
python app.py
```
Buka `http://localhost:5000` (situs) dan `http://localhost:5000/dashboard` (dashboard keamanan).

### 4. Jalankan file integrity monitor (terminal terpisah)
```bash
python modules/file_integrity_monitor.py
```
Ini akan memantau folder `simulator/sandbox_target/`.

### 5. Uji dengan simulator (terminal lain lagi)
```bash
cd simulator
python ransomware_behavior_simulator.py --run       # jalankan simulasi
# cek dashboard - seharusnya muncul alert "mass_change_alert"
python ransomware_behavior_simulator.py --restore    # kembalikan semua file
```

### 6. Uji WAF & honeytoken
```bash
# contoh request mencurigakan (WAF harus blok, status 403)
curl "http://localhost:5000/?id=1' OR '1'='1"

# akses honeytoken (harus langsung tercatat + alert)
curl http://localhost:5000/database_backup.sql
```

## Metodologi Pengujian untuk Laporan

| Pengujian | Tool | Metrik yang diukur |
|---|---|---|
| Deteksi pola ransomware (file) | `ransomware_behavior_simulator.py` | Waktu deteksi, jumlah event tercatat |
| Deteksi serangan web | `curl`/OWASP ZAP dengan payload SQLi/XSS | Detection rate, false positive rate |
| Honeytoken | akses manual/otomatis ke rute umpan | Apakah 100% akses tercatat + ter-alert |
| Enrichment IP | request dari IP publik berbeda | Kelengkapan data ASN/ISP/negara/abuse score |

Jalankan setiap skenario beberapa kali, catat hasilnya di tabel, dan bandingkan kondisi
"sistem aktif" vs "sistem nonaktif" sebagai bukti efektivitas (before-after).

## Keterbatasan (tulis ini di bagian laporan)

- IP address dapat dipalsukan (spoofing) atau disembunyikan lewat VPN/Tor - sistem mencatat apa yang terlihat di layer jaringan, bukan identitas sesungguhnya.
- WAF berbasis signature/pattern sederhana ini bisa dilewati oleh payload yang di-obfuscate; produksi nyata sebaiknya pakai ModSecurity + OWASP CRS atau WAF komersial.
- Rate limiter in-memory ini reset kalau aplikasi di-restart dan tidak terdistribusi antar banyak server - untuk produksi gunakan Redis-based rate limiting.
