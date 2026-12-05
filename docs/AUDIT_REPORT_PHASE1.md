# Laporan Audit Awal — Phase 1

**Proyek:** Ransomware Defense & Digital Forensics
**Tanggal audit:** 2026-12-05
**Sumber:** `ransomware-defense-project.zip` (SHA-256 `D8031842B110026AC133D45757218E9152FBECDBD75CA562B1A0BA0B260E3F72`)
**Metode:** membaca seluruh source code + menjalankan probe langsung terhadap salinan kode asli
(Flask test client). Setiap temuan berlabel **[TERVERIFIKASI]** sudah dibuktikan dengan uji nyata;
**[ANALISIS KODE]** berarti ditemukan dari membaca kode.

---

## 1. Isi ZIP

| Item | Keterangan |
|---|---|
| `app.py` (4,3 KB) | Flask app: pipeline WAF → log → rate limit → threat-intel, rute `/`, `/dashboard`, `/api/stats` |
| `modules/db.py` | SQLite: `request_log`, `honeytoken_events`, `fim_events`, `ip_enrichment` |
| `modules/waf.py` | Regex WAF (SQLi, XSS, traversal, command injection, sensitive file) + rate limiter in-memory |
| `modules/honeytoken.py` | 4 rute umpan (`/database_backup.sql`, `/admin_credentials.txt`, `/wp-config.php.bak`, `/.env.backup`) |
| `modules/threat_intel.py` | Enrichment IP via ipinfo.io + AbuseIPDB (opsional) |
| `modules/alerts.py` | Alert ke console + Telegram (opsional) |
| `modules/file_integrity_monitor.py` | Watchdog, deteksi perubahan massal & ekstensi mencurigakan |
| `simulator/ransomware_behavior_simulator.py` | Simulator aman (XOR reversibel, hanya `sandbox_target/`, ada `--restore`) |
| `templates/`, `static/` | Dashboard sederhana (server-rendered) |
| `data/security_events.db` | Database berisi log nyata: 24 request, 192 event FIM (IP `127.0.0.1`, `192.168.1.2`) |
| `.venv/` | Virtualenv Windows (Python 3.11) — tidak portabel, tidak seharusnya masuk ZIP |

Tidak ditemukan: `tests/`, git repository, file konfigurasi, migrasi database, autentikasi, PostgreSQL,
Windows Agent, manajemen perangkat, evidence/forensik, atau incident management.

## 2. Tools di laptop

| Tool | Status |
|---|---|
| Python 3.11.0 | Tersedia |
| PostgreSQL 18 (service `postgresql-x64-18`) | **Running**, menerima koneksi di `localhost:5432` |
| psql, pgAdmin 4 | Tersedia (bundel PostgreSQL 18) |
| Git, VS Code | Tersedia |
| DBeaver, SQLite CLI, Docker | Tidak ditemukan |
| Kredensial PostgreSQL | Belum ada (tidak ada `PGPASSWORD`/`pgpass.conf`/`DATABASE_URL`) — sesuai aturan, saya tidak meminta password lewat chat. Lihat Phase 3. |

## 3. Temuan Keamanan

### KRITIS

| # | Temuan | Bukti |
|---|---|---|
| S1 | **Dashboard & `/api/stats` tanpa autentikasi.** Siapa pun yang bisa membuka situs bisa melihat semua log: IP, User-Agent, query string, dan isi body request. | [TERVERIFIKASI] `GET /dashboard` → 200, `GET /api/stats` → 200 tanpa login |
| S2 | **Password/data pribadi tersimpan plaintext di log.** Body request (2000 karakter pertama) disimpan apa adanya, lalu ditampilkan di dashboard publik. | [TERVERIFIKASI] POST `password=secret123` → string `secret123` ada di `request_log` |
| S3 | **Header `X-Forwarded-For` dipercaya tanpa syarat.** Penyerang bisa memalsukan IP, memfitnah IP lain, dan melewati rate limit. | [TERVERIFIKASI] 30 request dengan XFF berganti → semua 200 (tidak ada 429). XFF `127.0.0.1` tercatat sebagai `127.0.0.1` |
| S4 | **Threat-intel dipicu oleh IP palsu, secara sinkron.** Setiap XFF unik memicu hingga 2 HTTP call keluar (timeout 5 dtk) di dalam request → DoS + menghabiskan kuota API. Nilai XFF tidak divalidasi sebagai IP lalu disisipkan ke URL (`ipinfo.io/{ip}/json`, `?ipAddress={ip}&...`) → parameter injection. | [ANALISIS KODE] `app.py` `security_pipeline`, `threat_intel.py` |

### TINGGI

| # | Temuan | Bukti |
|---|---|---|
| S5 | **Bypass WAF dengan double URL-encoding.** Decode hanya dilakukan sekali. | [TERVERIFIKASI] `?id=1%27%20OR...` → 403, versi `%2527...` → **200** |
| S6 | **Tidak ada batas ukuran request** (`MAX_CONTENT_LENGTH`). Body dibaca penuh ke memori untuk setiap request. | [ANALISIS KODE] |
| S7 | **Memory exhaustion:** `_request_times` (rate limiter) dan `_enriched_ips` tumbuh tanpa batas — terutama dengan XFF palsu (S3). | [ANALISIS KODE] |
| S8 | **Banjir alert:** setiap request di atas limit memanggil `send_alert` (dan Telegram, sinkron). | [TERVERIFIKASI] 10 alert "Rate limit exceeded" untuk 10 request yang ditolak |
| S9 | Tidak ada `SECRET_KEY`, CSRF, security headers (CSP, X-Frame-Options, dll), cookie flags. | [ANALISIS KODE] |
| S10 | `app.run(host="0.0.0.0")` memakai Flask development server dan membuka port ke seluruh jaringan LAN. | [ANALISIS KODE] |

### SEDANG / RENDAH

| # | Temuan |
|---|---|
| S11 | Pengecekan IP privat di `threat_intel` tidak lengkap (tidak mencakup `172.16.0.0/12`, link-local, IPv6 ULA). [ANALISIS KODE] |
| S12 | Honeytoken mengambil seluruh header XFF mentah sebagai IP (berbeda dengan `get_client_ip`). [ANALISIS KODE] |
| S13 | False positive WAF: teks biasa `hello -- world` diblokir sebagai SQLi. [TERVERIFIKASI] → 403 |
| S14 | Database berisi log nyata ikut terdistribusi di ZIP. [TERVERIFIKASI] |

Hal yang sudah **baik**: semua query SQL memakai parameter (tidak ada SQL injection di kode sendiri);
Jinja2 autoescape aktif untuk template `.html` (log berisi payload XSS tidak tereksekusi di dashboard);
simulator benar-benar terbatas ke `sandbox_target/` dan reversibel.

## 4. Bug Fungsional

| # | Bug | Bukti |
|---|---|---|
| B1 | **Honeytoken `/wp-config.php.bak` tidak pernah tercatat.** Rule WAF `sensitive_file_probe` memblokir path ini (403) *sebelum* view honeytoken berjalan. | [TERVERIFIKASI] request → 403, `honeytoken_hits` tetap 0 |
| B2 | **Status code di log salah.** Status dicatat (200) sebelum routing; respons 404/500 tetap tercatat 200. | [TERVERIFIKASI] `GET /nope` → 404, tercatat 200 |
| B3 | Rute honeytoken & `init_db()` hanya didaftarkan di `if __name__ == "__main__"` → jika dijalankan lewat WSGI (gunicorn/waitress), honeytoken **tidak aktif** dan tabel tidak dibuat. | [ANALISIS KODE] |
| B4 | FIM bukan *integrity* monitoring sungguhan: tidak ada baseline/SHA-256, hanya menghitung event. Satu penyimpanan file di Windows memicu 2–3 event `modified` → false positive. Teks alert "Directory: {path}" sebenarnya path file. | [ANALISIS KODE] + data: 24 `mass_change_alert` dari 192 event |
| B5 | FIM dan web app menulis ke SQLite yang sama tanpa WAL/timeout → potensi `database is locked`. | [ANALISIS KODE] |
| B6 | Dashboard melakukan N+1 query (1 koneksi DB per baris, hingga 100). | [ANALISIS KODE] |
| B7 | Simulator: `--run` dua kali tanpa `--restore` membuat dummy baru lalu menimpa file `.locked` lama → restore tidak lengkap (hanya data dummy). | [ANALISIS KODE] |
| B8 | Template tanpa `<meta viewport>` → tidak responsif di HP. README memakai `export` (bash), bukan PowerShell. | [ANALISIS KODE] |

## 5. Gap terhadap Target Platform

| Kebutuhan | Kondisi saat ini |
|---|---|
| Auth, invite-only, role, session, CSRF | Tidak ada |
| PostgreSQL + migrasi | Tidak ada (SQLite saja, tanpa migrasi) |
| Multi-user / multi-device / ownership | Tidak ada |
| API `/api/v1`, agent auth, ingestion idempotent | Tidak ada |
| Windows Agent + SQLite queue + offline sync | Tidak ada (FIM hanya skrip lokal) |
| Incident, evidence, SHA-256, chain of custody, audit log | Tidak ada |
| Automated tests | Tidak ada |
| Production WSGI, health check, config via env | Tidak ada |

## 6. Rencana Perbaikan

Fitur lama (WAF, honeytoken, threat intel, FIM, simulator, alert) **dipertahankan** dan dipindah ke
struktur baru; seluruh temuan di atas ditangani pada Phase 2 (hardening) dan phase berikutnya.
Detail tiap phase dicatat di `docs/PHASE_LOG.md`.
