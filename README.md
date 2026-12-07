# Ransomware Defense & Digital Forensics

Platform **defensif** untuk memantau perangkat Windows dan server website, mendeteksi
perilaku mirip ransomware, mengelola insiden, dan menyimpan bukti digital secara forensik.

> Platform ini hanya untuk pertahanan. Tidak ada kode ransomware, penyebaran, penghindaran
> antivirus, atau kemampuan menyerang perangkat lain. Simulator hanya bekerja pada folder
> sandbox berisi file dummy dan bisa dipulihkan (`--restore`).

## Komponen

| Komponen | Folder | Fungsi |
|---|---|---|
| Central API + Dashboard | `backend/` | Flask, `/api/v1`, Admin Dashboard & User Dashboard, undangan, RBAC, insiden, bukti |
| Windows Agent | `agent/` | FIM pada folder yang diizinkan, deteksi pola mencurigakan, antrean SQLite offline, upload HTTPS |
| Server Monitor | `server_monitor/` | WAF edukasi, rate limit, honeytoken, FIM web-root, threat intel (opsional) → kirim ke Central API |
| Kode bersama | `shared/` | Skema event, antrean SQLite, uploader (retry/backoff/ack), DPAPI |
| Simulator aman | `simulator/` | Meniru *pola* ransomware pada file dummy di sandbox, reversibel |
| Migrasi DB | `migrations/` | Alembic (PostgreSQL / SQLite dev) |
| Tes otomatis | `tests/` | 137 tes pytest |
| Dokumentasi | `docs/` | Audit, log fase, arsitektur, deployment |

## Persyaratan

- Windows 10/11, Python 3.11
- PostgreSQL (opsional untuk development; tanpa PostgreSQL dipakai SQLite `data/platform_dev.db`)

## Instalasi (PowerShell, di folder project)

```powershell
py -3.11 -m venv .venv
```
```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
```

## PostgreSQL development di Laragon (yang dipakai di laptop ini)

PostgreSQL 18.4 resmi (ZIP EnterpriseDB) dipasang di `C:\laragon\bin\postgresql\postgresql-18.4`,
data di `C:\laragon\data\postgresql`, **port 5434**, hanya menerima koneksi dari `localhost`.
Berjalan sebagai proses biasa (bukan Windows Service). Password superuser `postgres` dan akun demo
tersimpan di `data\DEV_CREDENTIALS.txt` (tidak masuk Git). `.env` sudah berisi `DATABASE_URL`
(`rdf_dev`) dan `TEST_DATABASE_URL` (`rdf_test`).

Setelah laptop dinyalakan ulang, jalankan server dulu:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\pg_laragon.ps1 start
```

Perintah lain: `status`, `stop`. Untuk melihat isi database bisa memakai pgAdmin 4 yang sudah
terpasang: host `localhost`, port `5434`, user `postgres`.

## Menyiapkan database PostgreSQL development (sekali saja, di server lain)

Jalankan sendiri — script akan meminta password user `postgres` secara tersembunyi
(password tidak pernah ditampilkan atau dikirim ke chat). Script membuat role `rdf_app`,
database `rdf_dev` dan `rdf_test`, lalu menulis `.env` (tidak masuk Git). Script **tidak pernah**
menghapus database apa pun.

```powershell
powershell -ExecutionPolicy Bypass -File scripts\setup_dev_db.ps1
```

Lalu jalankan migrasi:

```powershell
.\.venv\Scripts\flask.exe --app wsgi db upgrade
```

Tanpa `.env`, aplikasi memakai SQLite lokal untuk development (jalankan perintah migrasi yang sama).

## Admin pertama (setup awal aman)

Tidak ada registrasi Admin publik. Admin pertama dibuat lewat CLI (password diketik tersembunyi);
perintah ini menolak jika Admin sudah ada.

```powershell
.\.venv\Scripts\flask.exe --app wsgi create-admin
```

Data demo (khusus development; password acak ditulis ke `data/DEV_CREDENTIALS.txt`, tidak masuk Git):

```powershell
.\.venv\Scripts\flask.exe --app wsgi seed-demo
```

## Menjalankan dashboard

Development (http://127.0.0.1:5000):

```powershell
.\.venv\Scripts\python.exe app.py
```

Server produksi lokal (waitress, http://127.0.0.1:8000):

```powershell
.\.venv\Scripts\python.exe serve.py
```

Health check: `/healthz` (proses hidup) dan `/readyz` (database siap).

### Dari perangkat lain di jaringan rumah

`serve_lan.py` menyajikan dashboard lewat HTTPS di Wi-Fi rumah (`https://<IP-laptop>:8443`).
Langkah lengkap (sertifikat, firewall, memasang agent di komputer lain): [docs/LAN_ACCESS.md](docs/LAN_ACCESS.md).

## Masuk dengan Google (opsional)

Tetap **invite-only**: Google hanya membuktikan pemilik email. Login Google hanya diterima untuk
pengguna yang sudah ada (login pertama menautkan akun Google-nya), dan dari tautan undangan hanya
akun Google dengan email yang sama persis dengan email undangan. Fitur mati (tombol tidak tampil)
sampai Client ID & Secret diisi.

1. Google Cloud Console → *APIs & Services* → *OAuth consent screen*: tipe **External**, status
   *Testing*, tambahkan email Anda sebagai *Test user*.
2. *Credentials* → *Create credentials* → *OAuth client ID* → **Web application**.
   *Authorized redirect URIs*: `http://localhost:5001/auth/google/callback`
3. Simpan ke `.env` (Secret diketik tersembunyi, tidak pernah tampil):

```powershell
powershell -ExecutionPolicy Bypass -File scripts\set_google_oauth.ps1
```

4. Restart dashboard. Buka dashboard lewat `http://localhost:5001` (bukan `127.0.0.1`) agar
   redirect URI cocok.

Keamanan: alur Authorization Code + PKCE (S256), `state` & `nonce` acak, kedaluwarsa 10 menit,
validasi `iss`/`aud`/`exp`/`nonce`/`email_verified`; tiap login/penautan/penolakan masuk audit log.

## Alur pengguna

1. Admin → **Undangan** → masukkan email + pilih role → salin tautan undangan (token sekali pakai,
   kedaluwarsa, disimpan sebagai hash). Email belum dikirim otomatis; tautan dibagikan manual.
2. Pengguna membuka tautan → mengisi nama & password → masuk ke **Dashboard Saya**.
3. Pengguna → **Perangkat Saya** → *Tambah perangkat* → dapat **kode aktivasi sekali pakai**.
4. Di perangkat Windows, pasang agent (lihat di bawah). Satu pengguna boleh punya banyak perangkat;
   tiap perangkat punya credential unik yang bisa dicabut (revoke).

## Windows Agent

Data agent disimpan di `.\agent_data` (atau variabel `RDF_AGENT_DATA`). Credential dienkripsi DPAPI.

```powershell
.\.venv\Scripts\python.exe -m agent pair --server https://dashboard.anda --code XXXX-XXXX-XXXX
```
```powershell
.\.venv\Scripts\python.exe -m agent add-path "C:\Users\NAMA\Documents\Proyek"
```
```powershell
.\.venv\Scripts\python.exe -m agent run
```

Perintah lain: `status`, `sync` (kirim antrean sekarang), `remove-path`, `stop`, `uninstall --yes`
(menghapus hanya data agent, bukan folder yang dipantau; file umpan `~rdf_canary_*.txt` di folder
yang dipantau boleh dihapus manual). Hentikan agent dulu dengan `stop` sebelum `uninstall`, lalu
cabut (revoke) perangkat di dashboard. Folder sistem (root drive, Windows,
Program Files, ProgramData, root folder home/AppData) ditolak. HTTP hanya diizinkan ke `localhost`.

### Menjalankan agent otomatis saat Windows login

```powershell
.\.venv\Scripts\python.exe -m agent autostart install
```

Membuat satu tugas **Task Scheduler milik user Anda** (tanpa hak Administrator, bukan Windows Service)
yang menjalankan agent tanpa jendela 30 detik setelah login, me-restart-nya bila crash, dan tidak
pernah menjalankan dua agent sekaligus. Log: `agent_data\agent.log` (diputar pada 5 MB).

```powershell
.\.venv\Scripts\python.exe -m agent autostart status
```
```powershell
.\.venv\Scripts\python.exe -m agent autostart remove
```

`uninstall --yes` juga menghapus tugas autostart. Agent membaca file dalam mode berbagi
(`FILE_SHARE_DELETE`), sehingga tidak pernah menghalangi aplikasi Anda mengganti nama/menghapus file.

### Perlindungan tambahan (Phase 17)

Semua aktif otomatis saat agent berjalan; bisa dimatikan di `agent_data\agent_config.json`
(`backup_enabled`, `notify_enabled`, `suspect_detection`, `defender_enabled`).

**1. Backup berversi + pemulihan.** Setiap versi *baik* file di folder yang dipantau disalin ke
`agent_data\backups` (deduplikasi SHA-256; batas 50 MB/file, kuota 2 GB, 10 versi/file, 30 hari).
Versi yang tampak terenkripsi, berekstensi ransomware, atau catatan tebusan **tidak** di-backup.

```powershell
.\.venv\Scripts\python.exe -m agent backup-status
```
```powershell
.\.venv\Scripts\python.exe -m agent restore "C:\Users\NAMA\Documents\Proyek"
```

`restore` menyalin versi terakhir **sebelum peringatan ransomware terakhir** ke folder BARU
(`agent_data\restored\<waktu>\...`), tidak pernah menimpa/menghapus file asli. Pilihan:
`--before "2026-12-06 14:00"` (waktu lokal) dan `--to D:\Pulih`.
Batasan: backup ada di disk yang sama. Tetap simpan backup offline/cloud.

**2. Notifikasi pop-up Windows** saat deteksi kritis (maks. 1 per menit; sisanya dirangkum).

```powershell
.\.venv\Scripts\python.exe -m agent notify-test
```

**3. Identifikasi program pelaku** (hanya membaca, tidak pernah menghentikan proses). Saat deteksi
kritis, agent mengirim event `suspect_process` berisi program yang membuka file terdampak
(Restart Manager), menulis data terbanyak, baru dijalankan, atau berjalan dari Temp/Downloads,
lengkap dengan path, SHA-256, waktu mulai, dan command line. Ini **indikator teknis tentang program,
bukan identitas orang**; program yang sah (browser, database) bisa ikut muncul di daftar.

**4. Microsoft Defender (hanya membaca).** Tiap 10 menit agent membaca status Defender dan riwayat
deteksi (tanpa hak Administrator). Deteksi baru → event `defender_threat_detected`; real-time
protection mati → `defender_protection_off`; status tampil di halaman perangkat. Agent **tidak pernah
mengubah pengaturan Defender**. Rekomendasi: aktifkan *Controlled Folder Access* sendiri lewat
Windows Security (keputusan Anda; bisa memblokir aplikasi yang sah).

```powershell
.\.venv\Scripts\python.exe -m agent defender-status
```

Saat offline, event disimpan di antrean SQLite lokal dan dikirim ulang (backoff eksponensial).
Event dihapus dari antrean **hanya setelah** server mengakui (ack); server menolak duplikat.

## Server Monitor

```powershell
.\.venv\Scripts\python.exe -m server_monitor pair --server https://dashboard.anda --code XXXX-XXXX-XXXX
```
```powershell
.\.venv\Scripts\python.exe -m server_monitor run
```

Website demo berjalan di http://127.0.0.1:8080 dengan WAF, rate limit, honeytoken, dan log.
**WAF ini edukatif** — bukan pengganti WAF produksi (mis. ModSecurity/Cloudflare).
**IP address hanyalah indikator teknis, bukan bukti identitas pelaku.**

## Simulator aman

```powershell
.\.venv\Scripts\python.exe simulator\ransomware_behavior_simulator.py --init C:\path\folder_kosong
```
```powershell
.\.venv\Scripts\python.exe simulator\ransomware_behavior_simulator.py --run --sandbox C:\path\folder_kosong
```
```powershell
.\.venv\Scripts\python.exe simulator\ransomware_behavior_simulator.py --restore --sandbox C:\path\folder_kosong
```

Hanya folder dengan file penanda `.rdf_sandbox` yang diterima, dan hanya file `dummy_document_N.txt`.

## Tes

```powershell
.\.venv\Scripts\python.exe -m pytest
```

Hasil terakhir (5 Des 2026, terhadap PostgreSQL 18.4 `rdf_test`): **137 passed, 0 skipped**.
Tes memakai `TEST_DATABASE_URL` dari `.env`; nama database wajib berakhiran `_test` karena tes
membuat & menghapus tabel di database tes tersebut saja (`rdf_dev` tidak disentuh).
Tanpa `.env`, tes berjalan di SQLite memori (136 passed, 1 skipped).

## Backup

```powershell
powershell -ExecutionPolicy Bypass -File scripts\backup_db.ps1
```

Menghasilkan `backups\*.dump` + file SHA-256. Folder bukti (`EVIDENCE_STORAGE_DIR`) juga harus di-backup.

## Dokumentasi lain

- [docs/AUDIT_REPORT_PHASE1.md](docs/AUDIT_REPORT_PHASE1.md) — audit project asli
- [docs/PHASE_LOG.md](docs/PHASE_LOG.md) — log pengerjaan per fase, hasil tes, keterbatasan
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — arsitektur & keamanan
- [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) — persiapan cloud

## Etika & batasan

- Jangan memasang agent/monitor di perangkat atau server orang lain tanpa izin.
- Informasi jaringan (IP, ASN, negara) bukan bukti identitas; atribusi butuh proses hukum.
- Bukti digital disimpan di direktori privat (tidak pernah dilayani sebagai file statis) dan
  setiap akses dicatat (chain of custody).
