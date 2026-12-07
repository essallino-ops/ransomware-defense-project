# Log Pengerjaan per Fase

Tanggal kerja: 5 Desember 2026. Repo Git lokal: baseline project asli di branch `main` (commit `ee78d41`),
pengembangan di branch `platform-upgrade`. ZIP asli tidak diubah; salinan backup + SHA-256
(`D8031842…0B260E3F72`) disimpan terpisah sebelum ekstraksi.

Semua angka tes di bawah adalah hasil **nyata** dari `pytest` yang dijalankan.

---

## Phase 0 — Audit project asli

- **Tujuan:** memahami kode asli dan menemukan masalah sebelum mengubah apa pun.
- **Pemeriksaan file:** seluruh `app.py`, `modules/*`, `templates/`, `static/`, `simulator/`, requirements.
- **Backup:** ZIP asli disalin + hash SHA-256; ekstraksi ke folder kerja terpisah; commit baseline `main`.
- **Pengujian:** probe manual memakai Flask test client (bukan asumsi).
- **Temuan (terverifikasi):** dashboard publik tanpa login, password tercatat plaintext di log,
  `X-Forwarded-For` dipercaya begitu saja (bypass rate limit), bypass WAF dengan double-encoding,
  honeytoken `/wp-config.php.bak` terblokir WAF sebelum tercatat, 404 tercatat sebagai 200,
  banjir alert, false positive WAF ("hello -- world"), simulator merusak data jika dijalankan dua kali.
  Detail: [AUDIT_REPORT_PHASE1.md](AUDIT_REPORT_PHASE1.md).
- **Database:** pgAdmin/PostgreSQL 18 terpasang, tetapi tidak ada database project dan kredensial
  tidak diminta lewat chat; project asli hanya memakai SQLite `data/security_events.db` (dibiarkan utuh).

## Phase 1–2 — Fondasi bersama & hardening Server Monitor (commit `5cd37f5`)

- **Tujuan:** memperbaiki temuan audit pada fitur lama tanpa membuangnya; menyiapkan kode bersama.
- **Perubahan kode:** paket `shared/` (skema event, antrean SQLite, uploader); paket
  `server_monitor/` (urutan pipeline honeytoken → rate limit → WAF, status code asli di log,
  redaksi data sensitif, ProxyFix hanya bila proxy dipercaya, decode berulang di WAF, cooldown alert,
  threat intel hanya IP publik & nonaktif default).
- **File diubah:** `shared/*`, `server_monitor/*`, `tests/test_server_monitor.py`, `pytest.ini`, `docs/`.
- **Pengujian:** 19 tes server monitor — lulus.
- **Perbaikan selama uji:** tidak ada kegagalan tersisa.
- **Cara menjalankan:** `python -m server_monitor run`.
- **Keterbatasan:** WAF berbasis pola (edukatif); rate limit di memori proses.

## Phase 3–7 — Central API, database, autentikasi, dashboard (commit `3434207`)

- **Tujuan:** platform terpusat dengan Admin/User Dashboard, undangan, RBAC, insiden, bukti.
- **Perubahan kode:** `backend/` (app factory, model 10 tabel UUID, migrasi Alembic, `/api/v1`,
  halaman web, CLI `create-admin`/`seed-demo`), `wsgi.py`, `serve.py`, `app.py` baru (dev).
  File lama `app.py`, `modules/`, `templates/`, `static/` dihapus dari Git setelah fiturnya dipindah
  (tetap ada di riwayat Git dan backup ZIP).
- **Backup:** commit terpisah per fase.
- **Pengujian:** tes autentikasi & undangan (21), perangkat/event/insiden & isolasi data (31), bukti (7).
- **Perbaikan selama uji:** kebijakan password terlalu ketat untuk local-part email pendek;
  macro Jinja tanpa `with context`; atribut `style=` melanggar CSP → kelas CSS.
- **Cara menjalankan:** `flask --app wsgi db upgrade`, `flask --app wsgi create-admin`, `python app.py`.
- **Keterbatasan:** email undangan tidak dikirim otomatis (tautan dibagikan manual).

## Phase 8–11 — Windows Agent, offline sync, simulator (commit `d099747`)

- **Tujuan:** agent yang memantau folder yang diizinkan dan tetap andal saat offline.
- **Perubahan kode:** `agent/` (validasi path, FIM + baseline hash, deteksi ekstensi mencurigakan,
  ransom note, canary, entropi tinggi, perubahan massal, outbox bukti, CLI pair/run/status/sync/stop/uninstall),
  `shared/secretstore.py` (DPAPI), `shared/agent_config.py`; simulator dengan penanda sandbox,
  enkripsi XOR reversibel, tolak run kedua, `--restore`.
- **Pengujian:** 23 tes agent & offline sync, termasuk end-to-end watchdog + simulator → API.
- **Perbaikan selama uji:** debounce 1 detik membuang perubahan sah (dihapus); folder Temp di bawah
  AppData sempat ditolak (aturan dipersempit ke root AppData); urutan tuple multipart di transport tes;
  format timestamp antrean diseragamkan; satu tes sempat menunggu 300 detik (dihentikan & diperbaiki).
- **Cara menjalankan:** lihat README bagian Windows Agent.
- **Keterbatasan:** belum ada installer Windows Service (agent dijalankan dari terminal / Task Scheduler);
  deteksi bersifat heuristik.

## Phase 12–13 — PostgreSQL, migrasi, persiapan deployment (commit `74e4d54`)

- **Tujuan:** siap PostgreSQL & cloud tanpa menyentuh data yang ada.
- **Perubahan kode:** `scripts/setup_dev_db.ps1` (non-destruktif, tidak pernah DROP, menulis `.env`),
  `scripts/backup_db.ps1`, `tests/test_migrations.py`, pengaman di `conftest.py` (database PostgreSQL
  tes wajib berakhiran `_test`), requirements dipin, `Dockerfile`, `deploy/gunicorn.conf.py`, `.env.example`.
  Perbaikan UI: tombol Menu muncul di desktop; halaman undangan kosong bila pengguna sedang login.
- **Pengujian:** migrasi SQLite upgrade/downgrade lulus; tes PostgreSQL **belum dijalankan**
  (butuh `TEST_DATABASE_URL`, lihat bawah).
- **Cara menjalankan:** README bagian PostgreSQL.
- **Keterbatasan:** lihat bagian akhir.

## Phase 14 — PostgreSQL nyata di Laragon (5 Des 2026)

- **Tujuan:** menjalankan migrasi dan seluruh tes terhadap PostgreSQL sungguhan.
- **Kendala:** password superuser PostgreSQL 18 (port 5432) dan 19 (port 5433) yang sudah ada tidak
  diketahui (3× ditolak). Atas persetujuan pemilik, dipasang server terpisah di Laragon.
- **Langkah:** unduh ZIP resmi `postgresql-18.4-1-windows-x64-binaries.zip` dari get.enterprisedb.com
  (337.444.127 byte, SHA-256 `7EFFE34C…F140787858`); salin `bin/lib/share/include` ke
  `C:\laragon\bin\postgresql\postgresql-18.4`; `initdb` (scram-sha-256, UTF8) ke
  `C:\laragon\data\postgresql`; port 5434, `listen_addresses = 'localhost'`. Password superuser acak,
  hanya tersimpan di `data/DEV_CREDENTIALS.txt`. Server PostgreSQL 18/19 yang lama **tidak disentuh**.
- **Setup project:** `scripts/setup_dev_db.ps1 -Port 5434` → role `rdf_app`, database `rdf_dev`, `rdf_test`, `.env`.
- **Migrasi:** `flask db upgrade` ke `rdf_dev` → 10 tabel + `alembic_version` terbentuk. Data demo di-seed.
- **File baru:** `scripts/pg_laragon.ps1` (start/stop/status), diuji stop → start berhasil.
- **Hasil tes:** `103 passed in 48.64s` (0 skipped) terhadap `rdf_test`.
- **Keterbatasan:** server ini bukan Windows Service — harus dijalankan `pg_laragon.ps1 start` setelah restart.

## Phase 15 — Verifikasi browser di PostgreSQL, perbaikan bug, autostart agent (5 Des 2026)

- **Tujuan:** mengulang uji ujung-ke-ujung memakai PostgreSQL dan membuat agent jalan otomatis.
- **Uji admin (skrip HTTP, password dibaca dari file tanpa ditampilkan):** login Admin 200, daftar
  user/perangkat/audit log terbuka, undangan dibuat 201, password salah 401.
- **Uji browser:** aktivasi undangan User D → "Dashboard Saya" kosong; perangkat & event User A → 404;
  halaman/API admin → 403; tautan undangan yang sudah dipakai → "Undangan ini sudah dipakai."
- **Bug 1 ditemukan & diperbaiki — zona waktu:** di PostgreSQL (server berzona Asia/Jakarta) waktu
  kedaluwarsa kode aktivasi tampil "23:29 UTC" padahal seharusnya 16:29 UTC. Perbaikan: koneksi
  PostgreSQL dipaksa `timezone=UTC`, filter template `utc`, dan API menormalkan ke UTC.
  Tes regresi: `tests/test_timezones.py`.
- **Bug 2 ditemukan & diperbaiki — agent mengunci file pengguna:** saat agent membaca/meng-hash file,
  program lain gagal menghapus/mengganti nama file itu (`WinError 32`), sehingga simulator berhenti di
  tengah jalan. Ini juga akan mengganggu aplikasi pengguna sungguhan. Perbaikan: agent membuka file
  dengan berbagi baca/tulis/hapus (`CreateFileW` + `FILE_SHARE_DELETE`), termasuk saat menyalin bukti;
  simulator mencoba ulang sebentar bila file sedang dipakai. Tes regresi: `tests/test_agent_file_sharing.py`
  (dibuktikan juga bahwa `open()` biasa memang memblokir).
- **Fitur baru — autostart:** `python -m agent autostart install|status|remove` (`agent/autostart.py`):
  tugas Task Scheduler per-user, LeastPrivilege, tanpa admin, jeda 30 detik setelah login, restart
  bila crash, tidak pernah dua instans (`IgnoreNew` + kunci file `agent.lock`), log ke
  `agent_data/agent.log` (rotasi 5 MB). `uninstall --yes` ikut menghapus tugasnya. Tes: `tests/test_agent_autostart.py`.
- **Dipasang di laptop ini:** tugas `RDF Windows Agent 9129ee0c` aktif (Status Running, user faizal),
  memantau folder `agent_sandbox`. Agent kedua yang dijalankan manual ditolak.
- **Uji ujung-ke-ujung dengan agent dari autostart:** simulator selesai tanpa error, antrean terkirim
  habis, insiden critical terbuka, ransom note tersimpan sebagai bukti; tombol "Verifikasi SHA-256" →
  "Integritas cocok", chain of custody mencatat collected/viewed/verified. Sandbox dipulihkan.
- **Hasil tes:** PostgreSQL 116 passed; SQLite 115 passed, 1 skipped.

## Phase 16 — Masuk dengan Google (6 Des 2026)

- **Tujuan:** pengguna bisa login memakai akun Google yang ada di browser, tanpa melanggar invite-only.
- **Perubahan kode:** `backend/google_auth.py` (OIDC Authorization Code + PKCE S256, `state`/`nonce`,
  batas 10 menit, validasi `iss`/`aud`/`exp`/`iat`/`nonce`/`email_verified`), `services.accept_invitation_google`,
  kolom `users.google_sub` (unik) + migrasi additive `b7c2e91f4a10` (tanpa menghapus apa pun),
  tombol di halaman login & undangan, `scripts/set_google_oauth.ps1` (Secret diketik tersembunyi ke `.env`).
  Sekalian: `_safe_next` kini juga menolak `/\evil.com` (open redirect).
- **Aturan:** login Google hanya untuk user yang sudah ada & aktif (penautan `sub` saat login pertama;
  email yang sudah tertaut ke akun Google lain ditolak); aktivasi undangan via Google hanya bila email
  Google = email undangan. Akun yang dibuat via Google tidak punya password yang bisa dipakai.
- **Migrasi:** dijalankan ke `rdf_dev` (455e794dea6a → b7c2e91f4a10).
- **Pengujian:** `tests/test_google_login.py` 21 tes (Google disimulasikan; tanpa jaringan).
  Total PostgreSQL **137 passed**; SQLite 136 passed, 1 skipped.
- **Belum diuji dengan Google sungguhan:** butuh OAuth Client milik pemilik project (dibuat sendiri di
  Google Cloud Console; tidak dibuat oleh asisten).

## Phase 17 — Backup, notifikasi, program pelaku, Microsoft Defender (6 Des 2026)

- **Tujuan:** menutup celah "deteksi saja": file bisa dipulihkan, pengguna langsung diberi tahu,
  ada indikator program pelaku, dan perlindungan Defender ikut terpantau.
- **Kode baru:** `agent/backup.py` (VersionedBackup: blob SHA-256 + indeks SQLite, restore ke folder
  baru dengan verifikasi hash, prune kuota/versi/retensi), `agent/notifier.py` (toast WinRT via
  PowerShell `-EncodedCommand`, fallback MessageBox, throttle), `agent/suspects.py` (ctypes Toolhelp32,
  GetProcessIoCounters, Restart Manager; read-only), `agent/defender.py` (Get-MpComputerStatus,
  Get-MpPreference, Get-MpThreatDetection, Get-MpThreat; read-only).
- **Integrasi:** `Detector` mem-backup versi baik dan memanggil `alert_sink` untuk event kritis;
  `AgentRuntime.on_critical` → notifikasi + pencarian program (maks. 1x/60 dtk) → event `suspect_process`;
  thread Defender dan sampler proses; prune backup tiap jam; health heartbeat berisi `backup` & `defender`.
- **CLI:** `backup-status`, `restore`, `notify-test`, `defender-status`. Konfigurasi baru di `AgentConfig`.
- **Server:** aturan insiden `suspect_process` (gabung insiden ransomware), `defender_threat_detected`
  (kategori `malware_detected`, min. medium), `defender_protection_off` (`protection_weakened`, high);
  halaman perangkat menampilkan bagian "Microsoft Defender (dibaca saja)" dan "Backup berversi".
- **Tidak ada migrasi database** (event & health memakai kolom yang sudah ada).
- **Tes:** `tests/test_agent_protection.py` 25 tes. Total PostgreSQL **162 passed**;
  SQLite **161 passed, 1 skipped**.
- **Uji nyata di laptop (agent lewat Task Scheduler, sandbox `agent_sandbox`):**
  1. `notify-test` → toast terkirim (PowerShell exit 0).
  2. Baseline → 16 file ter-backup; `defender-status` terbaca (RTP aktif, tamper protection aktif,
     Controlled Folder Access off, 1 deteksi lama yang sengaja tidak dilaporkan ulang).
  3. Simulator `--run` → notifikasi "Ransomware terdeteksi: banyak file berubah"; event
     `suspect_process` dengan peringkat #1 `python.exe` (proses simulator; alasan `write_burst`,
     `new_process`). Program lain (Edge, bash, Claude, postgres) ikut terdaftar sebagai aktivitas tulis
     lain — inilah sebabnya hasilnya disebut indikator, bukan bukti.
  4. `restore agent_sandbox` → 16 file ke `agent_data\restored\...`; **SHA-256 ke-15 dokumen sama persis
     dengan aslinya**; folder sandbox tidak disentuh. Lalu sandbox dipulihkan dengan simulator `--restore`
     (hash cocok dengan aslinya).
  5. Heartbeat di server berisi `backup` dan `defender`. Tampilan halaman diuji lewat tes otomatis
     (asisten tidak login ke dashboard karena tidak memasukkan password).

## Phase 18 — Akses dari perangkat lain di jaringan rumah (7 Des 2026)

- **Persetujuan pemilik:** memakai Wi-Fi rumah "Kormesem 2"; profil diubah Public → Private dan port
  dibuka lewat jendela UAC yang diklik sendiri oleh pemilik.
- **Kode baru:** `serve_lan.py` (cheroot + modul `ssl` Python, TLS ≥ 1.2, cookie Secure, IP klien asli),
  `scripts/lan_cert.ps1` (CA lokal EC P-256 + sertifikat server dengan SAN IP/nama komputer; kunci privat
  hanya bisa dibaca user ini; tersimpan di `instance/tls`, tidak masuk Git), `scripts/lan_firewall.ps1`
  (open/close/status; aturan TCP 8443, profil Private, LocalSubnet, program = Python), `docs/LAN_ACCESS.md`.
  Halaman kode aktivasi menampilkan `--ca-bundle rdf-lan-ca.crt` saat dibuka lewat HTTPS lokal;
  `agent pair --ca-bundle` kini menyimpan path absolut dan menolak file yang tidak ada.
- **Verifikasi di laptop:** `openssl s_client` → TLS 1.3, `Verify return code: 0`; requests tanpa CA ditolak;
  TLS 1.1 ditolak; login page 200 via `https://192.168.1.9:8443` dan `https://P-BALAP:8443`; API agent
  tanpa credential → 401. Uji ujung-ke-ujung: perangkat sementara "Uji LAN HTTPS (sementara)" dipasangkan
  lewat `https://P-BALAP:8443 --ca-bundle`, 1 event terkirim dan diakui server, lalu perangkat itu
  **dinonaktifkan** (credential dicabut; datanya tidak dihapus).
- **Belum diuji:** akses dari perangkat fisik lain (harus dicoba pemilik dari HP/laptop lain).
- **Tes:** `tests/test_lan_access.py` 5 tes.

## Verifikasi di browser pertama (5 Des 2026, dev server lokal, SQLite)

Dilakukan nyata di browser terhadap `http://localhost`:

1. Login Admin → dashboard Admin, kelola pengguna, buat undangan — OK.
2. Logout → buka tautan undangan → aktivasi akun baru → masuk "Dashboard Saya" dengan 0 data — OK.
3. Isolasi: akun baru meminta perangkat & event milik User A lewat halaman dan API → **404**;
   halaman/API admin → **403** — OK.
4. Tambah perangkat → kode aktivasi sekali pakai ditampilkan — OK.
5. Agent asli dipasangkan dengan kode tersebut, memantau folder sandbox, simulator dijalankan:
   79 event masuk (15 `suspicious_extension`, 15 `high_entropy_write`, 1 `mass_file_change`,
   1 `ransom_note_detected`, …), 1 insiden **critical** dibuat otomatis, ransom note tersimpan sebagai
   bukti dengan SHA-256 — OK. Sandbox lalu dipulihkan (`--restore`, 15 file) dan agent dihentikan.
6. Tampilan mobile (375 px) — OK.

## Hasil tes otomatis terakhir

```
PostgreSQL 18.4 (rdf_test):  167 passed in 73.98s
SQLite (sqlite://):          166 passed, 1 skipped in 34.99s   (skip = tes migrasi khusus PostgreSQL)
```

| File | Jumlah tes |
|---|---|
| test_auth_invitations.py | 21 |
| test_devices_events.py | 31 |
| test_evidence.py | 7 |
| test_agent_offline_sync.py | 23 |
| test_server_monitor.py | 19 |
| test_migrations.py | 2 (SQLite + PostgreSQL) |
| test_timezones.py | 3 |
| test_agent_autostart.py | 7 |
| test_agent_file_sharing.py | 3 |
| test_google_login.py | 21 |
| test_agent_protection.py | 25 |
| test_lan_access.py | 5 |

## Keterbatasan yang diketahui

- PostgreSQL development (Laragon, port 5434) bukan Windows Service: jalankan
  `scripts\pg_laragon.ps1 start` setelah laptop restart.
- Row-Level Security PostgreSQL belum diterapkan (isolasi dijamin di aplikasi dan diuji).
- WAF di server monitor edukatif, bukan perlindungan produksi.
- Rate limit di memori (per proses) kecuali `RATELIMIT_STORAGE_URI` diarahkan ke Redis.
- Penyimpanan bukti baru implementasi direktori lokal privat; object storage cloud belum dibuat.
- Email undangan tidak dikirim otomatis.
- Agent berjalan otomatis lewat tugas Task Scheduler per-user (bukan Windows Service): hanya aktif
  setelah user login, bukan saat Windows menyala sebelum login.
- Backup berversi ada di disk yang sama dengan data; ransomware dengan hak user yang sama bisa ikut
  merusaknya. Simpan juga backup offline/cloud.
- Identifikasi program pelaku hanya indikator teknis (program, bukan orang); proses yang sudah selesai
  bisa tidak lagi punya command line; proses milik user lain tidak terlihat tanpa Administrator.
- Integrasi Microsoft Defender hanya membaca. Controlled Folder Access tidak diaktifkan oleh agent
  (perubahan pengaturan Windows memerlukan keputusan pemilik perangkat).
- Pada path folder yang sangat panjang (> 260 karakter) ekstensi C SQLAlchemy dimatikan otomatis
  (pakai implementasi Python murni — lebih lambat, fungsi sama).
- Informasi IP/jaringan hanyalah indikator teknis, bukan bukti identitas pelaku.
