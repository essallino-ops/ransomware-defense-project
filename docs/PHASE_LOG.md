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

## Verifikasi di browser (5 Des 2026, dev server lokal, SQLite)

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
PostgreSQL 18.4 (rdf_test):  103 passed in 48.64s
SQLite (tanpa .env):         102 passed, 1 skipped in 32.89s   (skip = tes migrasi PostgreSQL)
```

| File | Jumlah tes |
|---|---|
| test_auth_invitations.py | 21 |
| test_devices_events.py | 31 |
| test_evidence.py | 7 |
| test_agent_offline_sync.py | 23 |
| test_server_monitor.py | 19 |
| test_migrations.py | 2 (SQLite + PostgreSQL) |

## Keterbatasan yang diketahui

- PostgreSQL development (Laragon, port 5434) bukan Windows Service: jalankan
  `scripts\pg_laragon.ps1 start` setelah laptop restart. Verifikasi browser di atas dilakukan saat
  masih memakai SQLite; alur yang sama kini tercakup tes otomatis di PostgreSQL.
- Row-Level Security PostgreSQL belum diterapkan (isolasi dijamin di aplikasi dan diuji).
- WAF di server monitor edukatif, bukan perlindungan produksi.
- Rate limit di memori (per proses) kecuali `RATELIMIT_STORAGE_URI` diarahkan ke Redis.
- Penyimpanan bukti baru implementasi direktori lokal privat; object storage cloud belum dibuat.
- Email undangan tidak dikirim otomatis.
- Belum ada installer Windows Service untuk agent.
- Pada path folder yang sangat panjang (> 260 karakter) ekstensi C SQLAlchemy dimatikan otomatis
  (pakai implementasi Python murni — lebih lambat, fungsi sama).
- Informasi IP/jaringan hanyalah indikator teknis, bukan bukti identitas pelaku.
