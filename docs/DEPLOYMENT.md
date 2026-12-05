# Persiapan Deployment Cloud

> **Belum ada deployment publik yang dilakukan.** Dokumen ini hanya persiapan. Deployment publik,
> pembuatan akun cloud, atau layanan berbayar dilakukan hanya setelah ada persetujuan pemilik project.

## Ringkasan komponen produksi

| Kebutuhan | Yang sudah disiapkan | Yang perlu Anda pilih/aktifkan |
|---|---|---|
| WSGI server produksi | `gunicorn` (Linux, `deploy/gunicorn.conf.py`), `waitress` (Windows, `serve.py`) | — |
| Container | `Dockerfile` (user non-root, migrasi lalu gunicorn, HEALTHCHECK) | Registry / platform container |
| HTTPS | HSTS + cookie `Secure` otomatis saat `APP_ENV=production` | TLS di load balancer / reverse proxy |
| PostgreSQL | Migrasi Alembic, URL dinormalisasi ke `psycopg` | Managed PostgreSQL (backup otomatis aktif) |
| Penyimpanan bukti | `LocalEvidenceStorage` (direktori privat, content-addressed) | Volume persisten privat, atau implementasi object storage privat (S3/GCS/Azure Blob) — belum dibuat |
| Secrets | Semua dari environment variable; `.env` tidak masuk Git | Secret manager platform |
| Health check | `/healthz` (liveness), `/readyz` (cek DB) | Konfigurasi di platform |
| Error monitoring | Log terstruktur ke stdout/stderr (gunicorn access & error log) | Agregasi log / layanan error tracking (opsional) |
| Rate limit | Flask-Limiter (memori) | `RATELIMIT_STORAGE_URI=redis://…` jika > 1 instance |

## Environment variables wajib (produksi)

| Variabel | Keterangan |
|---|---|
| `APP_ENV=production` | Aplikasi menolak start tanpa `SECRET_KEY`, dan menolak SQLite |
| `SECRET_KEY` | Acak ≥ 32 byte, simpan di secret manager |
| `DATABASE_URL` | `postgresql://…` (password hanya di secret manager) |
| `EVIDENCE_STORAGE_DIR` | Path volume privat; **jangan** di bawah folder static / web root |
| `TRUSTED_PROXY_COUNT` | Jumlah proxy di depan aplikasi (biasanya 1) agar IP klien benar |
| `FORWARDED_ALLOW_IPS` | IP load balancer untuk gunicorn |
| `PUBLIC_BASE_URL` | URL HTTPS publik (dipakai di tautan undangan) |

Lihat `.env.example` untuk daftar lengkap (nilai di sana hanya placeholder).

## Langkah deployment (setelah disetujui)

1. Buat database PostgreSQL terkelola **terpisah** dari development (`rdf_prod`), user dengan hak minimum.
2. Simpan `SECRET_KEY` dan `DATABASE_URL` di secret manager platform.
3. Build image: `docker build -t rdf-platform .`
4. Jalankan container dengan volume privat di `/data/evidence`. Container otomatis menjalankan
   `flask db upgrade` (migrasi non-destruktif) lalu gunicorn.
5. Pasang HTTPS di load balancer; arahkan health check ke `/readyz`.
6. Buat Admin pertama dari shell container: `flask --app wsgi create-admin`.
7. Agent di perangkat dipasangkan ke `https://domain-anda` (HTTP ditolak kecuali localhost).

## Backup & pemulihan

- Database: backup otomatis platform + `scripts/backup_db.ps1` (pg_dump format custom + SHA-256).
- Bukti digital: snapshot volume / versioning object storage. Baris `evidence` di DB merujuk ke file
  berdasarkan SHA-256, jadi backup DB dan bukti harus dari waktu yang berdekatan.
- Uji restore secara berkala ke database **kosong** (`pg_restore -d rdf_restore_test file.dump`).

## Checklist keamanan sebelum go-live

- [ ] `APP_ENV=production`, `SESSION_COOKIE_SECURE` tidak dimatikan
- [ ] HTTPS aktif, HTTP diarahkan ke HTTPS
- [ ] Database & bucket bukti tidak dapat diakses publik
- [ ] Rate limit memakai Redis bila lebih dari satu instance
- [ ] Log tidak berisi password/token (sudah diredaksi di aplikasi; cek juga log proxy)
- [ ] WAF produksi (mis. layanan WAF terkelola) dipasang — WAF di `server_monitor` hanya edukatif
- [ ] Prosedur respons insiden & retensi data ditentukan
- [ ] Pertimbangkan Row-Level Security PostgreSQL (lihat `ARCHITECTURE.md`)
