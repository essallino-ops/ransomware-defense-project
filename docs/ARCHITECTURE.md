# Arsitektur & Desain Keamanan

```
 Perangkat Windows                       Server website
 ┌──────────────────────┐               ┌─────────────────────────┐
 │ agent (watchdog FIM) │               │ server_monitor          │
 │  → Detector          │               │  honeytoken → rate limit│
 │  → SQLite queue      │               │  → WAF → log/FIM        │
 │  → Uploader (HTTPS)  │               │  → SQLite queue → upload│
 └─────────┬────────────┘               └───────────┬─────────────┘
           │  Authorization: Bearer <agent_id>.<secret>  (HTTPS)
           ▼                                        ▼
 ┌──────────────────────────────────────────────────────────────┐
 │ Central API  /api/v1  (Flask + waitress/gunicorn)            │
 │  auth/session/CSRF · RBAC · rate limit · validasi · audit    │
 │  ingest (dedup, korelasi insiden) · evidence (SHA-256)       │
 └──────────┬─────────────────────────────┬─────────────────────┘
            ▼                             ▼
   PostgreSQL (data inti)       Penyimpanan bukti privat
                                (content-addressed, di luar static/)
```

## Data (PostgreSQL)

Tabel: `users`, `invitations`, `devices`, `agents`, `security_events`, `incidents`,
`incident_notes`, `evidence`, `evidence_access_log`, `audit_logs`.
Semua primary key UUID; foreign key, `created_at/updated_at`, check constraint (role, status,
severity), unique constraint (email, token hash, `(device_id, event_uid)`), dan index pada kolom
filter utama. Skema dikelola Alembic (`migrations/`).

## Autentikasi & otorisasi

- **Undangan**: token acak 32 byte, hanya hash SHA-256 yang disimpan, sekali pakai, kedaluwarsa
  (default 72 jam), bisa dibatalkan. Admin memilih role `admin` atau `user`.
- **Password**: scrypt (werkzeug), kebijakan minimal panjang + huruf & angka, lockout 5 gagal/15 menit.
- **Session**: cookie HttpOnly, SameSite=Lax, Secure di produksi; `session_version` di tabel users →
  "logout semua perangkat", nonaktif akun, dan ganti password langsung mencabut session lama.
- **CSRF**: Flask-WTF untuk semua form dan API berbasis session; endpoint agent dikecualikan
  karena memakai Bearer credential (bukan cookie).
- **RBAC di backend**: decorator `login_required` / `admin_required` / `agent_required`; semua query
  data milik pengguna melewati `backend/authz.py` (`scope`, `get_scoped_or_404`). Data pengguna lain
  menghasilkan **404** (tidak membocorkan keberadaan objek).
- **Agent**: kode pairing sekali pakai (30 menit) → credential unik per agent, server hanya simpan
  hash; dibandingkan dengan `hmac.compare_digest`. Revoke/disable perangkat langsung menolak upload.

## Pipeline event

1. Agent membuat event dengan `event_uid` (UUID) unik → divalidasi `shared/events.py`.
2. Disimpan ke antrean SQLite (WAL); batas 50.000 event, buang severity terendah dulu; retensi 30 hari.
3. Uploader kirim batch (≤100, server menerima ≤500) → server menyimpan, duplikat diabaikan,
   mengembalikan daftar `accepted` + `duplicates` → keduanya di-ack dan baru dihapus dari antrean.
4. Gagal jaringan / 5xx / 429 → backoff eksponensial dengan jitter (2 s … 300 s).
   401/403 → upload berhenti, event tetap disimpan.
5. Server mengkorelasikan event ke insiden (kategori sama dalam 60 menit, severity naik otomatis).

## Deteksi agent

`suspicious_extension`, `ransom_note_detected` (file dikirim sebagai bukti), `canary_file_modified`,
`high_entropy_write` (entropi Shannon ≥ 7,2 bit/byte, kecuali format yang memang terkompresi), `mass_file_change` (≥10 file berbeda dalam 10 detik).
Ini heuristik — bisa ada false positive (mis. file ZIP/terenkripsi sah) dan false negative.

## Forensik

- Unggah bukti → SHA-256 dihitung secara streaming → disimpan berdasarkan hash di direktori privat.
- Tombol **Verifikasi** menghitung ulang hash dan membandingkan.
- Setiap unggah/lihat/unduh/verifikasi dicatat di `evidence_access_log` (siapa, kapan, IP indikatif).
- Unduhan mengirim header `X-Evidence-SHA256`.

## Header keamanan

CSP (`script-src 'self'; style-src 'self'`), `X-Frame-Options: DENY`, `X-Content-Type-Options`,
`Referrer-Policy`, HSTS saat HTTPS. Error API selalu berbentuk `{"error": {"code", "message"}}`.

## Pertimbangan Row-Level Security (belum diaktifkan)

Isolasi data saat ini dijamin di lapisan aplikasi (dan diuji). RLS PostgreSQL dapat ditambahkan
sebagai lapisan kedua: `ALTER TABLE devices ENABLE ROW LEVEL SECURITY` dengan policy
`owner_id = current_setting('app.user_id')::uuid`, dan aplikasi melakukan `SET LOCAL app.user_id`
per transaksi. Belum diterapkan karena butuh role database terpisah untuk Admin dan pengujian di
PostgreSQL nyata.
