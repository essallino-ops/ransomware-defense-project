# Naskah Demo Presentasi: Ransomware Defense & Digital Forensics

Durasi ±12 menit (demo ±8 menit + pembuka & penutup). Dibagi untuk 3 pembicara; silakan atur siapa
membawakan bagian mana. Teks bertanda **🗣** adalah yang diucapkan, **▶** adalah yang dilakukan di laptop.

---

## 0. Persiapan (30 menit sebelum presentasi)

1. Tutup aplikasi yang tidak perlu. Matikan notifikasi lain (Focus Assist) **kecuali** notifikasi
   Python, karena pop-up deteksi termasuk bagian demo.
2. Buka PowerShell di folder project, lalu jalankan:

   ```powershell
   powershell -ExecutionPolicy Bypass -File scripts\demo.ps1 siapkan
   ```

   Skrip ini menyalakan PostgreSQL, dashboard `http://localhost:5001` dan agent, mengembalikan
   folder uji ke keadaan normal, menyalin password admin demo ke clipboard, lalu membuka browser.
   Kalau ingin juga memperlihatkan akses dari HP, tambahkan `-Lan` (harus di Wi-Fi rumah/Private).
3. Login sebagai `admin@example.test` (password: **Ctrl+V**).
4. Siapkan 2 jendela berdampingan: **browser** (dashboard) dan **PowerShell** (untuk perintah demo),
   plus **File Explorer** yang membuka folder `agent_sandbox`.
5. Cek sekali: `powershell -ExecutionPolicy Bypass -File scripts\demo.ps1 status` → semua "menyala",
   sandbox "normal". Tunggu ±1 menit setelah agent menyala sebelum mulai.

> Gladi bersih minimal sekali. Setelah gladi, jalankan `scripts\demo.ps1 pulihkan` supaya sandbox
> normal lagi.

---

## 1. Pembukaan (Pembicara 1, ±1,5 menit)

🗣 "Selamat pagi/siang. Kami dari Group 4 akan mempresentasikan **Ransomware Defense & Digital
Forensics**, platform **defensif** untuk mendeteksi perilaku ransomware di komputer Windows,
mengelola insiden, dan menyimpan bukti digital secara forensik."

🗣 "Masalahnya: ransomware mengenkripsi banyak file dalam waktu singkat. Kalau terlambat diketahui,
file hilang, dan bukti tentang apa yang terjadi sering ikut rusak. Platform kami menjawab tiga hal:
**mendeteksi lebih awal, memulihkan file, dan menyimpan bukti yang bisa diverifikasi.**"

🗣 "Penting kami sampaikan sejak awal: dalam demo ini **tidak ada ransomware sungguhan**. Kami memakai
simulator aman yang hanya mengubah 15 file dummy di folder uji khusus, dan semuanya bisa
dikembalikan."

---

## 2. Arsitektur singkat (Pembicara 1, ±1 menit)

🗣 "Sistem kami terdiri dari tiga bagian:"
- "**Windows Agent** dipasang di tiap komputer. Agent memantau folder yang dipilih pengguna,
  menyimpan backup berversi, dan mengirim event ke server lewat HTTPS. Kalau server tidak
  terjangkau, event disimpan dulu di antrean lokal lalu dikirim ulang."
- "**Central API dan Dashboard** dibuat dengan Flask dan PostgreSQL. Di sini ada akun undangan,
  hak akses admin dan user, insiden, bukti digital, dan audit log."
- "**Server Monitor** untuk website: WAF edukatif, rate limit, dan honeytoken."

▶ (Opsional) tampilkan diagram dari `docs/ARCHITECTURE.md`.

---

## 3. Tur dashboard sebelum serangan (Pembicara 2, ±1,5 menit)

▶ Buka **Dashboard**.

🗣 "Ini dashboard admin. Ringkasan event dan insiden terbaru. Semua waktu ditampilkan dalam WIB."

▶ Buka **Perangkat** → klik **Laptop ini (uji agent)**.

🗣 "Ini perangkat yang dipantau. Sistem operasinya terdeteksi otomatis oleh agent:
*Windows 11, build 26300, x64*. Ada IP terakhir, versi agent, dan status **Microsoft Defender**,
yang hanya dibaca dan tidak pernah diubah. Catatan: IP adalah indikator teknis perangkat, **bukan
identitas pelaku**."

▶ Buka **Pengguna & Undangan**.

🗣 "Tidak ada pendaftaran publik. Pengguna baru hanya bisa masuk lewat **undangan** dari admin,
dengan token sekali pakai yang kedaluwarsa. Setiap pengguna hanya melihat perangkatnya sendiri."

---

## 4. Simulasi serangan (Pembicara 2, ±2 menit), inti demo

▶ Tunjukkan File Explorer `agent_sandbox`: 15 file `dummy_document_N.txt`. Buka satu file,
isinya teks biasa.

🗣 "Ini folder uji yang dipantau agent. Isinya 15 file dummy. Sekarang kami jalankan simulator
yang meniru **pola** ransomware: mengacak isi file, mengganti ekstensinya menjadi `.locked`, dan
meninggalkan catatan tebusan."

▶ Di PowerShell:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\demo.ps1 serang
```

▶ Tunjukkan File Explorer: semua file menjadi `.locked` dan ada `README_RESTORE_FILES.txt`.

▶ Dalam 5–15 detik muncul **pop-up Windows**: *"Ransomware terdeteksi: banyak file berubah"*.

🗣 "Dalam beberapa detik agent mendeteksi dan langsung memberi peringatan di layar pengguna."

---

## 5. Investigasi di dashboard (Pembicara 3, ±2 menit)

▶ Buka **Insiden** → insiden teratas *"Indikasi ransomware: perubahan file massal"* (critical).

🗣 "Server otomatis mengelompokkan event-event tadi menjadi **satu insiden kritis**. Deteksinya
memakai beberapa indikator sekaligus:"
- "**perubahan file massal**: lebih dari 10 file dalam 10 detik,"
- "**ekstensi mencurigakan** seperti `.locked`,"
- "**entropi tinggi**, artinya isi file terlihat seperti terenkripsi,"
- "**catatan tebusan** terdeteksi."

▶ Tulis catatan investigasi, misalnya *"Simulasi demo, sumber agent_sandbox"*, ubah status, lalu **Simpan**.

🗣 "Admin bisa menulis catatan investigasi dan mengubah status insiden sampai selesai."

▶ Buka **Security Events** → klik event **suspect_process**.

🗣 "Agent juga mencatat **program yang dicurigai**: program yang membuka file terdampak atau baru
dijalankan, lengkap dengan path dan hash SHA-256. Di sini muncul PowerShell karena simulator
memang dijalankan dari PowerShell. Ini indikator teknis tentang program, bukan identitas orang,
dan program yang sah bisa ikut tercatat."

---

## 6. Bukti digital & chain of custody (Pembicara 3, ±1 menit)

▶ Buka **Bukti Digital** → buka bukti teratas `README_RESTORE_FILES.txt` (catatan tebusan yang
otomatis dikirim agent sebagai bukti) → klik **Verifikasi SHA-256 sekarang**.

🗣 "Agent otomatis mengirim catatan tebusan sebagai bukti. Bukti disimpan di direktori privat dengan hash **SHA-256**. Tombol verifikasi menghitung ulang
hash untuk membuktikan file tidak berubah. Setiap lihat, unduh, dan verifikasi dicatat di
**riwayat akses (chain of custody)**."

▶ Buka **Audit Log**.

🗣 "Semua tindakan penting admin juga tercatat di audit log."

---

## 7. Pemulihan (Pembicara 2, ±1 menit)

▶ Di PowerShell:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\demo.ps1 pulihkan
```

▶ Tunjukkan File Explorer: file kembali normal dan catatan tebusan hilang.

🗣 "Pada simulasi ini file bisa dikembalikan dengan perintah restore. Untuk kasus nyata, agent
juga menyimpan **backup berversi** dari file yang masih baik, dan versi yang terlihat terenkripsi
tidak ikut di-backup. Perintah `agent restore` mengembalikan versi terakhir **sebelum serangan**
ke folder baru, tanpa menimpa file asli."

▶ (Opsional) `.\.venv\Scripts\python.exe -m agent backup-status`

---

## 8. Keamanan & batasan (Pembicara 1, ±1 menit)

🗣 "Beberapa keamanan yang kami terapkan: password di-hash dengan scrypt, akun terkunci setelah
5 kali gagal login, perlindungan CSRF, credential agent unik per perangkat yang bisa dicabut,
HTTPS di jaringan lokal, dan **181 tes otomatis** yang lulus di PostgreSQL."

🗣 "Batasannya juga perlu jujur kami sampaikan:"
- "Deteksi berbasis heuristik, jadi bisa ada **false positive**, misalnya file ZIP, dan false negative."
- "Backup ada di disk yang sama. Untuk kasus nyata tetap perlu backup offline atau cloud."
- "WAF di server monitor bersifat edukatif, **bukan** pengganti WAF produksi."
- "IP dan informasi jaringan hanya indikator teknis, bukan bukti identitas pelaku."

---

## 9. Penutup (Pembicara 1, ±30 detik)

🗣 "Kesimpulannya, platform ini menunjukkan alur pertahanan lengkap terhadap ransomware: **deteksi
dini → peringatan → investigasi insiden → bukti forensik → pemulihan file**, semuanya diuji
dengan simulasi yang aman. Terima kasih, kami siap menjawab pertanyaan."

---

## Pertanyaan yang mungkin muncul

| Pertanyaan | Jawaban singkat |
|---|---|
| Apakah ini ransomware sungguhan? | Tidak. Simulator hanya mengubah 15 file dummy di folder bertanda `.rdf_sandbox`, dengan XOR yang bisa dibalik. |
| Bagaimana kalau server mati? | Agent tetap memantau dan menyimpan event di antrean SQLite lokal, lalu mengirim ulang saat server kembali. Event dihapus hanya setelah server mengonfirmasi. |
| Bisa mendeteksi siapa pelakunya? | Bisa menunjukkan program yang dicurigai dan IP perangkat, tetapi itu indikator teknis, bukan identitas orang. Atribusi butuh proses hukum. |
| Apakah agent memblokir ransomware? | Tidak menghentikan proses. Agent mendeteksi, memberi peringatan, dan menyimpan backup. Untuk blokir, aktifkan *Controlled Folder Access* di Windows Security. |
| Kenapa ada false positive? | Indikator seperti entropi tinggi juga muncul pada file terkompresi atau terenkripsi yang sah. |
| Bagaimana dengan perangkat lain? | Agent bisa dipasang di komputer lain lewat paket ZIP dan kode aktivasi sekali pakai, terhubung lewat HTTPS di jaringan lokal. |

## Kalau ada masalah saat demo

| Gejala | Solusi cepat |
|---|---|
| Pop-up tidak muncul | Tetap lanjut ke Dashboard → Insiden. Notifikasi Windows mungkin sedang dimatikan (Focus Assist). |
| Insiden tidak muncul setelah 30 detik | Jalankan `scripts\demo.ps1 status`. Kalau agent belum "Running", tunggu 1 menit lalu ulangi `pulihkan` → `serang`. |
| "Sandbox belum normal" | Jalankan `scripts\demo.ps1 pulihkan`, lalu `serang` lagi. |
| Dashboard tidak bisa dibuka | Jalankan `scripts\demo.ps1 siapkan` lagi. |
| Lupa password | Jalankan `siapkan` lagi, password disalin ulang ke clipboard. |
