# Akses dari perangkat lain di jaringan rumah (Wi-Fi yang sama)

Dashboard bisa dibuka dan agent bisa dipasang di komputer lain yang tersambung ke **Wi-Fi rumah yang
sama** dengan laptop dashboard. Ini untuk uji coba / rumah / kantor kecil, **bukan** untuk internet.

## Di laptop dashboard (sudah disiapkan)

| Hal | Nilai |
|---|---|
| Alamat dashboard | `https://192.168.1.9:8443` atau `https://P-BALAP:8443` |
| Sertifikat | `instance\tls\` (CA lokal sendiri; `rdf-lan-ca.crt` boleh dibagikan, `*.key` **jangan**) |
| Firewall | aturan "RDF Dashboard HTTPS (LAN)": TCP 8443, hanya profil **Private**, hanya subnet lokal |
| Wi-Fi "Kormesem 2" | diubah ke profil **Private** (di Wi-Fi umum port otomatis tertutup) |

Yang harus menyala di laptop dashboard: PostgreSQL dan server HTTPS.

```powershell
powershell -ExecutionPolicy Bypass -File scripts\pg_laragon.ps1 start
```
```powershell
.\.venv\Scripts\python.exe serve_lan.py
```

Kalau alamat IP laptop berubah (router memberi IP baru), buat ulang sertifikat lalu restart `serve_lan.py`.
Tips: atur *DHCP reservation* di router agar IP laptop tetap.

```powershell
powershell -ExecutionPolicy Bypass -File scripts\lan_cert.ps1
```

## Membuka dashboard dari HP / laptop lain

1. Sambungkan ke Wi-Fi "Kormesem 2".
2. Buka `https://192.168.1.9:8443` di browser.
3. Browser akan memperingatkan "koneksi tidak privat", karena sertifikatnya buatan sendiri, bukan dari
   lembaga resmi. Dua pilihan:
   - **Paling aman:** pasang `rdf-lan-ca.crt` sebagai sertifikat tepercaya di perangkat itu.
     - Windows: klik dua kali file → *Install Certificate* → *Current User* →
       *Place all certificates in the following store* → **Trusted Root Certification Authorities**.
     - Android: *Setelan → Keamanan → Enkripsi & kredensial → Instal sertifikat → Sertifikat CA*.
   - **Cepat untuk uji coba:** klik *Advanced / Lanjutan → Proceed / Lanjutkan*, tapi hanya untuk
     alamat di atas.

## Memasang agent di komputer Windows lain

**Cara mudah (paket ZIP):** di laptop dashboard buat paketnya, salin ZIP ke komputer lain (flashdisk),
ekstrak ke misalnya `C:\RDF-Agent`, lalu ikuti `BACA_DULU.txt` (cukup jalankan `install_agent.ps1`).
Paket hanya berisi kode agent + sertifikat CA publik; tanpa password, database, atau kunci rahasia.

```powershell
powershell -ExecutionPolicy Bypass -File scripts\make_agent_package.ps1
```

**Cara manual:**


1. Salin folder project ke komputer itu, **tanpa** `.venv`, `.env`, `agent_data`, `instance`, `data`, `logs`.
2. Salin `instance\tls\rdf-lan-ca.crt` dari laptop dashboard ke folder project di komputer itu.
3. Pasang Python 3.11, lalu di folder project:
   ```powershell
   py -3.11 -m venv .venv
   ```
   ```powershell
   .\.venv\Scripts\python.exe -m pip install -r requirements.txt
   ```
4. Di dashboard: **Perangkat Saya → Tambah perangkat**, lalu salin perintah `pair` yang muncul
   (sudah berisi `--ca-bundle rdf-lan-ca.crt`). Disarankan memakai nama komputer
   (`https://P-BALAP:8443`), bukan IP, supaya agent tetap tersambung walau IP laptop berubah:
   ```powershell
   .\.venv\Scripts\python.exe -m agent pair --server https://P-BALAP:8443 --code XXXX-XXXX-XXXX --ca-bundle rdf-lan-ca.crt
   ```
5. Tambahkan folder yang dilindungi dan nyalakan otomatis:
   ```powershell
   .\.venv\Scripts\python.exe -m agent add-path "C:\Users\NAMA\Documents"
   ```
   ```powershell
   .\.venv\Scripts\python.exe -m agent autostart install
   ```

Selama laptop dashboard mati atau di luar rumah, agent tetap memantau dan menyimpan event di antrean
lokal; event dikirim otomatis begitu dashboard bisa dihubungi lagi.

## Menutup akses jaringan lokal

```powershell
powershell -ExecutionPolicy Bypass -File scripts\lan_firewall.ps1 close
```

Perintah ini menghapus aturan firewall (minta izin Administrator). Profil Wi-Fi tidak dikembalikan
otomatis. Kalau ingin Public lagi: *Settings → Network & internet → Wi-Fi → Kormesem 2 → Public network*.
Hentikan `serve_lan.py` dengan Ctrl+C.

## Batasan

- Hanya jaringan lokal. Jangan teruskan port 8443 di router ke internet (*port forwarding*).
  Untuk internet gunakan server sungguhan (lihat `DEPLOYMENT.md`).
- Dashboard hanya bisa diakses selama laptop dashboard menyala dan tersambung ke Wi-Fi rumah.
- Siapa pun yang tersambung ke Wi-Fi rumah bisa melihat halaman login. Akses tetap butuh akun
  undangan, dan login dibatasi rate limit serta penguncian setelah 5 kali gagal.
