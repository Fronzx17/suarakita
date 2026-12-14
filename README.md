# SuaraKita: Sistem Pengaduan (Secure Containerized Application)

Aplikasi web sistem pengaduan berbasis **Flask + SQLite** yang dikemas dalam **Docker** sebagai studi kasus **Build → Containerize → Test → Secure → Document**.  
Repository ini memuat dua versi aplikasi untuk membandingkan kondisi awal yang belum diamankan (`v1-belum-aman/`) dengan versi yang telah melalui proses *hardening* (`v2-aman/`).

---

## Struktur Repository

| Folder / File | Keterangan |
|---|---|
| `v1-belum-aman/` | Versi awal aplikasi Flask + SQLite dalam Docker, sengaja tanpa mekanisme keamanan (untuk baseline/perbandingan). |
| `v2-aman/` | Versi aman dengan autentikasi, RBAC (`admin` / `user`), *least privilege*, manajemen secret via `.env`, proteksi web, serta container non-root dengan Gunicorn. |
| `docs/` | Dokumen laporan tugas (*Cloud Computing*). |
| `screenshots/` | Bukti tangkapan layar pengujian v1 dan v2. |
| `README.md` | Dokumentasi proyek dan panduan menjalankan aplikasi. |

---

## Perbandingan Keamanan: v1 vs v2

| Aspek | `v1-belum-aman` | `v2-aman` |
|---|---|---|
| **Autentikasi** | Tidak ada login | Login username & password dengan hash **PBKDF2** (`werkzeug.security`) |
| **Otorisasi (RBAC)** | Semua halaman/aksi terbuka | Dua role (`admin`, `user`) + pengecekan kepemilikan data (*least privilege*) |
| **Proteksi Login** | Tidak ada | *Rate limiting* login (maks. 5 percobaan gagal, dikunci 300 detik) |
| **Keamanan Web** | Dasar Flask | CSRF token, security headers (CSP, dll.), cookie `HttpOnly` & `SameSite=Lax`, query SQL terparameter |
| **Monitoring / Audit** | Tidak ada | Tabel `audit_log` untuk mencatat aktivitas penting & log terstruktur |
| **Manajemen Secret** | Tidak ada konfigurasi `.env` | Semua secret & kredensial seed dibaca dari environment variable (`.env`) |
| **Base Image Docker** | `python:3.12` (ukuran penuh) | `python:3.12-slim` (lebih ringkas, *attack surface* lebih kecil) |
| **User Container** | `root` (default) | Non-root (`appuser` / `appgroup`) |
| **Web Server & Healthcheck** | Dev server Flask (`python app.py`) | **Gunicorn** (1 worker, 4 threads) + `HEALTHCHECK` ke `/health` |
| **Persistensi Database** | Tersimpan di dalam container | Docker volume (`suarakita-data:/data`) dengan `DB_PATH=/data/pengaduan.db` |

---

## Prasyarat

- **Docker** sudah terpasang dan berjalan.
- **Python 3** (opsional, untuk menghasilkan `SECRET_KEY` acak).

---

## 1. Menjalankan Versi 1 (`v1-belum-aman`)

> **Catatan:** Versi ini sengaja dibuat tanpa pengamanan hanya untuk keperluan demonstrasi dan perbandingan dengan versi 2.

```bash
cd v1-belum-aman
docker build -t suarakita-v1 .
docker run -d -p 5000:5000 --name suarakita-v1 suarakita-v1
```

Buka `http://localhost:5000` di browser.

Jika ingin beralih ke versi 2, hentikan dan hapus container v1 terlebih dahulu agar port `5000` tidak bentrok:

```bash
docker rm -f suarakita-v1
```

---

## 2. Menjalankan Versi 2 (`v2-aman`)

### Langkah 1: Siapkan File `.env`

Masuk ke folder `v2-aman/` lalu salin `.env.example` menjadi `.env`:

- **Linux / macOS / Git Bash:**
  ```bash
  cd v2-aman
  cp .env.example .env
  ```
- **Windows PowerShell:**
  ```powershell
  cd v2-aman
  Copy-Item .env.example .env
  ```

### Langkah 2: Isi Konfigurasi di `.env`

Buat `SECRET_KEY` acak menggunakan Python:

```bash
python -c "import secrets; print(secrets.token_hex(32))"
```

Lalu buka `v2-aman/.env` dan sesuaikan nilainya:

| Variabel | Keterangan |
|---|---|
| `SECRET_KEY` | Kunci sesi Flask (isi dengan output perintah di atas) |
| `ADMIN_USERNAME` | Username akun admin default (default: `admin`) |
| `ADMIN_PASSWORD` | Password akun admin default (wajib diganti) |
| `USER_USERNAME` | Username akun user demo default (default: `budi`) |
| `USER_PASSWORD` | Password akun user demo default (wajib diganti) |
| `SEED_DEMO` | `1` untuk mengisi data akun/pengaduan demo awal, `0` untuk menonaktifkan |
| `COOKIE_SECURE` | `0` untuk akses HTTP lokal (`localhost`), ubah ke `1` jika memakai HTTPS |

> **Penting:** Jangan pernah meng-commit file `.env` ke repository Git. File `.gitignore` sudah dikonfigurasi untuk mengecualikannya.

### Langkah 3: Build & Jalankan Container

```bash
docker build -t suarakita-v2 .
docker run -d --name suarakita-v2 -p 5000:5000 --env-file .env -v suarakita-data:/data suarakita-v2
```

### Langkah 4: Verifikasi

- Akses aplikasi di **`http://localhost:5000`**
- Cek endpoint healthcheck di **`http://localhost:5000/health`**
- Cek status container & healthcheck di terminal:
  ```bash
  docker ps
  ```

---

## Akun Default & Hak Akses (`v2-aman`)

Saat `SEED_DEMO=1`, dua akun awal akan dibuat menggunakan kredensial dari `.env`:

| Role | Username Default | Hak Akses |
|---|---|---|
| **Admin** | `admin` | Mengelola seluruh pengaduan, memberi tanggapan/mengubah status, menghapus pengaduan, mengaktifkan/menonaktifkan user, dan melihat audit log. |
| **User** | `budi` | Membuat pengaduan baru dan melihat daftar serta detail pengaduan miliknya sendiri. |

Pengguna baru juga dapat mendaftar secara mandiri melalui halaman **`/register`** (otomatis mendapat role `user`).

---

## Daftar Endpoint Utama (`v2-aman`)

- **Umum & Autentikasi:** `/`, `/health`, `/login`, `/register`, `/logout`
- **Pengguna:** `/dashboard`, `/complaints`, `/complaints/new`, `/complaints/<id>`
- **Admin:** `/admin`, `/admin/users/<id>/toggle`, `/complaints/<id>/respond`, `/complaints/<id>/delete`
- **API:** `/api/stats`, `/api/complaints`

---

## Perintah Pengelolaan Container

```bash
# Melihat log aplikasi
docker logs -f suarakita-v2

# Menghentikan & menjalankan ulang container
docker stop suarakita-v2
docker start suarakita-v2

# Menghapus container (data di volume suarakita-data tetap aman)
docker rm -f suarakita-v2

# Menghapus volume data (opsional, menghapus seluruh isi database)
docker volume rm suarakita-data
```
