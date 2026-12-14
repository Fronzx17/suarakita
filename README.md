# SuaraKita: Sistem Pengaduan (Secure Containerized Application)

Tugas personal Cloud Computing: **Build → Containerize → Test → Secure → Document**.

| Folder | Isi |
|---|---|
| `v1-belum-aman/` | Versi awal: aplikasi Flask + SQLite dalam Docker, sengaja tanpa pengamanan |
| `v2-aman/` | Versi aman: login, RBAC (admin/user), least privilege, secret via environment variable, container non-root |
| `docs/` | Bahan laporan |
| `screenshots/` | Bukti screenshot |

## Menjalankan v1 (belum aman)
```bash
cd v1-belum-aman
docker build -t suarakita-v1 .
docker run -d -p 5000:5000 --name suarakita-v1 suarakita-v1
```

## Menjalankan v2 (aman)
```bash
docker rm -f suarakita-v1
cd v2-aman
cp .env.example .env     # isi SECRET_KEY & password
docker build -t suarakita-v2 .
docker run -d --name suarakita-v2 -p 5000:5000 --env-file .env -v suarakita-data:/data suarakita-v2
```
Buka http://localhost:5000

| Role | Username default | Hak akses |
|---|---|---|
| Admin | `admin` | Kelola semua pengaduan, user, audit log |
| User | `budi` | Buat dan lihat pengaduan miliknya |
