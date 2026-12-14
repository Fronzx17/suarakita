# Dockerfile SuaraKita v1 (versi awal, belum di-hardening)

# FROM    : image dasar Python (versi penuh, ukurannya besar)
FROM python:3.12

# WORKDIR : folder kerja di dalam container
WORKDIR /app

# COPY    : salin daftar dependency lalu source code
COPY requirements.txt .

# RUN     : install dependency saat build
RUN pip install -r requirements.txt

COPY . .

# EXPOSE  : port yang dipakai aplikasi
EXPOSE 5000

# CMD     : perintah yang dijalankan saat container start
# (tidak ada USER -> container berjalan sebagai root)
CMD ["python", "app.py"]
