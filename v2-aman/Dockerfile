# ---------- Dockerfile SuaraKita ----------
# FROM    : image dasar. Varian "slim" lebih kecil = permukaan serangan lebih sedikit.
FROM python:3.12-slim

# Env: jangan buat file .pyc dan tampilkan log langsung
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    DB_PATH=/data/pengaduan.db

# WORKDIR : folder kerja di dalam container
WORKDIR /app

# Buat user biasa (BUKAN root) + folder data yang boleh ditulis user tersebut
RUN groupadd --system appgroup && useradd --system --gid appgroup --no-create-home appuser \
    && mkdir /data && chown appuser:appgroup /data

# COPY requirements dulu agar layer dependency bisa di-cache
COPY requirements.txt .

# RUN     : jalankan perintah saat build (install dependency)
RUN pip install --no-cache-dir -r requirements.txt

# COPY    : salin source code (file yang ada di .dockerignore tidak ikut)
COPY --chown=appuser:appgroup . .

# Jalankan sebagai non-root (least privilege di level container)
USER appuser

# EXPOSE  : dokumentasi port yang dipakai aplikasi
EXPOSE 5000

# Healthcheck: Docker cek apakah aplikasi masih hidup
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:5000/health')" || exit 1

# CMD     : perintah utama container (gunicorn = server produksi, bukan dev server Flask)
CMD ["gunicorn", "--bind", "0.0.0.0:5000", "--workers", "1", "--threads", "4", "app:app"]
