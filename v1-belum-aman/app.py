"""
SuaraKita v1 - Sistem Pengaduan (VERSI AWAL / BELUM AMAN)

Versi ini SENGAJA dibuat tanpa pengamanan untuk keperluan tugas:
tahap Build -> Containerize -> Test. Kelemahannya akan dinilai (Security
Assessment) lalu diperbaiki pada versi 2 (v2-aman).
"""
import sqlite3
from datetime import datetime

from flask import Flask, redirect, render_template, request, url_for

app = Flask(__name__)

# !!! KELEMAHAN #3: password / secret ditulis langsung di source code !!!
app.secret_key = "rahasia123"
DB_USER = "admin"
DB_PASSWORD = "admin123"

DB_PATH = "pengaduan.db"   # file database ikut tersalin ke dalam image
STATUSES = ["Baru", "Diproses", "Selesai", "Ditolak"]
CATEGORIES = ["Fasilitas", "Akademik", "Layanan", "Keamanan", "Lainnya"]
PRIORITIES = ["Rendah", "Sedang", "Tinggi"]


def db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = db()
    conn.execute("""CREATE TABLE IF NOT EXISTS complaints(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT, title TEXT, category TEXT, priority TEXT,
        description TEXT, status TEXT DEFAULT 'Baru', created_at TEXT)""")
    if conn.execute("SELECT COUNT(*) FROM complaints").fetchone()[0] == 0:
        now = datetime.now().strftime("%d %b %Y, %H:%M")
        demo = [
            ("Budi Santoso", "AC ruang kuliah B-204 tidak dingin", "Fasilitas", "Sedang", "Diproses",
             "Sudah dua minggu AC hanya mengeluarkan angin biasa."),
            ("Siti Aminah", "Wi-Fi perpustakaan sering terputus", "Layanan", "Tinggi", "Baru",
             "Koneksi terputus setiap 10-15 menit di lantai 2."),
            ("Andi Pratama", "Nilai UTS belum muncul di portal", "Akademik", "Tinggi", "Selesai",
             "Nilai UTS Basis Data belum tampil padahal sudah lewat jadwal."),
        ]
        for n, t, c, p, s, d in demo:
            conn.execute("INSERT INTO complaints(name,title,category,priority,description,status,created_at) "
                         "VALUES(?,?,?,?,?,?,?)", (n, t, c, p, d, s, now))
    conn.commit()
    conn.close()


# !!! KELEMAHAN #1: tidak ada login (authentication) sama sekali !!!
# !!! KELEMAHAN #2: semua pengunjung punya hak akses yang sama (boleh ubah/hapus/admin) !!!

@app.route("/")
def dashboard():
    conn = db()
    rows = conn.execute("SELECT * FROM complaints ORDER BY id DESC").fetchall()
    stats = {s: sum(1 for r in rows if r["status"] == s) for s in STATUSES}
    conn.close()
    return render_template("index.html", rows=rows[:5], total=len(rows), stats=stats)


@app.route("/complaints")
def complaints():
    conn = db()
    rows = conn.execute("SELECT * FROM complaints ORDER BY id DESC").fetchall()
    conn.close()
    return render_template("list.html", rows=rows)


@app.route("/complaints/new", methods=["GET", "POST"])
def new():
    if request.method == "POST":
        f = request.form
        conn = db()
        conn.execute("INSERT INTO complaints(name,title,category,priority,description,status,created_at) "
                     "VALUES(?,?,?,?,?,?,?)",
                     (f["name"], f["title"], f["category"], f["priority"], f["description"], "Baru",
                      datetime.now().strftime("%d %b %Y, %H:%M")))
        conn.commit()
        conn.close()
        return redirect(url_for("complaints"))
    return render_template("form.html", c=None)


@app.route("/complaints/<int:cid>/edit", methods=["GET", "POST"])
def edit(cid):
    conn = db()
    if request.method == "POST":
        f = request.form
        conn.execute("UPDATE complaints SET title=?, category=?, priority=?, description=?, status=? WHERE id=?",
                     (f["title"], f["category"], f["priority"], f["description"], f["status"], cid))
        conn.commit()
        conn.close()
        return redirect(url_for("complaints"))
    c = conn.execute("SELECT * FROM complaints WHERE id=?", (cid,)).fetchone()
    conn.close()
    return render_template("form.html", c=c)


@app.route("/complaints/<int:cid>/delete", methods=["POST", "GET"])
def delete(cid):
    conn = db()
    conn.execute("DELETE FROM complaints WHERE id=?", (cid,))
    conn.commit()
    conn.close()
    return redirect(url_for("complaints"))


@app.route("/admin")
def admin():
    # Halaman "admin" terbuka untuk SIAPA SAJA dan menampilkan konfigurasi sensitif
    conn = db()
    rows = conn.execute("SELECT * FROM complaints ORDER BY id").fetchall()
    conn.close()
    return render_template("admin.html", rows=rows, db_user=DB_USER, db_password=DB_PASSWORD)


if __name__ == "__main__":
    init_db()
    app.run(host="0.0.0.0", port=5000)
