"""
SuaraKita - Sistem Pengaduan (Secure Containerized Application)

Fitur keamanan yang diterapkan:
  * Authentication  : login username + password (hash PBKDF2 via Werkzeug)
  * Authorization   : RBAC dua role (admin, user) + pengecekan kepemilikan data
  * Least privilege : user hanya boleh membuat & melihat pengaduan miliknya
  * Secret mgmt     : semua secret dibaca dari environment variable (tanpa hard-code)
  * Hardening web   : CSRF token, security header (CSP dll), cookie HttpOnly/SameSite,
                      rate limit login, query SQL terparameter, audit log
"""
import logging
import os
import secrets
import sqlite3
import time
from datetime import datetime, timedelta, timezone
from functools import wraps

from flask import (Flask, abort, flash, g, jsonify, redirect, render_template,
                   request, session, url_for)
from werkzeug.exceptions import BadRequest
from werkzeug.security import check_password_hash, generate_password_hash

# --------------------------------------------------------------------------
# Konfigurasi (SEMUA dari environment variable)
# --------------------------------------------------------------------------
app = Flask(__name__)
logging.basicConfig(level=logging.INFO,
                    format="%(asctime)s %(levelname)s %(message)s")

DB_PATH = os.environ.get("DB_PATH", os.path.join(os.path.dirname(__file__), "data", "pengaduan.db"))

_secret = os.environ.get("SECRET_KEY")
if not _secret:
    # Tidak ada secret yang ditulis di kode: bila env kosong, buat acak (sesi reset saat restart)
    _secret = secrets.token_hex(32)
    app.logger.warning("SECRET_KEY tidak diset; memakai kunci acak sementara.")

app.config.update(
    SECRET_KEY=_secret,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "0") == "1",
    PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),
    MAX_CONTENT_LENGTH=64 * 1024,
)

STATUSES = ["Baru", "Diproses", "Selesai", "Ditolak"]
CATEGORIES = ["Fasilitas", "Akademik", "Layanan", "Keamanan", "Lainnya"]
PRIORITIES = ["Rendah", "Sedang", "Tinggi"]

MAX_FAILED = 5          # percobaan login gagal
LOCK_SECONDS = 300      # durasi penguncian (detik)
_failed = {}            # {(ip, username): [timestamp, ...]}

# --------------------------------------------------------------------------
# Database
# --------------------------------------------------------------------------
SCHEMA = """
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT UNIQUE NOT NULL,
  full_name TEXT NOT NULL,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL CHECK(role IN ('admin','user')),
  active INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS complaints(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id),
  title TEXT NOT NULL,
  category TEXT NOT NULL,
  priority TEXT NOT NULL,
  description TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'Baru',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS responses(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  complaint_id INTEGER NOT NULL REFERENCES complaints(id) ON DELETE CASCADE,
  admin_id INTEGER NOT NULL REFERENCES users(id),
  message TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_log(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL,
  username TEXT,
  action TEXT NOT NULL,
  ip TEXT,
  detail TEXT
);
"""


def now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def audit(action, detail="", username=None):
    """Catat aktivitas penting (monitoring/logging ala Zero Trust)."""
    uname = username or (g.user["username"] if g.get("user") else "-")
    ip = request.remote_addr
    get_db().execute("INSERT INTO audit_log(ts,username,action,ip,detail) VALUES(?,?,?,?,?)",
                     (now(), uname, action, ip, detail))
    get_db().commit()
    app.logger.info("AUDIT user=%s action=%s ip=%s detail=%s", uname, action, ip, detail)


def init_db():
    os.makedirs(os.path.dirname(DB_PATH) or ".", exist_ok=True)
    db = sqlite3.connect(DB_PATH)
    db.row_factory = sqlite3.Row
    db.executescript(SCHEMA)

    def ensure_user(username, full_name, password, role):
        if db.execute("SELECT 1 FROM users WHERE username=?", (username,)).fetchone():
            return
        db.execute("INSERT INTO users(username,full_name,password_hash,role,created_at) VALUES(?,?,?,?,?)",
                   (username, full_name, generate_password_hash(password), role, now()))

    admin_pw = os.environ.get("ADMIN_PASSWORD")
    if not admin_pw:
        admin_pw = secrets.token_urlsafe(12)
        app.logger.warning("ADMIN_PASSWORD tidak diset. Password admin sementara: %s", admin_pw)
    ensure_user(os.environ.get("ADMIN_USERNAME", "admin"), "Administrator", admin_pw, "admin")

    user_pw = os.environ.get("USER_PASSWORD")
    if user_pw:
        ensure_user(os.environ.get("USER_USERNAME", "budi"), "Budi Santoso", user_pw, "user")
    db.commit()

    if os.environ.get("SEED_DEMO", "0") == "1":
        seed_demo(db)
    db.close()


def seed_demo(db):
    """Data contoh agar dashboard terlihat hidup (hanya bila tabel masih kosong)."""
    if db.execute("SELECT COUNT(*) FROM complaints").fetchone()[0]:
        return
    admin = db.execute("SELECT id FROM users WHERE role='admin' LIMIT 1").fetchone()
    owner = db.execute("SELECT id FROM users WHERE role='user' LIMIT 1").fetchone()
    if not owner:
        return
    samples = [
        ("AC ruang kuliah B-204 tidak dingin", "Fasilitas", "Sedang", "Diproses",
         "Sudah dua minggu AC di ruang B-204 hanya mengeluarkan angin biasa sehingga ruangan sangat panas saat kuliah siang."),
        ("Wi-Fi perpustakaan sering terputus", "Layanan", "Tinggi", "Baru",
         "Koneksi Wi-Fi di lantai 2 perpustakaan terputus setiap 10-15 menit, mengganggu pengerjaan tugas daring."),
        ("Nilai UTS belum muncul di portal", "Akademik", "Tinggi", "Selesai",
         "Nilai UTS mata kuliah Basis Data belum tampil di portal akademik padahal sudah lewat batas pengumuman."),
        ("Lampu parkiran belakang mati", "Keamanan", "Tinggi", "Diproses",
         "Tiga lampu di area parkir belakang mati sehingga rawan pada malam hari."),
        ("Kursi laboratorium rusak", "Fasilitas", "Rendah", "Baru",
         "Beberapa kursi di Lab Komputer 3 patah sandarannya dan membahayakan."),
        ("Permintaan penambahan jadwal konsultasi", "Akademik", "Rendah", "Ditolak",
         "Mohon jadwal konsultasi dosen wali ditambah pada hari Jumat."),
    ]
    for i, (t, c, p, s, d) in enumerate(samples):
        ts = (datetime.now(timezone.utc) - timedelta(days=len(samples) - i, hours=i)).strftime("%Y-%m-%d %H:%M:%S")
        cur = db.execute("INSERT INTO complaints(user_id,title,category,priority,description,status,created_at,updated_at) "
                         "VALUES(?,?,?,?,?,?,?,?)", (owner["id"], t, c, p, d, s, ts, ts))
        if s in ("Diproses", "Selesai", "Ditolak") and admin:
            msg = {"Diproses": "Laporan diterima dan sedang ditangani tim terkait.",
                   "Selesai": "Masalah telah diperbaiki. Terima kasih atas laporannya.",
                   "Ditolak": "Permintaan belum dapat dipenuhi pada semester ini."}[s]
            db.execute("INSERT INTO responses(complaint_id,admin_id,message,created_at) VALUES(?,?,?,?)",
                       (cur.lastrowid, admin["id"], msg, ts))
    db.commit()


# --------------------------------------------------------------------------
# Keamanan: CSRF, header, sesi
# --------------------------------------------------------------------------
def csrf_token():
    if "_csrf" not in session:
        session["_csrf"] = secrets.token_hex(16)
    return session["_csrf"]


app.jinja_env.globals["csrf_token"] = csrf_token
app.jinja_env.globals.update(STATUSES=STATUSES, CATEGORIES=CATEGORIES, PRIORITIES=PRIORITIES)


@app.template_filter("wib")
def wib(value):
    try:
        dt = datetime.strptime(value, "%Y-%m-%d %H:%M:%S") + timedelta(hours=7)
        return dt.strftime("%d %b %Y, %H:%M")
    except (TypeError, ValueError):
        return value


@app.before_request
def load_user_and_check_csrf():
    g.user = None
    uid = session.get("uid")
    if uid:
        user = get_db().execute("SELECT * FROM users WHERE id=? AND active=1", (uid,)).fetchone()
        if user:
            g.user = user
        else:
            session.clear()
    if request.method == "POST":
        sent = request.form.get("_csrf", "")
        if not sent or not secrets.compare_digest(sent, session.get("_csrf", "")):
            abort(400, "Token CSRF tidak valid. Muat ulang halaman lalu coba lagi.")


@app.after_request
def security_headers(resp):
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
        "frame-ancestors 'none'; form-action 'self'; base-uri 'self'")
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Referrer-Policy"] = "same-origin"
    resp.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    resp.headers.pop("Server", None)
    if g.get("user"):
        resp.headers["Cache-Control"] = "no-store"
    return resp


# --------------------------------------------------------------------------
# Authentication & Authorization (decorator)
# --------------------------------------------------------------------------
def login_required(view):
    @wraps(view)
    def wrapped(*a, **kw):
        if not g.user:
            if request.path.startswith("/api/"):
                return jsonify(error="unauthenticated"), 401
            flash("Silakan login terlebih dahulu.", "warn")
            return redirect(url_for("login", next=request.path))
        return view(*a, **kw)
    return wrapped


def admin_required(view):
    @wraps(view)
    @login_required
    def wrapped(*a, **kw):
        if g.user["role"] != "admin":
            audit("ACCESS_DENIED", f"{request.method} {request.path}")
            if request.path.startswith("/api/"):
                return jsonify(error="forbidden"), 403
            abort(403)
        return view(*a, **kw)
    return wrapped


def safe_next(target):
    return target if target and target.startswith("/") and not target.startswith("//") else None


def is_locked(key):
    ts = [t for t in _failed.get(key, []) if time.time() - t < LOCK_SECONDS]
    _failed[key] = ts
    return len(ts) >= MAX_FAILED


# --------------------------------------------------------------------------
# Routes: auth
# --------------------------------------------------------------------------
@app.route("/")
def index():
    return redirect(url_for("dashboard" if g.user else "login"))


@app.route("/health")
def health():
    return jsonify(status="ok")


@app.route("/login", methods=["GET", "POST"])
def login():
    if g.user:
        return redirect(url_for("dashboard"))
    if request.method == "POST":
        username = request.form.get("username", "").strip()[:50]
        password = request.form.get("password", "")
        key = (request.remote_addr, username.lower())
        if is_locked(key):
            audit("LOGIN_LOCKED", username, username=username)
            abort(429)
        user = get_db().execute("SELECT * FROM users WHERE username=? AND active=1", (username,)).fetchone()
        ok = check_password_hash(user["password_hash"] if user else generate_password_hash("dummy"), password)
        if user and ok:
            _failed.pop(key, None)
            nxt = safe_next(request.args.get("next"))
            session.clear()                  # cegah session fixation
            session.permanent = True
            session["uid"] = user["id"]
            g.user = user
            audit("LOGIN_SUCCESS", f"role={user['role']}")
            return redirect(nxt or url_for("dashboard"))
        _failed.setdefault(key, []).append(time.time())
        audit("LOGIN_FAILED", username, username=username or "-")
        flash("Username atau password salah.", "error")
    return render_template("login.html")


@app.route("/register", methods=["GET", "POST"])
def register():
    if g.user:
        return redirect(url_for("dashboard"))
    if request.method == "POST":
        username = request.form.get("username", "").strip().lower()
        full_name = request.form.get("full_name", "").strip()
        pw = request.form.get("password", "")
        errors = []
        if not (3 <= len(username) <= 30) or not username.replace("_", "").replace(".", "").isalnum():
            errors.append("Username 3-30 karakter (huruf, angka, titik, underscore).")
        if not (2 <= len(full_name) <= 60):
            errors.append("Nama lengkap 2-60 karakter.")
        if len(pw) < 8 or not any(c.isalpha() for c in pw) or not any(c.isdigit() for c in pw):
            errors.append("Password minimal 8 karakter dan mengandung huruf serta angka.")
        if not errors and get_db().execute("SELECT 1 FROM users WHERE username=?", (username,)).fetchone():
            errors.append("Username sudah dipakai.")
        if errors:
            for e in errors:
                flash(e, "error")
        else:
            # Role SELALU 'user' (least privilege) - tidak bisa dipilih dari form
            get_db().execute("INSERT INTO users(username,full_name,password_hash,role,created_at) VALUES(?,?,?,?,?)",
                             (username, full_name, generate_password_hash(pw), "user", now()))
            get_db().commit()
            audit("REGISTER", username, username=username)
            flash("Akun berhasil dibuat. Silakan login.", "ok")
            return redirect(url_for("login"))
    return render_template("register.html")


@app.route("/logout", methods=["POST"])
@login_required
def logout():
    audit("LOGOUT")
    session.clear()
    flash("Anda telah keluar.", "ok")
    return redirect(url_for("login"))


# --------------------------------------------------------------------------
# Routes: dashboard & pengaduan
# --------------------------------------------------------------------------
def scope_clause():
    """Admin melihat semua data, user hanya miliknya (least privilege)."""
    if g.user["role"] == "admin":
        return "1=1", ()
    return "c.user_id = ?", (g.user["id"],)


def get_stats():
    where, params = scope_clause()
    db = get_db()
    by_status = {s: 0 for s in STATUSES}
    for r in db.execute(f"SELECT status, COUNT(*) n FROM complaints c WHERE {where} GROUP BY status", params):
        by_status[r["status"]] = r["n"]
    by_cat = {c: 0 for c in CATEGORIES}
    for r in db.execute(f"SELECT category, COUNT(*) n FROM complaints c WHERE {where} GROUP BY category", params):
        by_cat[r["category"]] = r["n"]
    return {"total": sum(by_status.values()), "by_status": by_status, "by_category": by_cat}


@app.route("/dashboard")
@login_required
def dashboard():
    where, params = scope_clause()
    recent = get_db().execute(
        f"SELECT c.*, u.full_name FROM complaints c JOIN users u ON u.id=c.user_id "
        f"WHERE {where} ORDER BY c.id DESC LIMIT 5", params).fetchall()
    return render_template("dashboard.html", stats=get_stats(), recent=recent)


@app.route("/complaints")
@login_required
def complaints():
    where, params = scope_clause()
    q = request.args.get("q", "").strip()[:80]
    status = request.args.get("status", "")
    sql = f"SELECT c.*, u.full_name FROM complaints c JOIN users u ON u.id=c.user_id WHERE {where}"
    params = list(params)
    if status in STATUSES:
        sql += " AND c.status=?"
        params.append(status)
    if q:
        sql += " AND (c.title LIKE ? OR c.description LIKE ?)"
        params += [f"%{q}%", f"%{q}%"]
    rows = get_db().execute(sql + " ORDER BY c.id DESC", params).fetchall()
    return render_template("complaints.html", rows=rows, q=q, status=status)


@app.route("/complaints/new", methods=["GET", "POST"])
@login_required
def complaint_new():
    if request.method == "POST":
        title = request.form.get("title", "").strip()
        desc = request.form.get("description", "").strip()
        cat = request.form.get("category", "")
        pri = request.form.get("priority", "")
        errors = []
        if not (5 <= len(title) <= 100):
            errors.append("Judul 5-100 karakter.")
        if not (10 <= len(desc) <= 2000):
            errors.append("Deskripsi 10-2000 karakter.")
        if cat not in CATEGORIES:
            errors.append("Kategori tidak valid.")
        if pri not in PRIORITIES:
            errors.append("Prioritas tidak valid.")
        if errors:
            for e in errors:
                flash(e, "error")
            return render_template("complaint_new.html", form=request.form), 400
        t = now()
        cur = get_db().execute(
            "INSERT INTO complaints(user_id,title,category,priority,description,status,created_at,updated_at) "
            "VALUES(?,?,?,?,?,?,?,?)", (g.user["id"], title, cat, pri, desc, "Baru", t, t))
        get_db().commit()
        audit("COMPLAINT_CREATE", f"id={cur.lastrowid}")
        flash("Pengaduan berhasil dikirim.", "ok")
        return redirect(url_for("complaint_detail", cid=cur.lastrowid))
    return render_template("complaint_new.html", form={})


def load_complaint(cid):
    c = get_db().execute("SELECT c.*, u.full_name, u.username FROM complaints c "
                         "JOIN users u ON u.id=c.user_id WHERE c.id=?", (cid,)).fetchone()
    if not c:
        abort(404)
    # Otorisasi tingkat objek: user hanya boleh membuka pengaduan miliknya
    if g.user["role"] != "admin" and c["user_id"] != g.user["id"]:
        audit("ACCESS_DENIED", f"complaint id={cid}")
        abort(403)
    return c


@app.route("/complaints/<int:cid>")
@login_required
def complaint_detail(cid):
    c = load_complaint(cid)
    resp = get_db().execute("SELECT r.*, u.full_name FROM responses r JOIN users u ON u.id=r.admin_id "
                            "WHERE r.complaint_id=? ORDER BY r.id", (cid,)).fetchall()
    return render_template("complaint_detail.html", c=c, responses=resp)


@app.route("/complaints/<int:cid>/respond", methods=["POST"])
@admin_required
def complaint_respond(cid):
    load_complaint(cid)
    status = request.form.get("status", "")
    msg = request.form.get("message", "").strip()
    if status not in STATUSES:
        abort(400, "Status tidak valid.")
    if len(msg) > 1000:
        abort(400, "Tanggapan maksimal 1000 karakter.")
    db = get_db()
    db.execute("UPDATE complaints SET status=?, updated_at=? WHERE id=?", (status, now(), cid))
    if msg:
        db.execute("INSERT INTO responses(complaint_id,admin_id,message,created_at) VALUES(?,?,?,?)",
                   (cid, g.user["id"], msg, now()))
    db.commit()
    audit("COMPLAINT_UPDATE", f"id={cid} status={status}")
    flash("Pengaduan diperbarui.", "ok")
    return redirect(url_for("complaint_detail", cid=cid))


@app.route("/complaints/<int:cid>/delete", methods=["POST"])
@admin_required
def complaint_delete(cid):
    load_complaint(cid)
    get_db().execute("DELETE FROM complaints WHERE id=?", (cid,))
    get_db().commit()
    audit("COMPLAINT_DELETE", f"id={cid}")
    flash("Pengaduan dihapus.", "ok")
    return redirect(url_for("complaints"))


# --------------------------------------------------------------------------
# Routes: admin & API
# --------------------------------------------------------------------------
@app.route("/admin")
@admin_required
def admin_panel():
    db = get_db()
    users = db.execute("SELECT u.*, (SELECT COUNT(*) FROM complaints c WHERE c.user_id=u.id) AS n "
                       "FROM users u ORDER BY u.id").fetchall()
    logs = db.execute("SELECT * FROM audit_log ORDER BY id DESC LIMIT 25").fetchall()
    return render_template("admin.html", users=users, logs=logs, stats=get_stats())


@app.route("/admin/users/<int:uid>/toggle", methods=["POST"])
@admin_required
def admin_toggle_user(uid):
    if uid == g.user["id"]:
        abort(400, "Tidak dapat menonaktifkan akun sendiri.")
    u = get_db().execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
    if not u:
        abort(404)
    get_db().execute("UPDATE users SET active=? WHERE id=?", (0 if u["active"] else 1, uid))
    get_db().commit()
    audit("USER_TOGGLE", f"user={u['username']} active={0 if u['active'] else 1}")
    flash(f"Akun {u['username']} {'dinonaktifkan' if u['active'] else 'diaktifkan'}.", "ok")
    return redirect(url_for("admin_panel"))


@app.route("/api/stats")
@login_required
def api_stats():
    return jsonify(role=g.user["role"], **get_stats())


@app.route("/api/complaints")
@admin_required
def api_complaints():
    rows = get_db().execute("SELECT id,title,category,priority,status,created_at FROM complaints ORDER BY id DESC").fetchall()
    return jsonify([dict(r) for r in rows])


# --------------------------------------------------------------------------
# Error handler
# --------------------------------------------------------------------------
ERRORS = {
    400: ("Permintaan tidak valid", "Permintaan Anda tidak dapat diproses."),
    403: ("ACCESS DENIED", "Anda tidak memiliki hak akses ke halaman ini. Aktivitas ini dicatat di audit log."),
    404: ("Halaman tidak ditemukan", "Halaman yang Anda cari tidak ada."),
    413: ("Data terlalu besar", "Ukuran permintaan melebihi batas."),
    429: ("Terlalu banyak percobaan", "Akun dikunci sementara selama 5 menit karena terlalu banyak login gagal."),
}


@app.errorhandler(400)
@app.errorhandler(403)
@app.errorhandler(404)
@app.errorhandler(413)
@app.errorhandler(429)
def handle_error(e):
    title, text = ERRORS[e.code]
    if e.code == 400 and e.description != BadRequest.description:
        text = e.description   # pesan khusus dari abort(400, "...")
    return render_template("error.html", code=e.code, title=title, text=text), e.code


init_db()

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False)
