import hmac
import os
import re
import sqlite3
import time
from contextlib import closing
from datetime import timedelta
from functools import wraps

from flask import Flask, abort, jsonify, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

app = Flask(__name__)
app.secret_key = os.environ.get("KASTARA_SECRET_KEY") or os.urandom(24).hex()
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax",
                  PERMANENT_SESSION_LIFETIME=timedelta(hours=8))

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.environ.get("KASTARA_DB") or os.path.join(BASE_DIR, "kastara.db")

# Akun staf. Ganti lewat environment variable sebelum dipakai sungguhan.
STAFF = {
    "bendahara": {
        "user": os.environ.get("KASTARA_ADMIN_USER", "bendahara"),
        "password": os.environ.get("KASTARA_TREASURER_PASSWORD", "bendahara123"),
        "name": os.environ.get("KASTARA_ADMIN_NAME", "Bendahara Kelas"),
        "label": "Bendahara", "home": "admin", "fallback": "BN",
    },
    "walikelas": {
        "user": os.environ.get("KASTARA_WALI_USER", "walikelas"),
        "password": os.environ.get("KASTARA_WALI_PASSWORD", "walikelas123"),
        "name": os.environ.get("KASTARA_WALI_NAME", "Wali Kelas"),
        "label": "Wali Kelas", "home": "walikelas_page", "fallback": "WK",
    },
}
RESERVED = {s["user"].casefold() for s in STAFF.values()} | {"admin", "bendahara", "walikelas"}
USERNAME_RE = re.compile(r"[A-Za-z0-9._-]{3,24}")
MIN_PASSWORD = 6
# Alamat halaman login staf bisa diganti supaya tidak mudah ditebak murid.
STAFF_LOGIN_PATH = "/" + (os.environ.get("KASTARA_STAFF_PATH", "/admin/login").strip().strip("/") or "admin/login")
DEMO_NAMES = {"alya": "Alya Putri", "bima": "Bima Pratama", "citra": "Citra Lestari", "dimas": "Dimas Saputra"}
DEMO_USERS = set(DEMO_NAMES)
FAILS = {}  # kunci percobaan -> daftar waktu login yang gagal
DUMMY_HASH = generate_password_hash("kastara-dummy")  # menyamakan waktu respons


# ---------- Database akun anggota ----------
def db():
    con = sqlite3.connect(DB_PATH)
    con.row_factory = sqlite3.Row
    return con


def init_db():
    with closing(db()) as con, con:
        con.execute("""CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            username_key TEXT NOT NULL UNIQUE,
            full_name TEXT NOT NULL,
            password_hash TEXT NOT NULL,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)""")
        cols = {r["name"] for r in con.execute("PRAGMA table_info(users)")}
        if "recovery_hash" not in cols:  # kolom lama (kode pemulihan) dibiarkan agar database lama tetap kompatibel
            con.execute("ALTER TABLE users ADD COLUMN recovery_hash TEXT")


init_db()


def find_user(username):
    with closing(db()) as con:
        return con.execute("SELECT * FROM users WHERE username_key = ?", (username.casefold(),)).fetchone()


def create_user(username, full_name, password):
    try:
        with closing(db()) as con, con:
            con.execute("INSERT INTO users (username, username_key, full_name, password_hash) VALUES (?, ?, ?, ?)",
                        (username, username.casefold(), full_name, generate_password_hash(password)))
        return True
    except sqlite3.IntegrityError:
        return False


def find_by_name(text):
    """Cari akun lewat nama lengkap (jaga-jaga bila anggota mengetik nama, bukan username)."""
    key = " ".join(text.split()).casefold()
    with closing(db()) as con:
        rows = con.execute("SELECT * FROM users").fetchall()
    hits = [r for r in rows if " ".join(r["full_name"].split()).casefold() == key]
    return hits[0] if len(hits) == 1 else None


def reset_password(username, new_password):
    """Buat password baru. Akun belum ada tetapi anggota bawaan kelas -> akunnya dibuatkan.
    Mengembalikan data akun, atau None bila nama pengguna tidak dikenal."""
    user = find_user(username) if USERNAME_RE.fullmatch(username) else find_by_name(username)
    if not user and username.casefold() in DEMO_NAMES:
        if create_user(username.casefold(), DEMO_NAMES[username.casefold()], new_password):
            return find_user(username)
        return None
    if not user:
        user = find_by_name(username)
    if not user:
        return None
    with closing(db()) as con, con:
        con.execute("UPDATE users SET password_hash = ? WHERE id = ?", (generate_password_hash(new_password), user["id"]))
    return user


def delete_user(username):
    with closing(db()) as con, con:
        return con.execute("DELETE FROM users WHERE username_key = ?", (username.casefold(),)).rowcount > 0


# ---------- Util ----------
def initials(name, fallback="A"):
    return "".join(p[0] for p in name.split()[:2]).upper() or fallback


def email_for(username):
    key = username.casefold()
    return f"{key}@{'example.com' if key in DEMO_USERS else 'kastara.local'}"


def too_many_fails(key):
    now = time.time()
    FAILS[key] = [t for t in FAILS.get(key, []) if now - t < 300]
    return len(FAILS[key]) >= 5


def fail(key):
    FAILS.setdefault(key, []).append(time.time())


def staff_home(role):
    return url_for(STAFF[role]["home"])


def login_required(view):
    @wraps(view)
    def wrapper(*a, **kw):
        if session.get("role") not in ("bendahara", "walikelas", "anggota"):
            return redirect(url_for("login"))
        return view(*a, **kw)
    return wrapper


def role_required(*roles):
    def deco(view):
        @wraps(view)
        def wrapper(*a, **kw):
            if session.get("role") not in roles:
                abort(404)  # jangan memberi tahu murid bahwa halaman ini ada
            return view(*a, **kw)
        return wrapper
    return deco


@app.after_request
def no_cache(response):
    response.headers["Cache-Control"] = "no-store"
    return response


def member_page(email, name, username, preview, template="anggota.html", **extra):
    back = staff_home(session["role"]) if preview else ""
    q = {"u": username, "n": name, "e": email} if preview else {}
    return render_template(template, email=email, member_name=name, username=username,
                           initials=initials(name), preview=preview, back_url=back,
                           home_url=url_for("admin_preview", **q) if preview else url_for("dashboard"),
                           ann_url=url_for("announcements_page", **q), account_url=url_for("account_page"), **extra)


def staff_page(role):
    info = STAFF[role]
    return render_template("dashboard.html", username=session["username"], role=role,
                           role_label=info["label"], display_name=session["full_name"],
                           initials=initials(session["full_name"], info["fallback"]))


# ---------- Halaman ----------
@app.route("/")
@login_required
def dashboard():
    if session["role"] in STAFF:
        return redirect(staff_home(session["role"]))
    return member_page(session["email"], session["full_name"], session["username"], False)


@app.route("/akun", methods=["GET", "POST"])
@login_required
def account_page():
    """Pengaturan akun anggota: profil, tampilan, dan password."""
    if session["role"] in STAFF:
        return redirect(staff_home(session["role"]))
    error = notice = None
    action = request.form.get("action", "password")
    user = find_user(session["username"])
    if request.method == "POST" and action == "profile":
        full_name = " ".join(request.form.get("full_name", "").split())[:60]
        if len(full_name) < 2:
            error = "Nama lengkap minimal 2 karakter."
        elif user:
            with closing(db()) as con, con:
                con.execute("UPDATE users SET full_name = ? WHERE id = ?", (full_name, user["id"]))
            session["full_name"] = full_name
            notice = "Nama berhasil diperbarui."
    elif request.method == "POST":
        current = request.form.get("current", "")
        new = request.form.get("password", "")
        confirm = request.form.get("confirm", "")
        key = f"p|{request.remote_addr or '?'}|{session['username'].casefold()}"
        if not (current and new and confirm):
            error = "Lengkapi semua kolom terlebih dahulu."
        elif too_many_fails(key):
            error = "Terlalu banyak percobaan. Coba lagi dalam 5 menit."
        elif not user or not check_password_hash(user["password_hash"], current):
            fail(key)
            error = "Password saat ini salah."
        elif len(new) < MIN_PASSWORD:
            error = f"Password baru minimal {MIN_PASSWORD} karakter."
        elif new != confirm:
            error = "Konfirmasi password baru tidak sama."
        elif new == current:
            error = "Password baru harus berbeda dari password saat ini."
        else:
            FAILS.pop(key, None)
            with closing(db()) as con, con:
                con.execute("UPDATE users SET password_hash = ? WHERE id = ?", (generate_password_hash(new), user["id"]))
            notice = "Password berhasil diubah. Gunakan password baru saat masuk berikutnya."
    joined = ""
    return member_page(session["email"], session["full_name"], session["username"], False, "akun.html",
                       error=error, notice=notice, form_action=action if request.method == "POST" else "",
                       min_password=MIN_PASSWORD, joined=joined)


@app.route("/admin")
@role_required("bendahara")
def admin():
    return staff_page("bendahara")


@app.route("/walikelas")
@role_required("walikelas")
def walikelas_page():
    return staff_page("walikelas")


EMAIL_RE = re.compile(r"[^@\s]{1,64}@[^@\s]{1,120}")


def preview_target():
    """Data anggota yang dilihat staf. Dibuat longgar agar semua anggota (termasuk yang ditambah
    bendahara dengan email asli) bisa dibuka; nilainya hanya ditampilkan, tidak dipakai untuk akses."""
    username = " ".join(request.args.get("u", "").split())[:60]
    name = " ".join(request.args.get("n", "").split())[:60]
    email = request.args.get("e", "").strip()[:190]
    if not (username or name or email):
        return None
    if not EMAIL_RE.fullmatch(email):
        email = email_for(re.sub(r"[^A-Za-z0-9._-]", "", username) or "anggota")
    username = username or email.split("@")[0]
    return username, (name or username), email


@app.route("/admin/preview")
@role_required("bendahara", "walikelas")
def admin_preview():
    """Staf melihat halaman anggota (hanya lihat, tanpa bisa mengirim pembayaran)."""
    target = preview_target()
    if not target:
        return redirect(staff_home(session["role"]))
    return member_page(target[2], target[1], target[0], True)


@app.route("/pengumuman")
@login_required
def announcements_page():
    """Halaman informasi pengumuman untuk anggota (staf bisa melihatnya lewat mode pratinjau)."""
    if session["role"] in STAFF:
        target = preview_target()
        if not target:
            return redirect(staff_home(session["role"]))
        return member_page(target[2], target[1], target[0], True, "pengumuman.html")
    return member_page(session["email"], session["full_name"], session["username"], False, "pengumuman.html")


def start_member_session(user):
    session.clear()
    session.permanent = True
    session.update(role="anggota", username=user["username"], full_name=user["full_name"],
                   email=email_for(user["username"]))


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET" and session.get("role"):
        return redirect(url_for("dashboard"))
    mode = request.values.get("mode", "login")
    mode = mode if mode in ("login", "register", "reset") else "login"
    error, notice, form = None, None, {"username": "", "full_name": ""}
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        form["username"] = username
        if mode == "register":
            full_name = " ".join(request.form.get("full_name", "").split())[:60]
            form["full_name"] = full_name
            confirm = request.form.get("confirm", "")
            if not (username and full_name and password and confirm):
                error = "Lengkapi semua data terlebih dahulu."
            elif len(full_name) < 2:
                error = "Nama lengkap terlalu pendek."
            elif "@" in username:
                error = "Gunakan nama pengguna, bukan alamat email."
            elif not USERNAME_RE.fullmatch(username):
                error = "Nama pengguna harus 3-24 karakter: huruf, angka, titik, garis bawah, atau strip."
            elif username.casefold() in RESERVED:
                error = "Nama pengguna ini tidak dapat dipakai. Pilih yang lain."
            elif len(password) < MIN_PASSWORD:
                error = f"Password minimal {MIN_PASSWORD} karakter."
            elif password != confirm:
                error = "Konfirmasi password tidak sama."
            elif not create_user(username, full_name, password):
                error = "Nama pengguna sudah dipakai. Pilih yang lain."
            else:
                start_member_session(find_user(username))
                return redirect(url_for("dashboard"))
        elif mode == "reset":
            confirm = request.form.get("confirm", "")
            key = f"r|{request.remote_addr or '?'}"
            if not (username and password and confirm):
                error = "Lengkapi semua data terlebih dahulu."
            elif too_many_fails(key):
                error = "Terlalu banyak percobaan. Coba lagi dalam 5 menit."
            elif len(password) < MIN_PASSWORD:
                error = f"Password baru minimal {MIN_PASSWORD} karakter."
            elif password != confirm:
                error = "Konfirmasi password tidak sama."
            else:
                user = reset_password(username, password)
                if user:
                    FAILS.pop(key, None)
                    FAILS.pop(f"m|{request.remote_addr or '?'}|{user['username'].casefold()}", None)
                    start_member_session(user)  # setelah password baru dibuat, langsung masuk ke akunnya
                    return redirect(url_for("dashboard"))
                fail(key)
                error = "Nama pengguna tidak ditemukan. Isi dengan nama pengguna (bukan email), atau daftar akun baru."
        else:
            key = f"m|{request.remote_addr or '?'}|{username.casefold()}"
            if not (username and password):
                error = "Isi nama pengguna dan password."
            elif too_many_fails(key):
                error = "Terlalu banyak percobaan. Coba lagi dalam 5 menit."
            else:
                user = find_user(username) if USERNAME_RE.fullmatch(username) else None
                ok = check_password_hash(user["password_hash"] if user else DUMMY_HASH, password)
                if user and ok:
                    FAILS.pop(key, None)
                    start_member_session(user)
                    return redirect(url_for("dashboard"))
                fail(key)
                error = "Nama pengguna atau password salah."
    return render_template("login.html", error=error, notice=notice, mode=mode, form=form,
                           min_password=MIN_PASSWORD)


@app.route(STAFF_LOGIN_PATH, methods=["GET", "POST"], endpoint="admin_login")
def admin_login():
    """Satu form untuk semua staf: peran ditentukan oleh akun yang cocok, bukan pilihan di layar."""
    if request.method == "GET" and session.get("role") in STAFF:
        return redirect(staff_home(session["role"]))
    error, key = None, f"s|{request.remote_addr or '?'}"
    if request.method == "POST":
        username = request.form.get("username", "").strip().encode()
        password = request.form.get("password", "").encode()
        if too_many_fails(key):
            error = "Terlalu banyak percobaan. Coba lagi dalam 5 menit."
        else:
            matched = None
            for role, info in STAFF.items():  # periksa semua agar waktu respons tetap seragam
                good = (hmac.compare_digest(username, info["user"].encode())
                        & hmac.compare_digest(password, info["password"].encode()))
                matched = role if good else matched
            if matched:
                FAILS.pop(key, None)
                session.clear()
                session.permanent = True
                session.update(role=matched, username=STAFF[matched]["user"], full_name=STAFF[matched]["name"])
                return redirect(staff_home(matched))
            fail(key)
            error = "Username atau password salah."
    return render_template("admin_login.html", error=error)


@app.route("/verify-password", methods=["POST"])
@role_required("anggota")
def verify_password():
    """Konfirmasi password KASTARA sebelum anggota mengirim pembayaran."""
    if request.headers.get("X-Requested-With") != "kastara":
        abort(400)
    password = str((request.get_json(silent=True) or {}).get("password", ""))
    key = f"v|{request.remote_addr or '?'}|{session.get('username', '').casefold()}"
    if too_many_fails(key):
        return jsonify(ok=False, message="Terlalu banyak percobaan. Coba lagi dalam 5 menit."), 429
    user = find_user(session["username"])
    if not password or not user or not check_password_hash(user["password_hash"], password):
        fail(key)
        return jsonify(ok=False, message="Password salah. Pembayaran belum dikirim."), 403
    FAILS.pop(key, None)
    return jsonify(ok=True)


@app.route("/logout", methods=["GET", "POST"])
def logout():
    """Keluar harus dikonfirmasi dengan password agar akun tidak bisa ditutup oleh orang lain
    yang kebetulan memegang perangkatnya. Tautan biasa (GET) hanya mengarah kembali ke beranda."""
    role = session.get("role")
    if role not in ("bendahara", "walikelas", "anggota"):
        return redirect(url_for("login"))
    if request.method == "GET":
        return redirect(url_for("dashboard"))
    if request.headers.get("X-Requested-With") != "kastara":
        abort(400)
    password = str((request.get_json(silent=True) or {}).get("password", ""))
    key = f"o|{request.remote_addr or '?'}|{session.get('username', '').casefold()}"
    if too_many_fails(key):
        return jsonify(ok=False, message="Terlalu banyak percobaan. Coba lagi dalam 5 menit."), 429
    if not password:
        return jsonify(ok=False, message="Masukkan password untuk keluar."), 400
    if role in STAFF:
        good = hmac.compare_digest(password.encode(), STAFF[role]["password"].encode())
    else:
        user = find_user(session["username"])
        good = check_password_hash(user["password_hash"], password) if user else True  # akun sudah dihapus: biarkan keluar
    if not good:
        fail(key)
        return jsonify(ok=False, message="Password salah. Anda belum keluar."), 403
    FAILS.pop(key, None)
    session.clear()
    return jsonify(ok=True, redirect=url_for("admin_login" if role in STAFF else "login"))


if __name__ == "__main__":
    for _role, _info in STAFF.items():
        if _info["password"] in ("bendahara123", "walikelas123") or _info["password"].upper().startswith("GANTI"):
            print(f"PERINGATAN: password {_info['label']} masih bawaan. Ganti di file 'Jalankan KASTARA.bat' sebelum dipakai murid.")
    print(f"Halaman login staf: http://127.0.0.1:5001{STAFF_LOGIN_PATH}")
    app.run(host="127.0.0.1", port=5001, debug=False)
