r"""SecureCloud Pro - secure encrypted file storage with email-OTP login,
per-user access control, activity logging and anomaly detection (demo).

Run:  .\.venv\Scripts\python.exe app.py      then open http://127.0.0.1:5000
"""
import hashlib
import hmac
import io
import os
import re
import secrets
import sqlite3
import threading
import time
import uuid
from datetime import datetime, timedelta
from functools import wraps
from pathlib import Path

from flask import (Flask, abort, flash, g, redirect, render_template, request,
                   send_file, session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

import anomaly
import crypto_store
import mailer

BASE_DIR = Path(__file__).resolve().parent
ALLOWED_EXT = {"txt", "pdf", "png", "jpg", "jpeg", "gif", "doc", "docx", "xls",
               "xlsx", "ppt", "pptx", "csv", "zip", "md"}
DUMMY_HASH = generate_password_hash("not-a-real-password")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

# event code -> (label, category, tone, icon)
EVENT_META = {
    "register": ("Account created", "auth", "info", "key"),
    "otp_sent": ("Verification code sent", "auth", "info", "key"),
    "otp_send_failed": ("OTP email failed", "auth", "warn", "alert-triangle"),
    "login_success": ("Signed in", "auth", "ok", "check-circle"),
    "login_failed": ("Failed sign-in", "alerts", "bad", "alert-triangle"),
    "login_blocked": ("Sign-in blocked (locked)", "alerts", "bad", "alert-triangle"),
    "account_locked": ("Account locked", "alerts", "bad", "lock"),
    "otp_failed": ("Wrong verification code", "alerts", "bad", "alert-triangle"),
    "otp_expired": ("Verification code expired", "auth", "warn", "clock"),
    "logout": ("Signed out", "auth", "info", "log-out"),
    "upload": ("File encrypted & uploaded", "files", "ok", "upload-cloud"),
    "upload_rejected": ("Upload rejected", "files", "warn", "alert-triangle"),
    "download": ("File decrypted & downloaded", "files", "info", "download"),
    "delete": ("File deleted", "files", "info", "trash"),
    "unauthorized_download": ("Unauthorized access blocked", "alerts", "bad", "shield"),
    "unauthorized_delete": ("Unauthorized delete blocked", "alerts", "bad", "shield"),
    "integrity_failure": ("Integrity check failed", "alerts", "bad", "alert-triangle"),
    "storage_missing": ("Stored file missing", "alerts", "warn", "alert-triangle"),
    "tamper_test": ("Tamper test executed", "files", "info", "shield"),
    "password_reset_requested": ("Password reset requested", "auth", "info", "key"),
    "password_reset": ("Password changed via reset", "auth", "ok", "key"),
    "reset_failed": ("Wrong or expired reset code", "alerts", "bad", "alert-triangle"),
    "alerts_toggle": ("Email alert preference changed", "auth", "info", "bell"),
    "admin_disable": ("Admin disabled an account", "admin", "warn", "shield"),
    "admin_enable": ("Admin re-enabled an account", "admin", "info", "shield"),
    "admin_unlock": ("Admin unlocked an account", "admin", "info", "unlock"),
    "unauthorized_admin": ("Unauthorized admin access blocked", "alerts", "bad", "shield"),
}


def event_meta(event):
    label, cat, tone, icon = EVENT_META.get(event, (event.replace("_", " ").capitalize(), "other", "info", "activity"))
    return {"label": label, "cat": cat, "tone": tone, "icon": icon}


# columns added after the first release: older databases are upgraded automatically
MIGRATIONS = [
    ("users", "role", "TEXT NOT NULL DEFAULT 'user'"),
    ("users", "disabled", "INTEGER NOT NULL DEFAULT 0"),
    ("users", "alerts_enabled", "INTEGER NOT NULL DEFAULT 1"),
    ("otps", "purpose", "TEXT NOT NULL DEFAULT 'login'"),
]

SCHEMA = """
CREATE TABLE IF NOT EXISTS users(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    failed_logins INTEGER NOT NULL DEFAULT 0,
    locked_until INTEGER NOT NULL DEFAULT 0,
    role TEXT NOT NULL DEFAULT 'user',
    disabled INTEGER NOT NULL DEFAULT 0,
    alerts_enabled INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS otps(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id),
    code_hash TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    used INTEGER NOT NULL DEFAULT 0,
    purpose TEXT NOT NULL DEFAULT 'login'
);
CREATE TABLE IF NOT EXISTS files(
    id TEXT PRIMARY KEY,
    owner_id INTEGER NOT NULL REFERENCES users(id),
    original_name TEXT NOT NULL,
    stored_name TEXT NOT NULL,
    size INTEGER NOT NULL,
    sha256 TEXT NOT NULL,
    wrapped_key BLOB NOT NULL,
    uploaded_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS logs(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER,
    email TEXT,
    event TEXT NOT NULL,
    detail TEXT,
    ip TEXT,
    ts INTEGER NOT NULL,
    simulated INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS alerts(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id),
    kind TEXT NOT NULL,
    subject TEXT NOT NULL,
    ts INTEGER NOT NULL,
    status TEXT NOT NULL DEFAULT 'queued',
    error TEXT
);
CREATE INDEX IF NOT EXISTS idx_alerts_user_ts ON alerts(user_id, ts);
CREATE INDEX IF NOT EXISTS idx_logs_user_ts ON logs(user_id, ts);
CREATE INDEX IF NOT EXISTS idx_files_owner ON files(owner_id);
"""


def load_env(path: Path):
    """Tiny .env loader (no extra dependency)."""
    if not path.exists():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


def now() -> int:
    return int(time.time())


def create_app(test_config=None):
    load_env(BASE_DIR / ".env")
    app = Flask(__name__)

    data_dir = Path(os.environ.get("SC_DATA_DIR", BASE_DIR / "data"))
    app.config.update(
        DATA_DIR=data_dir,
        MAX_CONTENT_LENGTH=10 * 1024 * 1024,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        PERMANENT_SESSION_LIFETIME=30 * 60,
        OTP_TTL=300,
        OTP_MAX_ATTEMPTS=5,
        OTP_RESEND_COOLDOWN=30,
        OTP_MAX_RESENDS=3,
        LOGIN_MAX_FAILS=5,
        LOGIN_LOCK_SECONDS=300,
        OTP_CONSOLE_FALLBACK=os.environ.get("OTP_CONSOLE_FALLBACK", "1") == "1",
        TESTING=False,
    )
    if test_config:
        app.config.update(test_config)
    data_dir = Path(app.config["DATA_DIR"])
    app.config["DB_PATH"] = data_dir / "securecloud.db"
    app.config["STORAGE_DIR"] = data_dir / "storage"
    app.config["STORAGE_DIR"].mkdir(parents=True, exist_ok=True)
    app.config["OTP_OUTBOX"] = {}
    app.config["ALERT_OUTBOX"] = []
    app.config.setdefault("ALERT_THROTTLE", 120)
    app.config["ADMIN_EMAIL"] = (app.config.get("ADMIN_EMAIL") or os.environ.get("ADMIN_EMAIL", "")).strip().lower()

    master_key = crypto_store.load_or_create_key(data_dir / "keys" / "master.key")
    app.secret_key = crypto_store.load_or_create_key(data_dir / "keys" / "secret.key")
    detector = anomaly.train_model()
    cache = {}

    # ------------------------------------------------------------------ database
    def get_db():
        if "db" not in g:
            conn = sqlite3.connect(app.config["DB_PATH"], timeout=15)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA foreign_keys=ON")
            g.db = conn
        return g.db

    @app.teardown_appcontext
    def close_db(exc):
        db = g.pop("db", None)
        if db is not None:
            if exc:
                db.rollback()
            db.close()

    with sqlite3.connect(app.config["DB_PATH"], timeout=15) as init_conn:
        init_conn.execute("PRAGMA journal_mode=WAL")
        init_conn.executescript(SCHEMA)
        for table, column, ddl in MIGRATIONS:
            cols = [r[1] for r in init_conn.execute(f"PRAGMA table_info({table})")]
            if column not in cols:
                init_conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {ddl}")

    def log(event, detail="", user_id=None, email=None, simulated=0, ts=None):
        db = get_db()
        uid = user_id if user_id is not None else session.get("user_id")
        db.execute(
            "INSERT INTO logs(user_id,email,event,detail,ip,ts,simulated) VALUES(?,?,?,?,?,?,?)",
            (uid, email, event, detail, request.remote_addr, ts or now(), simulated),
        )
        db.commit()

    # ------------------------------------------------------------------ security
    def csrf_token():
        if "_csrf" not in session:
            session["_csrf"] = secrets.token_hex(16)
        return session["_csrf"]

    app.jinja_env.globals["csrf_token"] = csrf_token
    app.jinja_env.globals["event_meta"] = event_meta
    app.jinja_env.filters["ts"] = lambda v: datetime.fromtimestamp(v).strftime("%d %b %Y, %H:%M:%S")
    app.jinja_env.filters["filesize"] = lambda n: (
        f"{n} B" if n < 1024 else f"{n/1024:.1f} KB" if n < 1048576 else f"{n/1048576:.1f} MB")

    @app.before_request
    def protect_and_load_user():
        if request.method == "POST":
            sent = request.form.get("_csrf", "")
            if not sent or not hmac.compare_digest(sent, session.get("_csrf", "")):
                abort(400, "Invalid or missing CSRF token.")
        g.user = None
        uid = session.get("user_id")
        if uid:
            g.user = get_db().execute(
                "SELECT id,email,role,disabled,alerts_enabled FROM users WHERE id=?", (uid,)).fetchone()
            if g.user is None:
                session.clear()
            elif g.user["disabled"]:
                session.clear()
                g.user = None
                flash("Your account has been disabled by an administrator.", "error")

    @app.after_request
    def security_headers(resp):
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Cache-Control"] = "no-store"
        resp.headers["Content-Security-Policy"] = "default-src 'self'; frame-ancestors 'none'"
        return resp

    def login_required(view):
        @wraps(view)
        def wrapper(*a, **kw):
            if g.user is None:
                flash("Please sign in first.", "info")
                return redirect(url_for("login"))
            return view(*a, **kw)
        return wrapper

    def admin_required(view):
        @wraps(view)
        def wrapper(*a, **kw):
            if g.user is None:
                flash("Please sign in first.", "info")
                return redirect(url_for("login"))
            if g.user["role"] != "admin":
                log("unauthorized_admin", request.path)
                abort(403)
            return view(*a, **kw)
        return wrapper

    def validate_password(pw):
        if len(pw) < 8 or not re.search(r"[A-Za-z]", pw) or not re.search(r"\d", pw):
            return "Password must be at least 8 characters and contain a letter and a digit."
        return None

    # ------------------------------------------------------------------ security alerts (email)
    def notify(user_id, kind, subject, lines, critical=False):
        """Record a security alert for a user and email it. Throttled per kind."""
        db = get_db()
        user = db.execute("SELECT id,email,alerts_enabled FROM users WHERE id=?", (user_id,)).fetchone()
        if user is None or (not critical and not user["alerts_enabled"]):
            return
        t = now()
        if db.execute("SELECT 1 FROM alerts WHERE user_id=? AND kind=? AND ts>=?",
                      (user_id, kind, t - app.config["ALERT_THROTTLE"])).fetchone():
            return
        subject = f"[SecureCloud Pro] {subject}"
        body = (f"{subject}\n\n" + "\n".join(lines)
                + f"\n\nTime: {datetime.now():%d %b %Y, %H:%M:%S}\nIP address: {request.remote_addr}\n\n"
                "If this was not you, secure your account now: use 'Forgot password' on the sign-in page "
                "to set a new password.\n")
        cur = db.execute("INSERT INTO alerts(user_id,kind,subject,ts,status) VALUES(?,?,?,?, 'queued')",
                         (user_id, kind, subject, t))
        db.commit()
        alert_id, to = cur.lastrowid, user["email"]
        if app.config["TESTING"]:
            app.config["ALERT_OUTBOX"].append({"to": to, "kind": kind, "subject": subject})
            db.execute("UPDATE alerts SET status='sent' WHERE id=?", (alert_id,))
            db.commit()
            return
        if not mailer.smtp_configured():
            db.execute("UPDATE alerts SET status='failed', error='SMTP not configured' WHERE id=?", (alert_id,))
            db.commit()
            print(f"[ALERT recorded - email not configured] {to}: {subject}", flush=True)
            return
        db_path = app.config["DB_PATH"]

        def worker():  # send in the background so the page is not slowed down
            ok, err = mailer.send_mail(to, subject, body)
            conn = sqlite3.connect(db_path, timeout=15)
            try:
                conn.execute("UPDATE alerts SET status=?, error=? WHERE id=?",
                             ("sent" if ok else "failed", err, alert_id))
                conn.commit()
            finally:
                conn.close()

        threading.Thread(target=worker, daemon=True).start()

    # ------------------------------------------------------------------ OTP helpers
    def otp_hash(user_id, code):
        return hmac.new(app.secret_key, f"{user_id}:{code}".encode(), hashlib.sha256).hexdigest()

    def issue_otp(user, purpose="login"):
        db = get_db()
        code = f"{secrets.randbelow(10**6):06d}"
        t = now()
        db.execute("UPDATE otps SET used=1 WHERE user_id=? AND used=0 AND purpose=?", (user["id"], purpose))
        db.execute("INSERT INTO otps(user_id,code_hash,created_at,expires_at,purpose) VALUES(?,?,?,?,?)",
                   (user["id"], otp_hash(user["id"], code), t, t + app.config["OTP_TTL"], purpose))
        db.commit()
        if app.config["TESTING"]:
            key = user["email"] if purpose == "login" else f"{purpose}:{user['email']}"
            app.config["OTP_OUTBOX"][key] = code
            log("otp_sent", f"{purpose}: test outbox", user["id"], user["email"])
            return
        ok, err = mailer.send_otp_email(user["email"], code, app.config["OTP_TTL"] // 60, purpose)
        if ok:
            log("otp_sent", f"{purpose}: email delivered", user["id"], user["email"])
        else:
            log("otp_send_failed", err or "", user["id"], user["email"])
            if app.config["OTP_CONSOLE_FALLBACK"]:
                print(f"\n[DEMO FALLBACK] Email not sent ({err}).  {purpose.upper()} code for {user['email']}: {code}\n", flush=True)
                flash("Email could not be sent - demo fallback: the code is shown in the server console.", "info")
            else:
                flash("Could not send the verification email. Try again.", "error")

    # ------------------------------------------------------------------ pages
    @app.route("/")
    def index():
        return redirect(url_for("dashboard" if g.user else "login"))

    @app.route("/register", methods=["GET", "POST"])
    def register():
        if request.method == "POST":
            email = request.form.get("email", "").strip().lower()
            pw = request.form.get("password", "")
            pw2 = request.form.get("confirm", "")
            err = None
            if not EMAIL_RE.match(email) or len(email) > 254:
                err = "Enter a valid email address."
            elif validate_password(pw):
                err = validate_password(pw)
            elif pw != pw2:
                err = "Passwords do not match."
            if err:
                flash(err, "error")
                return render_template("register.html", email=email), 400
            db = get_db()
            try:
                db.execute("INSERT INTO users(email,password_hash,created_at,role) VALUES(?,?,?,?)",
                           (email, generate_password_hash(pw), now(),
                            "admin" if email == app.config["ADMIN_EMAIL"] else "user"))
                db.commit()
                log("register", "", None, email)
            except sqlite3.IntegrityError:
                db.rollback()
                flash("That email is already registered.", "error")
                return render_template("register.html", email=email), 409
            flash("Account created. Sign in to continue.", "success")
            return redirect(url_for("login"))
        return render_template("register.html", email="")

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if g.user:
            return redirect(url_for("dashboard"))
        if request.method == "POST":
            email = request.form.get("email", "").strip().lower()
            pw = request.form.get("password", "")
            db = get_db()
            user = db.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
            if user and user["locked_until"] > now():
                log("login_blocked", "account temporarily locked", user["id"], email)
                flash("Too many failed attempts. Please wait a few minutes and try again.", "error")
                return render_template("login.html", email=email), 429
            if user:
                valid = check_password_hash(user["password_hash"], pw)
            else:
                check_password_hash(DUMMY_HASH, pw)  # keep timing similar for unknown emails
                valid = False
            if not valid:
                if user:
                    fails = user["failed_logins"] + 1
                    if fails >= app.config["LOGIN_MAX_FAILS"]:
                        db.execute("UPDATE users SET failed_logins=0, locked_until=? WHERE id=?",
                                   (now() + app.config["LOGIN_LOCK_SECONDS"], user["id"]))
                        db.commit()
                        log("account_locked", f"{fails} failed logins", user["id"], email)
                        notify(user["id"], "account_locked", "Your account was temporarily locked",
                               [f"We locked your account for {app.config['LOGIN_LOCK_SECONDS'] // 60} minutes "
                                f"after {fails} failed sign-in attempts."], critical=True)
                    else:
                        db.execute("UPDATE users SET failed_logins=? WHERE id=?", (fails, user["id"]))
                        db.commit()
                log("login_failed", "bad email or password", user["id"] if user else None, email)
                flash("Invalid email or password.", "error")
                return render_template("login.html", email=email), 401
            if user["disabled"]:
                log("login_blocked", "account disabled by administrator", user["id"], email)
                flash("This account has been disabled by an administrator.", "error")
                return render_template("login.html", email=email), 403
            db.execute("UPDATE users SET failed_logins=0 WHERE id=?", (user["id"],))
            db.commit()
            session.clear()
            session["pending_user"] = user["id"]
            session["pending_ts"] = now()
            session["resends"] = 0
            issue_otp(user)
            return redirect(url_for("verify"))
        return render_template("login.html", email="")

    def pending_user():
        uid = session.get("pending_user")
        if not uid or now() - session.get("pending_ts", 0) > 900:
            return None
        user = get_db().execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
        return None if user is None or user["disabled"] else user

    @app.route("/verify", methods=["GET", "POST"])
    def verify():
        user = pending_user()
        if not user:
            flash("Please sign in again.", "info")
            return redirect(url_for("login"))
        if request.method == "POST":
            db = get_db()
            code = request.form.get("code", "").strip()
            otp = db.execute("SELECT * FROM otps WHERE user_id=? AND used=0 AND purpose='login' ORDER BY id DESC LIMIT 1",
                             (user["id"],)).fetchone()
            if not otp:
                flash("No active code. Request a new one.", "error")
                return render_template("verify.html", email=user["email"]), 400
            if otp["expires_at"] < now():
                db.execute("UPDATE otps SET used=1 WHERE id=?", (otp["id"],))
                db.commit()
                log("otp_expired", "", user["id"], user["email"])
                flash("That code has expired. Request a new one.", "error")
                return render_template("verify.html", email=user["email"]), 400
            if re.fullmatch(r"\d{6}", code) and hmac.compare_digest(otp_hash(user["id"], code), otp["code_hash"]):
                db.execute("UPDATE otps SET used=1 WHERE id=?", (otp["id"],))
                db.commit()
                session.clear()
                session["user_id"] = user["id"]
                session.permanent = True
                log("login_success", "", user["id"], user["email"])
                if app.config["ADMIN_EMAIL"] and user["email"] == app.config["ADMIN_EMAIL"] and user["role"] != "admin":
                    db.execute("UPDATE users SET role='admin' WHERE id=?", (user["id"],))
                    db.commit()
                notify(user["id"], "new_login", "New sign-in to your account", ["Your account was just signed in to."])
                return redirect(url_for("dashboard"))
            attempts = otp["attempts"] + 1
            used = 1 if attempts >= app.config["OTP_MAX_ATTEMPTS"] else 0
            db.execute("UPDATE otps SET attempts=?, used=? WHERE id=?", (attempts, used, otp["id"]))
            db.commit()
            log("otp_failed", f"attempt {attempts}", user["id"], user["email"])
            if used:
                flash("Too many wrong codes. Request a new code.", "error")
            else:
                flash("Incorrect code.", "error")
            return render_template("verify.html", email=user["email"]), 401
        return render_template("verify.html", email=user["email"])

    @app.route("/verify/resend", methods=["POST"])
    def resend():
        user = pending_user()
        if not user:
            return redirect(url_for("login"))
        last = get_db().execute("SELECT created_at FROM otps WHERE user_id=? AND purpose='login' ORDER BY id DESC LIMIT 1",
                                (user["id"],)).fetchone()
        if session.get("resends", 0) >= app.config["OTP_MAX_RESENDS"]:
            flash("Resend limit reached. Sign in again.", "error")
        elif last and now() - last["created_at"] < app.config["OTP_RESEND_COOLDOWN"]:
            flash(f"Please wait {app.config['OTP_RESEND_COOLDOWN']} seconds between requests.", "error")
        else:
            session["resends"] = session.get("resends", 0) + 1
            issue_otp(user)
            flash("A new code has been sent.", "success")
        return redirect(url_for("verify"))

    @app.route("/forgot", methods=["GET", "POST"])
    def forgot():
        if g.user:
            return redirect(url_for("dashboard"))
        if request.method == "POST":
            email = request.form.get("email", "").strip().lower()
            db = get_db()
            user = db.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
            if user and not user["disabled"]:
                last = db.execute("SELECT created_at FROM otps WHERE user_id=? AND purpose='reset' "
                                  "ORDER BY id DESC LIMIT 1", (user["id"],)).fetchone()
                if not last or now() - last["created_at"] >= app.config["OTP_RESEND_COOLDOWN"]:
                    log("password_reset_requested", "", user["id"], email)
                    issue_otp(user, "reset")
            else:
                log("password_reset_requested", "unknown or disabled account", None, email)
            session["reset_email"] = email
            # same answer whether or not the account exists (prevents account enumeration)
            flash("If that email is registered, a reset code has been sent.", "info")
            return redirect(url_for("reset"))
        return render_template("forgot.html")

    @app.route("/reset", methods=["GET", "POST"])
    def reset():
        if g.user:
            return redirect(url_for("dashboard"))
        if request.method == "POST":
            email = request.form.get("email", "").strip().lower()
            code = request.form.get("code", "").strip()
            pw, pw2 = request.form.get("password", ""), request.form.get("confirm", "")
            err = validate_password(pw) or (None if pw == pw2 else "Passwords do not match.")
            if err:
                flash(err, "error")
                return render_template("reset.html", email=email), 400
            db = get_db()
            user = db.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
            otp = None
            if user and not user["disabled"]:
                otp = db.execute("SELECT * FROM otps WHERE user_id=? AND used=0 AND purpose='reset' "
                                 "ORDER BY id DESC LIMIT 1", (user["id"],)).fetchone()
            if not otp or otp["expires_at"] < now():
                if otp:
                    db.execute("UPDATE otps SET used=1 WHERE id=?", (otp["id"],))
                    db.commit()
                log("reset_failed", "no active or expired code", user["id"] if user else None, email)
                flash("Invalid or expired code.", "error")
                return render_template("reset.html", email=email), 400
            if not (re.fullmatch(r"\d{6}", code) and hmac.compare_digest(otp_hash(user["id"], code), otp["code_hash"])):
                attempts = otp["attempts"] + 1
                used = 1 if attempts >= app.config["OTP_MAX_ATTEMPTS"] else 0
                db.execute("UPDATE otps SET attempts=?, used=? WHERE id=?", (attempts, used, otp["id"]))
                db.commit()
                log("reset_failed", f"attempt {attempts}", user["id"], email)
                flash("Invalid or expired code.", "error")
                return render_template("reset.html", email=email), 400
            db.execute("UPDATE otps SET used=1 WHERE user_id=? AND used=0", (user["id"],))
            db.execute("UPDATE users SET password_hash=?, failed_logins=0, locked_until=0 WHERE id=?",
                       (generate_password_hash(pw), user["id"]))
            db.commit()
            log("password_reset", "", user["id"], email)
            notify(user["id"], "password_changed", "Your password was changed",
                   ["Your password was reset using an email verification code."], critical=True)
            session.pop("reset_email", None)
            flash("Password updated. Sign in with your new password.", "success")
            return redirect(url_for("login"))
        return render_template("reset.html", email=session.get("reset_email", ""))

    @app.route("/logout", methods=["POST"])
    @login_required
    def logout():
        log("logout")
        session.clear()
        flash("Signed out.", "info")
        return redirect(url_for("login"))

    # ------------------------------------------------------------------ files
    @app.route("/dashboard")
    @login_required
    def dashboard():
        db, uid, t = get_db(), g.user["id"], now()
        sizes = [r["size"] for r in db.execute("SELECT size FROM files WHERE owner_id=?", (uid,))]
        logins = db.execute("SELECT ts FROM logs WHERE user_id=? AND event='login_success' ORDER BY ts DESC LIMIT 2",
                            (uid,)).fetchall()
        week = db.execute("SELECT ts,event,simulated FROM logs WHERE user_id=? AND ts>=?",
                          (uid, t - 7 * 86400)).fetchall()
        day = [r for r in week if r["ts"] >= t - 86400]
        windows = anomaly.analyse(day, detector)
        today = datetime.fromtimestamp(t).date()
        days = [today - timedelta(days=i) for i in range(6, -1, -1)]
        tot, bad = {d: 0 for d in days}, {d: 0 for d in days}
        for r in week:
            d = datetime.fromtimestamp(r["ts"]).date()
            if d in tot:
                tot[d] += 1
                if event_meta(r["event"])["tone"] == "bad":
                    bad[d] += 1
        peak, height, base = max(max(tot.values()), 1), 100.0, 130.0
        chart = []
        for i, d in enumerate(days):
            total_h = tot[d] / peak * height
            bad_h = bad[d] / peak * height
            chart.append({"x": 30 + i * 74, "label": d.strftime("%a"), "total": tot[d], "bad": bad[d],
                          "ok_y": round(base - total_h + bad_h, 1), "ok_h": round(total_h - bad_h, 1),
                          "bad_y": round(base - total_h, 1), "bad_h": round(bad_h, 1),
                          "label_y": round(base - total_h - 6, 1)})
        hour = datetime.fromtimestamp(t).hour
        return render_template(
            "dashboard.html",
            greeting="Good morning" if hour < 12 else "Good afternoon" if hour < 18 else "Good evening",
            name=g.user["email"].split("@")[0],
            file_count=len(sizes), total=sum(sizes), events_24h=len(day),
            threats_24h=sum(1 for r in day if event_meta(r["event"])["tone"] == "bad"),
            flagged=sum(1 for w in windows if w["flagged"]),
            last_login=logins[1]["ts"] if len(logins) > 1 else None,
            chart=chart, week_total=sum(tot.values()),
            recent=db.execute("SELECT * FROM logs WHERE user_id=? ORDER BY ts DESC, id DESC LIMIT 6",
                              (uid,)).fetchall())

    @app.route("/files")
    @login_required
    def files_page():
        files = get_db().execute("SELECT * FROM files WHERE owner_id=? ORDER BY uploaded_at DESC",
                                 (g.user["id"],)).fetchall()
        return render_template("files.html", files=files, total=sum(f["size"] for f in files))

    @app.route("/upload", methods=["POST"])
    @login_required
    def upload():
        f = request.files.get("file")
        name = secure_filename(f.filename) if f and f.filename else ""
        ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
        if not name or ext not in ALLOWED_EXT:
            log("upload_rejected", f"type not allowed: {name or 'no file'}")
            flash("Choose a file of an allowed type (txt, pdf, images, Office docs, csv, zip, md).", "error")
            return redirect(url_for("files_page"))
        data = f.read()
        if not data:
            log("upload_rejected", "empty file")
            flash("The file is empty.", "error")
            return redirect(url_for("files_page"))
        file_id = uuid.uuid4().hex
        blob, wrapped = crypto_store.encrypt(master_key, data, crypto_store.make_aad(file_id, g.user["id"]))
        stored = f"{file_id}.bin"
        path = app.config["STORAGE_DIR"] / stored
        tmp = path.with_suffix(".tmp")
        tmp.write_bytes(blob)
        os.replace(tmp, path)
        db = get_db()
        try:
            db.execute("INSERT INTO files(id,owner_id,original_name,stored_name,size,sha256,wrapped_key,uploaded_at)"
                       " VALUES(?,?,?,?,?,?,?,?)",
                       (file_id, g.user["id"], name, stored, len(data),
                        hashlib.sha256(data).hexdigest(), wrapped, now()))
            db.commit()
        except Exception:
            db.rollback()
            path.unlink(missing_ok=True)
            raise
        log("upload", f"{name} ({len(data)} bytes)")
        flash(f"'{name}' encrypted and stored.", "success")
        return redirect(url_for("files_page"))

    def owned_file_or_404(file_id, event_on_violation=None):
        row = get_db().execute("SELECT * FROM files WHERE id=?", (file_id,)).fetchone()
        if row is None or row["owner_id"] != g.user["id"]:
            if row is not None and event_on_violation:
                log(event_on_violation, f"file={file_id}")
                notify(row["owner_id"], "unauthorized_access", "Someone tried to access your file",
                       [f"A signed-in user tried to open your file '{row['original_name']}' and was blocked. "
                        "The file stays encrypted and was not served."], critical=True)
            abort(404)
        return row

    def read_blob(row):
        return (app.config["STORAGE_DIR"] / row["stored_name"]).read_bytes()

    @app.route("/files/<file_id>/download")
    @login_required
    def download(file_id):
        row = owned_file_or_404(file_id, "unauthorized_download")
        aad = crypto_store.make_aad(row["id"], row["owner_id"])
        try:
            plain = crypto_store.decrypt(master_key, read_blob(row), row["wrapped_key"], aad)
            if hashlib.sha256(plain).hexdigest() != row["sha256"]:
                raise crypto_store.IntegrityError("hash mismatch")
        except FileNotFoundError:
            log("storage_missing", f"file={file_id}")
            flash("The stored file is missing on the server.", "error")
            return redirect(url_for("files_page"))
        except crypto_store.IntegrityError:
            log("integrity_failure", f"file={file_id} failed authentication")
            notify(row["owner_id"], "integrity_failure", "A stored file failed its integrity check",
                   [f"'{row['original_name']}' failed authenticated-encryption verification and was NOT served. "
                    "It may have been modified or corrupted on the server."], critical=True)
            flash("Integrity check FAILED: this file was modified or corrupted. Download blocked.", "error")
            return redirect(url_for("files_page"))
        log("download", row["original_name"])
        return send_file(io.BytesIO(plain), as_attachment=True, download_name=row["original_name"],
                         mimetype="application/octet-stream")

    @app.route("/files/<file_id>/delete", methods=["POST"])
    @login_required
    def delete(file_id):
        row = owned_file_or_404(file_id, "unauthorized_delete")
        db = get_db()
        db.execute("DELETE FROM files WHERE id=?", (file_id,))
        db.commit()
        (app.config["STORAGE_DIR"] / row["stored_name"]).unlink(missing_ok=True)
        log("delete", row["original_name"])
        flash("File deleted.", "success")
        return redirect(url_for("files_page"))

    @app.route("/files/<file_id>/inspect")
    @login_required
    def inspect(file_id):
        row = owned_file_or_404(file_id, "unauthorized_download")
        try:
            blob = read_blob(row)
        except FileNotFoundError:
            abort(404)
        hexdump = " ".join(f"{b:02x}" for b in blob[:64])
        return render_template("inspect.html", f=row, blob_size=len(blob), nonce=blob[:12].hex(),
                               hexdump=hexdump, wrapped_len=len(row["wrapped_key"]),
                               results=session.pop("tamper_results", None))

    @app.route("/files/<file_id>/tamper-test", methods=["POST"])
    @login_required
    def tamper_test(file_id):
        row = owned_file_or_404(file_id, "unauthorized_download")
        blob = read_blob(row)
        aad = crypto_store.make_aad(row["id"], row["owner_id"])
        results = []
        # A: flip one byte inside an in-memory COPY (disk is never modified)
        bad = bytearray(blob)
        pos = crypto_store.NONCE_LEN + (len(bad) - crypto_store.NONCE_LEN) // 2
        bad[pos] ^= 0x01
        try:
            crypto_store.decrypt(master_key, bytes(bad), row["wrapped_key"], aad)
            results.append(("Flip 1 bit of the ciphertext", False))
        except crypto_store.IntegrityError:
            results.append(("Flip 1 bit of the ciphertext", True))
        # B: try to decrypt in another user's context (AAD mismatch)
        try:
            crypto_store.decrypt(master_key, blob, row["wrapped_key"],
                                 crypto_store.make_aad(row["id"], row["owner_id"] + 1))
            results.append(("Decrypt as a different user", False))
        except crypto_store.IntegrityError:
            results.append(("Decrypt as a different user", True))
        # C: control - untouched ciphertext must decrypt
        try:
            crypto_store.decrypt(master_key, blob, row["wrapped_key"], aad)
            results.append(("Control: untouched file decrypts normally", True))
        except crypto_store.IntegrityError:
            results.append(("Control: untouched file decrypts normally", False))
        log("tamper_test", f"file={file_id} " + ",".join("PASS" if ok else "FAIL" for _, ok in results))
        session["tamper_results"] = results
        return redirect(url_for("inspect", file_id=file_id))

    # ------------------------------------------------------------------ monitoring
    @app.route("/activity")
    @login_required
    def activity():
        rows = get_db().execute("SELECT * FROM logs WHERE user_id=? ORDER BY ts DESC, id DESC LIMIT 200",
                                (g.user["id"],)).fetchall()
        return render_template("activity.html", rows=rows)

    @app.route("/security")
    @login_required
    def security():
        rows = get_db().execute("SELECT ts,event,simulated FROM logs WHERE user_id=? AND ts>=?",
                                (g.user["id"], now() - 86400)).fetchall()
        if "metrics" not in cache:
            cache["metrics"] = anomaly.evaluate()
        windows = anomaly.analyse(rows, detector)
        alerts = get_db().execute("SELECT * FROM alerts WHERE user_id=? ORDER BY ts DESC, id DESC LIMIT 8",
                                  (g.user["id"],)).fetchall()
        return render_template("security.html", windows=windows, flagged=sum(1 for w in windows if w["flagged"]),
                               metrics=cache["metrics"], window_min=anomaly.WINDOW_SECONDS // 60, alerts=alerts)

    @app.route("/security/simulate", methods=["POST"])
    @login_required
    def simulate():
        t = now()
        plan = [("login_failed", 8), ("download", 14), ("unauthorized_download", 3)]
        for event, n in plan:
            for i in range(n):
                log(event, "SIMULATED attack traffic", g.user["id"], g.user["email"],
                    simulated=1, ts=t - secrets.randbelow(240))
        notify(g.user["id"], "anomaly", "Suspicious activity detected on your account",
               ["Our detector flagged an unusual burst of activity: repeated failed sign-ins, bulk downloads and "
                "blocked access attempts (SIMULATED for the demo)."], critical=True)
        flash("Simulated attack events injected (marked SIMULATED in the activity log).", "info")
        return redirect(url_for("security"))

    @app.route("/security/clear", methods=["POST"])
    @login_required
    def clear_simulated():
        db = get_db()
        db.execute("DELETE FROM logs WHERE user_id=? AND simulated=1", (g.user["id"],))
        db.commit()
        flash("Simulated events removed.", "success")
        return redirect(url_for("security"))

    @app.route("/security/alerts", methods=["POST"])
    @login_required
    def toggle_alerts():
        new = 0 if g.user["alerts_enabled"] else 1
        db = get_db()
        db.execute("UPDATE users SET alerts_enabled=? WHERE id=?", (new, g.user["id"]))
        db.commit()
        log("alerts_toggle", "on" if new else "off")
        flash("Email alerts are now ON." if new else "Email alerts are now OFF. Critical alerts are always sent.",
              "success")
        return redirect(url_for("security"))

    # ------------------------------------------------------------------ admin panel
    BAD_EVENTS = tuple(k for k, v in EVENT_META.items() if v[2] == "bad")

    @app.route("/admin")
    @admin_required
    def admin_panel():
        db, t = get_db(), now()
        ph = ",".join("?" * len(BAD_EVENTS))
        rows = db.execute(
            "SELECT u.id,u.email,u.role,u.disabled,u.locked_until,u.failed_logins,u.created_at,"
            " (SELECT COUNT(*) FROM files f WHERE f.owner_id=u.id) AS files,"
            " (SELECT COALESCE(SUM(size),0) FROM files f WHERE f.owner_id=u.id) AS bytes,"
            " (SELECT MAX(ts) FROM logs l WHERE l.user_id=u.id AND l.event='login_success') AS last_login,"
            " (SELECT COUNT(*) FROM logs l WHERE l.user_id=u.id AND l.ts>=?) AS events_24h,"
            f" (SELECT COUNT(*) FROM logs l WHERE l.user_id=u.id AND l.ts>=? AND l.event IN ({ph})) AS bad_24h"
            " FROM users u ORDER BY u.id", (t - 86400, t - 86400) + BAD_EVENTS).fetchall()
        users = []
        for r in rows:
            u = dict(r)
            recent = db.execute("SELECT ts,event FROM logs WHERE user_id=? AND ts>=?", (r["id"], t - 86400)).fetchall()
            u["flagged"] = sum(1 for w in anomaly.analyse(recent, detector) if w["flagged"])
            u["status"] = "Disabled" if r["disabled"] else "Locked" if r["locked_until"] > t else "Active"
            users.append(u)
        stats = {
            "users": len(users), "disabled": sum(1 for u in users if u["status"] != "Active"),
            "files": sum(u["files"] for u in users), "bytes": sum(u["bytes"] for u in users),
            "events": sum(u["events_24h"] for u in users), "bad": sum(u["bad_24h"] for u in users),
            "alerts": db.execute("SELECT COUNT(*) FROM alerts WHERE ts>=?", (t - 86400,)).fetchone()[0],
        }
        alerts = db.execute("SELECT a.*, u.email FROM alerts a JOIN users u ON u.id=a.user_id "
                            "ORDER BY a.ts DESC, a.id DESC LIMIT 8").fetchall()
        return render_template("admin.html", users=users, stats=stats, alerts=alerts)

    @app.route("/admin/logs")
    @admin_required
    def admin_logs():
        rows = get_db().execute(
            "SELECT l.*, COALESCE(l.email, u.email) AS who FROM logs l LEFT JOIN users u ON u.id=l.user_id "
            "ORDER BY l.ts DESC, l.id DESC LIMIT 300").fetchall()
        return render_template("admin_logs.html", rows=rows)

    @app.route("/admin/users/<int:uid>/toggle", methods=["POST"])
    @admin_required
    def admin_toggle(uid):
        db = get_db()
        target = db.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
        if target is None:
            abort(404)
        if target["id"] == g.user["id"] or target["role"] == "admin":
            flash("Administrator accounts cannot be disabled from the panel.", "error")
            return redirect(url_for("admin_panel"))
        new = 0 if target["disabled"] else 1
        db.execute("UPDATE users SET disabled=? WHERE id=?", (new, uid))
        db.commit()
        log("admin_disable" if new else "admin_enable", target["email"])
        flash(f"{target['email']} has been {'disabled' if new else 're-enabled'}.", "success")
        return redirect(url_for("admin_panel"))

    @app.route("/admin/users/<int:uid>/unlock", methods=["POST"])
    @admin_required
    def admin_unlock(uid):
        db = get_db()
        target = db.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
        if target is None:
            abort(404)
        db.execute("UPDATE users SET locked_until=0, failed_logins=0 WHERE id=?", (uid,))
        db.commit()
        log("admin_unlock", target["email"])
        flash(f"{target['email']} has been unlocked.", "success")
        return redirect(url_for("admin_panel"))

    # ------------------------------------------------------------------ errors
    @app.errorhandler(400)
    @app.errorhandler(403)
    @app.errorhandler(404)
    @app.errorhandler(413)
    @app.errorhandler(429)
    def friendly_error(e):
        msgs = {400: "Bad request.", 403: "You do not have permission to view this page.", 404: "Not found.", 413: "File too large (limit 10 MB).",
                429: "Too many requests."}
        detail = getattr(e, "description", "") if e.code == 400 else ""
        return render_template("error.html", code=e.code, message=msgs.get(e.code, "Error"),
                               detail=detail), e.code

    return app


if __name__ == "__main__":
    application = create_app()
    admin = application.config["ADMIN_EMAIL"]
    print("\nSecureCloud Pro running at http://127.0.0.1:5000  (Ctrl+C to stop)")
    print(f"Admin account: {admin}" if admin else "No ADMIN_EMAIL set in .env - the Admin Panel is disabled.")
    print()
    application.run(host="127.0.0.1", port=5000, debug=False, threaded=True)
