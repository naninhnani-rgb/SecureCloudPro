r"""Automated security & functionality tests for SecureCloud Pro.

Run:  .\.venv\Scripts\python.exe tests\run_tests.py
Uses a throw-away temp database/keys folder - your real data is never touched.
Writes tests/test_report.md (paste into the project report as evidence).
"""
import hashlib
import io
import re
import shutil
import sqlite3
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import app as appmod  # noqa: E402
from werkzeug.security import generate_password_hash  # noqa: E402

PW = "Passw0rdX1"
results = []


def record(group, name, ok, evidence):
    results.append((group, name, bool(ok), evidence))
    print(f"[{'PASS' if ok else 'FAIL'}] {name}  -  {evidence}")


def new_app():
    tmp = tempfile.mkdtemp(prefix="scp_test_")
    return appmod.create_app({"TESTING": True, "DATA_DIR": tmp, "ADMIN_EMAIL": "admin@example.com"}), Path(tmp)


def post(c, url, data=None, token=True, **kw):
    data = dict(data or {})
    if token:
        with c.session_transaction() as s:
            s.setdefault("_csrf", "t" * 32)
            data["_csrf"] = s["_csrf"]
    return c.post(url, data=data, **kw)


def register(c, email, pw=PW):
    return post(c, "/register", {"email": email, "password": pw, "confirm": pw})


def start_login(c, email, pw=PW):
    return post(c, "/login", {"email": email, "password": pw})


def full_login(app, c, email, pw=PW):
    start_login(c, email, pw)
    return post(c, "/verify", {"code": app.config["OTP_OUTBOX"][email]})


def upload(c, name, content):
    return post(c, "/upload", {"file": (io.BytesIO(content), name)}, content_type="multipart/form-data")


def db(app):
    conn = sqlite3.connect(app.config["DB_PATH"])
    conn.row_factory = sqlite3.Row
    return conn


def count_events(app, event, email=None):
    q, a = "SELECT COUNT(*) FROM logs WHERE event=?", [event]
    if email:
        q += " AND user_id=(SELECT id FROM users WHERE email=?)"
        a.append(email)
    with db(app) as c:
        return c.execute(q, a).fetchone()[0]


def main():
    app, tmp = new_app()
    A, B = "alice@example.com", "bob@example.com"
    ca, cb = app.test_client(), app.test_client()

    # ---------------------------------------------------------------- authentication
    G = "Authentication"
    r = register(ca, "weak@example.com", "abc")
    record(G, "Weak password rejected", r.status_code == 400, f"HTTP {r.status_code}")
    register(ca, A); register(cb, B)
    r = register(app.test_client(), A)
    record(G, "Duplicate email rejected", r.status_code == 409, f"HTTP {r.status_code}")

    r = start_login(ca, A, "WrongPass123")
    record(G, "Wrong password rejected", r.status_code == 401, f"HTTP {r.status_code}")

    start_login(ca, A)
    r = ca.get("/dashboard")
    record(G, "Password alone does not grant access (OTP required)", r.status_code == 302 and "/login" in r.location,
           f"dashboard -> HTTP {r.status_code}")

    r = post(ca, "/verify", {"code": "000000" if app.config["OTP_OUTBOX"][A] != "000000" else "111111"})
    record(G, "Wrong OTP rejected", r.status_code == 401, f"HTTP {r.status_code}")
    r = post(ca, "/verify", {"code": app.config["OTP_OUTBOX"][A]})
    r2 = ca.get("/dashboard")
    record(G, "Correct OTP accepted", r.status_code == 302 and r2.status_code == 200,
           f"verify HTTP {r.status_code}, dashboard HTTP {r2.status_code}")

    # replay of a consumed OTP
    used_code = app.config["OTP_OUTBOX"][A]
    replay = app.test_client()
    with replay.session_transaction() as s:
        with db(app) as c:
            uid = c.execute("SELECT id FROM users WHERE email=?", (A,)).fetchone()[0]
        s["pending_user"], s["pending_ts"] = uid, int(time.time())
    r = post(replay, "/verify", {"code": used_code})
    record(G, "OTP cannot be reused (single-use)", r.status_code == 400 and replay.get("/dashboard").status_code == 302,
           f"replay HTTP {r.status_code}")

    # expiry
    c = app.test_client(); start_login(c, A)
    with db(app) as d:
        d.execute("UPDATE otps SET expires_at=? WHERE used=0", (int(time.time()) - 1,)); d.commit()
    r = post(c, "/verify", {"code": app.config["OTP_OUTBOX"][A]})
    record(G, "Expired OTP rejected", r.status_code == 400 and c.get("/dashboard").status_code == 302,
           f"HTTP {r.status_code}")

    # attempt limit
    c = app.test_client(); start_login(c, A)
    good = app.config["OTP_OUTBOX"][A]
    bad = "123456" if good != "123456" else "654321"
    for _ in range(5):
        post(c, "/verify", {"code": bad})
    r = post(c, "/verify", {"code": good})
    record(G, "OTP locked after 5 wrong attempts (even correct code fails)",
           r.status_code == 400 and c.get("/dashboard").status_code == 302, f"6th try HTTP {r.status_code}")

    # resend cooldown
    c = app.test_client(); start_login(c, A)
    post(c, "/verify/resend")
    r = c.get("/verify")
    record(G, "OTP resend rate-limited", b"Please wait" in r.data, "cooldown message shown")

    # account lockout
    cl = app.test_client(); register(cl, "carol@example.com")
    for _ in range(5):
        start_login(cl, "carol@example.com", "Wrong1234x")
    r = start_login(cl, "carol@example.com", PW)
    record(G, "Account locked after 5 failed logins (correct password also blocked)", r.status_code == 429,
           f"HTTP {r.status_code}")

    # logout
    cx = app.test_client(); full_login(app, cx, B, PW)
    post(cx, "/logout")
    r = cx.get("/dashboard")
    record(G, "Logout ends the session", r.status_code == 302, f"dashboard after logout -> HTTP {r.status_code}")

    # ---------------------------------------------------------------- web security
    G = "Web security"
    r = app.test_client().post("/login", data={"email": A, "password": PW})
    record(G, "POST without CSRF token rejected", r.status_code == 400, f"HTTP {r.status_code}")
    anon = app.test_client()
    r1, r2 = anon.get("/dashboard"), anon.get("/files/abc/download")
    record(G, "Unauthenticated access redirected to login",
           r1.status_code == 302 and r2.status_code == 302, f"dashboard {r1.status_code}, download {r2.status_code}")
    h = anon.get("/login").headers
    record(G, "Security headers present", all(k in h for k in ("Content-Security-Policy", "X-Frame-Options", "X-Content-Type-Options")),
           "CSP, X-Frame-Options, nosniff")

    # ---------------------------------------------------------------- encrypted storage
    G = "Encrypted storage"
    ca = app.test_client(); full_login(app, ca, A)
    secret = b"TOP SECRET PHRASE: purple-elephant-7781\nline two\n"
    upload(ca, "secret.txt", secret)
    with db(app) as d:
        fa = d.execute("SELECT * FROM files").fetchone()
    stored = tmp / "storage" / fa["stored_name"]
    blob = stored.read_bytes()
    record(G, "File stored as encrypted .bin", stored.suffix == ".bin" and len(blob) == len(secret) + 12 + 16,
           f"{len(secret)} B plaintext -> {len(blob)} B on disk (12 nonce + 16 tag)")
    leaked = any(b"purple-elephant" in p.read_bytes() or b"TOP SECRET" in p.read_bytes()
                 for p in (tmp / "storage").iterdir())
    leaked_db = b"purple-elephant" in (tmp / "securecloud.db").read_bytes()
    record(G, "No plaintext found in storage folder or database", not leaked and not leaked_db,
           "scanned every stored file + SQLite file")
    r = ca.get(f"/files/{fa['id']}/download")
    record(G, "Download is byte-for-byte identical to original",
           r.status_code == 200 and r.data == secret and hashlib.sha256(r.data).hexdigest() == fa["sha256"],
           f"SHA-256 {hashlib.sha256(r.data).hexdigest()[:16]}... matches")
    # fresh nonce / key per file
    upload(ca, "same.txt", secret); upload(ca, "same2.txt", secret)
    with db(app) as d:
        rows = d.execute("SELECT stored_name FROM files WHERE original_name IN ('same.txt','same2.txt')").fetchall()
    b1, b2 = [(tmp / "storage" / x["stored_name"]).read_bytes() for x in rows]
    record(G, "Same content encrypts differently each time (random nonce + key)", b1 != b2 and b1[:12] != b2[:12],
           "two identical uploads -> different ciphertext")

    # ---------------------------------------------------------------- access control
    G = "Access control"
    cb = app.test_client(); full_login(app, cb, B)
    r1, r2 = cb.get("/files"), cb.get("/dashboard")
    record(G, "Second account does not see first account's files",
           b"secret.txt" not in r1.data and b"secret.txt" not in r2.data and b"secret.txt" in ca.get("/files").data,
           "files page + overview checked; owner still sees it")
    r = cb.get(f"/files/{fa['id']}/download")
    record(G, "Direct download URL of another user's file blocked", r.status_code == 404 and r.data != secret,
           f"HTTP {r.status_code}")
    r = post(cb, f"/files/{fa['id']}/delete")
    with db(app) as d:
        still = d.execute("SELECT COUNT(*) FROM files WHERE id=?", (fa["id"],)).fetchone()[0]
    record(G, "Another user cannot delete the file", r.status_code == 404 and still == 1, f"HTTP {r.status_code}")
    record(G, "Cross-user attempt recorded in activity log", count_events(app, "unauthorized_download", B) >= 1,
           f"{count_events(app, 'unauthorized_download', B)} unauthorized_download event(s)")

    # ---------------------------------------------------------------- integrity
    G = "Integrity / tampering"
    original = stored.read_bytes()
    t = bytearray(original); t[20] ^= 0x01
    stored.write_bytes(bytes(t))
    r = ca.get(f"/files/{fa['id']}/download")
    record(G, "Flipping 1 bit in the stored ciphertext blocks download",
           r.status_code == 302 and "attachment" not in r.headers.get("Content-Disposition", ""),
           f"HTTP {r.status_code}, no file served")
    record(G, "Integrity failure recorded in activity log", count_events(app, "integrity_failure", A) >= 1,
           "integrity_failure event logged")
    stored.write_bytes(original)
    r = ca.get(f"/files/{fa['id']}/download")
    record(G, "File downloads again after the original bytes are restored", r.data == secret, "control test")

    with db(app) as d:
        fb = d.execute("SELECT * FROM files WHERE original_name='same.txt'").fetchone()
    other = (tmp / "storage" / fb["stored_name"])
    keep = other.read_bytes()
    other.write_bytes(original)   # put file #1's ciphertext into file #2's slot
    r = ca.get(f"/files/{fb['id']}/download")
    record(G, "Swapping ciphertext between files is detected (AAD binding)",
           r.status_code == 302 and r.data != secret, f"HTTP {r.status_code}")
    other.write_bytes(keep)

    r = post(ca, f"/files/{fa['id']}/tamper-test")
    r = ca.get(f"/files/{fa['id']}/inspect")
    record(G, "Built-in live tamper test passes all 3 checks", r.data.count(b"Rejected by AES-GCM") == 2
           and b"Decrypts correctly" in r.data, "2 x rejected + control OK")

    # ---------------------------------------------------------------- upload validation
    G = "Upload validation"
    before = len(list((tmp / "storage").iterdir()))
    r = upload(ca, "malware.exe", b"MZ....")
    record(G, "Disallowed file type rejected", len(list((tmp / "storage").iterdir())) == before, "malware.exe not stored")
    r = upload(ca, "empty.txt", b"")
    record(G, "Empty file rejected", len(list((tmp / "storage").iterdir())) == before, "empty.txt not stored")
    r = upload(ca, "big.txt", b"x" * (11 * 1024 * 1024))
    record(G, "Oversized file (>10 MB) rejected", r.status_code == 413, f"HTTP {r.status_code}")
    r = upload(ca, "../../evil.txt", b"hello")
    with db(app) as d:
        names = [x[0] for x in d.execute("SELECT original_name FROM files")]
    record(G, "Path-traversal filename sanitised", "evil.txt" in names and not any("/" in n or ".." in n for n in names),
           "stored as plain 'evil.txt'")

    # ---------------------------------------------------------------- monitoring
    G = "Monitoring"
    pages = {u: ca.get(u).status_code for u in ("/dashboard", "/files", "/activity", "/security")}
    record(G, "All app pages render for a signed-in user", set(pages.values()) == {200}, str(pages))
    r = ca.get("/activity")
    record(G, "Activity log shows events", b"login_success" in r.data and b"upload" in r.data, "login_success + upload visible")
    cn = app.test_client(); register(cn, "dave@example.com"); full_login(app, cn, "dave@example.com")
    r = cn.get("/security")
    record(G, "Normal user activity is NOT flagged", b"ANOMALY" not in r.data, "no false alarm for a quiet account")
    post(cn, "/security/simulate")
    r = cn.get("/security")
    record(G, "Simulated attack IS flagged as anomaly", b"ANOMALY" in r.data, "window flagged on /security")
    post(cn, "/security/clear")
    r = cn.get("/security")
    record(G, "Simulated events can be cleared", b"ANOMALY" not in r.data, "back to normal")

    # ---------------------------------------------------------------- password reset
    G = "Password reset"
    E = "erin@example.com"
    register(app.test_client(), E)
    msg = b"If that email is registered"
    r_unknown = post(app.test_client(), "/forgot", {"email": "nobody@example.com"}, follow_redirects=True)
    r_known = post(app.test_client(), "/forgot", {"email": E}, follow_redirects=True)
    record(G, "Reset request gives the same answer for unknown and known emails",
           msg in r_unknown.data and msg in r_known.data and "reset:nobody@example.com" not in app.config["OTP_OUTBOX"],
           "no account enumeration; no code issued for unknown email")
    rcode = app.config["OTP_OUTBOX"][f"reset:{E}"]
    NEWPW = "NewPassw0rd9"
    rc = app.test_client()
    r = post(rc, "/reset", {"email": E, "code": "000000" if rcode != "000000" else "111111",
                            "password": NEWPW, "confirm": NEWPW})
    record(G, "Wrong reset code rejected", r.status_code == 400, f"HTTP {r.status_code}")
    r = post(rc, "/reset", {"email": E, "code": rcode, "password": "short", "confirm": "short"})
    record(G, "Weak new password rejected", r.status_code == 400, f"HTTP {r.status_code}")
    start_login(app.test_client(), E)
    login_code = app.config["OTP_OUTBOX"][E]
    r = post(rc, "/reset", {"email": E, "code": login_code, "password": NEWPW, "confirm": NEWPW})
    record(G, "A sign-in code cannot be used to reset a password (codes are purpose-bound)",
           r.status_code == 400, f"HTTP {r.status_code}")
    r = post(rc, "/reset", {"email": E, "code": rcode, "password": NEWPW, "confirm": NEWPW})
    record(G, "Correct code sets the new password", r.status_code == 302 and "/login" in r.location,
           f"HTTP {r.status_code}")
    r_old = start_login(app.test_client(), E, PW)
    r_new = start_login(app.test_client(), E, NEWPW)
    record(G, "Old password stops working, new password works",
           r_old.status_code == 401 and r_new.status_code == 302, f"old {r_old.status_code}, new {r_new.status_code}")
    r = post(rc, "/reset", {"email": E, "code": rcode, "password": "Another1Pass", "confirm": "Another1Pass"})
    record(G, "Reset code is single-use", r.status_code == 400, f"HTTP {r.status_code}")

    # ---------------------------------------------------------------- email alerts
    G = "Email alerts"
    app.config["ALERT_THROTTLE"] = 0

    def n_alerts(email, kind):
        return sum(1 for a in app.config["ALERT_OUTBOX"] if a["to"] == email and a["kind"] == kind)

    record(G, "Password change emails the owner", n_alerts(E, "password_changed") >= 1, "password_changed alert sent")
    record(G, "Account lockout emails the owner", n_alerts("carol@example.com", "account_locked") >= 1,
           "account_locked alert sent")
    record(G, "Blocked access to a file alerts its owner", n_alerts(A, "unauthorized_access") >= 1,
           "owner notified when another user probes the file")
    record(G, "File integrity failure alerts the owner", n_alerts(A, "integrity_failure") >= 1,
           "integrity_failure alert sent")
    record(G, "Detected attack alerts the user", n_alerts("dave@example.com", "anomaly") >= 1, "anomaly alert sent")
    ce = app.test_client(); full_login(app, ce, E, NEWPW)
    before = n_alerts(E, "new_login")
    record(G, "New sign-in notification is sent", before >= 1, f"{before} new_login alert(s)")
    post(ce, "/security/alerts")   # switch alerts off
    full_login(app, app.test_client(), E, NEWPW)
    record(G, "Alerts can be switched off (routine alerts stop)", n_alerts(E, "new_login") == before,
           "no new sign-in email after opting out")
    lock_before = n_alerts(E, "account_locked")
    for _ in range(5):
        start_login(app.test_client(), E, "Wrong1234x")
    record(G, "Critical alerts are still sent when alerts are off", n_alerts(E, "account_locked") == lock_before + 1,
           "lockout alert delivered")
    app.config["ALERT_THROTTLE"] = 120
    register(app.test_client(), "heidi@example.com")
    ch = app.test_client(); full_login(app, ch, "heidi@example.com"); post(ch, "/logout")
    full_login(app, app.test_client(), "heidi@example.com")
    record(G, "Alerts are throttled (no email flooding)", n_alerts("heidi@example.com", "new_login") == 1,
           "2 sign-ins in 2 min -> 1 email")
    app.config["ALERT_THROTTLE"] = 0
    record(G, "Alerts are listed on the Security page",
           b"Suspicious activity detected on your account" in cn.get("/security").data, "alert history visible")

    # ---------------------------------------------------------------- admin panel
    G = "Admin panel"
    AD = "admin@example.com"
    cadm = app.test_client(); register(cadm, AD); full_login(app, cadm, AD)
    r = cn.get("/admin")
    record(G, "Regular user cannot open the admin panel",
           r.status_code == 403 and count_events(app, "unauthorized_admin", "dave@example.com") >= 1,
           f"HTTP {r.status_code}, attempt logged")
    r = post(cn, "/admin/users/1/toggle")
    record(G, "Regular user cannot use admin actions", r.status_code == 403, f"HTTP {r.status_code}")
    r = cadm.get("/admin")
    record(G, "Admin can open the panel and sees all users",
           r.status_code == 200 and b"alice@example.com" in r.data and b"bob@example.com" in r.data,
           f"HTTP {r.status_code}")
    record(G, "Admin panel never shows file names", b"secret.txt" not in r.data and b"same.txt" not in r.data,
           "metadata only")
    r = cadm.get(f"/files/{fa['id']}/download")
    record(G, "Admin has no special access to other users' files", r.status_code == 404 and r.data != secret,
           f"HTTP {r.status_code}")
    with db(app) as d:
        bob_id = d.execute("SELECT id FROM users WHERE email=?", (B,)).fetchone()[0]
        carol_id = d.execute("SELECT id FROM users WHERE email='carol@example.com'").fetchone()[0]
        adm_id = d.execute("SELECT id FROM users WHERE email=?", (AD,)).fetchone()[0]
    cb2 = app.test_client(); full_login(app, cb2, B)
    post(cadm, f"/admin/users/{bob_id}/toggle")
    r1, r2 = cb2.get("/dashboard"), start_login(app.test_client(), B)
    record(G, "Disabling a user ends their session and blocks sign-in",
           r1.status_code == 302 and r2.status_code == 403, f"session {r1.status_code}, sign-in {r2.status_code}")
    post(cadm, f"/admin/users/{bob_id}/toggle")
    r = start_login(app.test_client(), B)
    record(G, "Re-enabling a user restores access", r.status_code == 302, f"HTTP {r.status_code}")
    post(cadm, f"/admin/users/{adm_id}/toggle")
    with db(app) as d:
        still = d.execute("SELECT disabled FROM users WHERE id=?", (adm_id,)).fetchone()[0]
    record(G, "Admin cannot disable their own account", still == 0, "self-lockout prevented")
    r_locked = start_login(app.test_client(), "carol@example.com", PW)
    post(cadm, f"/admin/users/{carol_id}/unlock")
    r_open = start_login(app.test_client(), "carol@example.com", PW)
    record(G, "Admin can unlock a locked account", r_locked.status_code == 429 and r_open.status_code == 302,
           f"before {r_locked.status_code}, after {r_open.status_code}")
    r = cadm.get("/admin/logs")
    record(G, "System log shows all users' events but hides file names",
           r.status_code == 200 and b"alice@example.com" in r.data and b"login_success" in r.data
           and b"secret.txt" not in r.data, f"HTTP {r.status_code}")
    record(G, "Admin actions are recorded in the log", count_events(app, "admin_disable", AD) >= 1
           and count_events(app, "admin_unlock", AD) >= 1, "admin_disable + admin_unlock events")

    # ---------------------------------------------------------------- upgrade of an old database
    G = "Upgrade"
    old_dir = Path(tempfile.mkdtemp(prefix="scp_old_"))
    conn = sqlite3.connect(old_dir / "securecloud.db")
    conn.executescript("""
        CREATE TABLE users(id INTEGER PRIMARY KEY AUTOINCREMENT, email TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL,
            created_at INTEGER NOT NULL, failed_logins INTEGER NOT NULL DEFAULT 0, locked_until INTEGER NOT NULL DEFAULT 0);
        CREATE TABLE otps(id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, code_hash TEXT NOT NULL,
            created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, attempts INTEGER NOT NULL DEFAULT 0,
            used INTEGER NOT NULL DEFAULT 0);
        CREATE TABLE files(id TEXT PRIMARY KEY, owner_id INTEGER NOT NULL, original_name TEXT NOT NULL,
            stored_name TEXT NOT NULL, size INTEGER NOT NULL, sha256 TEXT NOT NULL, wrapped_key BLOB NOT NULL,
            uploaded_at INTEGER NOT NULL);
        CREATE TABLE logs(id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER, email TEXT, event TEXT NOT NULL,
            detail TEXT, ip TEXT, ts INTEGER NOT NULL, simulated INTEGER NOT NULL DEFAULT 0);
    """)
    conn.execute("INSERT INTO users(email,password_hash,created_at) VALUES(?,?,?)",
                 ("legacy@example.com", generate_password_hash(PW), int(time.time())))
    conn.commit(); conn.close()
    app2 = appmod.create_app({"TESTING": True, "DATA_DIR": str(old_dir)})
    c2 = app2.test_client()
    full_login(app2, c2, "legacy@example.com")
    r = c2.get("/dashboard")
    record(G, "An existing (older) database is upgraded automatically and old accounts keep working",
           r.status_code == 200, "new columns added, legacy user signs in")
    shutil.rmtree(old_dir, ignore_errors=True)

    # ---------------------------------------------------------------- concurrency
    G = "Reliability"
    users = [f"user{i}@example.com" for i in range(5)]
    for u in users:
        register(app.test_client(), u)
    statuses, errors = [], []

    def worker(i):
        try:
            c = app.test_client()
            for _ in range(5):
                statuses.append(start_login(c, users[i % 5], "Wrong1234x").status_code)
        except Exception as exc:  # noqa: BLE001
            errors.append(repr(exc))

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(20)]
    [t.start() for t in threads]; [t.join() for t in threads]
    record(G, "No 'database is locked' / 500 errors under 100 concurrent requests",
           not errors and set(statuses) <= {401, 429} and len(statuses) == 100,
           f"{len(statuses)} requests, statuses {sorted(set(statuses))}, errors {len(errors)}")

    # ---------------------------------------------------------------- report
    passed = sum(1 for r in results if r[2])
    print(f"\n{passed}/{len(results)} tests passed")
    lines = ["# SecureCloud Pro - automated test results", "",
             f"Run on {time.strftime('%d %b %Y %H:%M')} - **{passed}/{len(results)} passed**", "",
             "| # | Category | Test | Result | Evidence |", "|---|---|---|---|---|"]
    for i, (g, n, ok, ev) in enumerate(results, 1):
        lines.append(f"| {i} | {g} | {n} | {'PASS' if ok else 'FAIL'} | {ev} |")
    (ROOT / "tests" / "test_report.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    shutil.rmtree(tmp, ignore_errors=True)
    sys.exit(0 if passed == len(results) else 1)


if __name__ == "__main__":
    main()
