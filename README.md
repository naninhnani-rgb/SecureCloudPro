# SecureCloud Pro

Secure encrypted file storage web app (Flask + SQLite) with email-OTP two-step login,
AES-256-GCM envelope encryption, per-user access control, activity logging and a
demo anomaly detector.

## 0. Easiest way (Windows)

1. Double-click **setup.bat** (once). 2. Double-click **run.bat** to start the app. 3. Double-click **test.bat** to run the tests.

## 1. Manual setup (Windows PowerShell)

Open PowerShell **inside this folder**, then run:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
copy .env.example .env
notepad .env
```

Fill in `.env` (Gmail address + a Gmail **App Password**; keep `OTP_CONSOLE_FALLBACK=1`).
Never share or upload `.env` or the `data` folder.

## 2. Run the app

```powershell
.\.venv\Scripts\python.exe app.py
```

Open http://127.0.0.1:5000 . Stop with Ctrl+C. Run only ONE server at a time.
(You never need to activate the venv - always call `.\.venv\Scripts\python.exe` directly.)

## 3. Run the automated tests (gives you evidence for the report)

```powershell
.\.venv\Scripts\python.exe tests\run_tests.py
```

Uses a temporary database - your real data is untouched. Creates `tests\test_report.md`.

## 4. Project layout

| File | Purpose |
|---|---|
| `app.py` | Routes: register, login, OTP, upload/download, activity, security |
| `crypto_store.py` | AES-256-GCM envelope encryption (per-file key, wrapped by master key, AAD binding) |
| `anomaly.py` | Isolation Forest + rules, synthetic validation |
| `mailer.py` | SMTP OTP email |
| `templates/`, `static/` | Web UI (overview, files, activity, security center) |
| `screenshots/` | Sample screenshots of every page (for the report) |
| `tests/run_tests.py` | 67 automated security/functionality tests |
| `data/` (auto-created) | database, encrypted files, keys - **back up `data/keys` with the database** |

## 4b. Admin account

Add this line to your `.env` (use the email you register with), then restart `run.bat`:

```
ADMIN_EMAIL=your_email@gmail.com
```

Register / sign in with that email and an **Admin Panel** item appears in the sidebar. Admins can see users,
lock/unlock/disable accounts and read the system log - but never file names or contents.

## 4c. Extra features

| Feature | Where |
|---|---|
| Forgot password (emailed reset code) | Sign-in page -> "Forgot password?" |
| Email security alerts (new sign-in, lockout, password change, file probing, integrity failure, attack detected) | Security Center -> Email security alerts |
| Admin panel (users, status, lock/unlock/disable, alert history, system log) | Sidebar -> Admin Panel |

## 5. Live demo script (about 6 minutes)

1. **Register** an account -> **sign in** -> OTP arrives by email -> enter it. Show a wrong OTP being rejected.
2. **Upload** a text file with an obvious sentence in it. Click **Inspect**: show the ciphertext hex, nonce, sizes.
3. Open the `data\storage` folder: only unreadable `.bin` files. (Optional: open one in Notepad.)
4. **Download** the file and open it: identical to the original.
5. Click **Run tamper tests** on the Inspect page: flipped bit rejected, wrong-user context rejected.
6. Sign in as a **second account**: it sees no files from the first. Paste the first file's download URL: you get a 404, and the attempt appears in the second account's **Activity** log.
7. **Security** page -> **Simulate attack** -> window flagged as ANOMALY with reasons. Click **Clear**.
8. Click **Forgot password?**, reset the password with the emailed code, sign in with the new password.
9. Open your inbox: show the security alert emails (new sign-in, suspicious activity).
10. Sign in as the **admin**: show users, disable a user (their session ends immediately), then re-enable.
11. Show the test report: 67/67 passed.
