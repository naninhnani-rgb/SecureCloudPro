# SecureCloud Pro - automated test results

Run on 30 Nov 2026 14:24 - **67/67 passed**

| # | Category | Test | Result | Evidence |
|---|---|---|---|---|
| 1 | Authentication | Weak password rejected | PASS | HTTP 400 |
| 2 | Authentication | Duplicate email rejected | PASS | HTTP 409 |
| 3 | Authentication | Wrong password rejected | PASS | HTTP 401 |
| 4 | Authentication | Password alone does not grant access (OTP required) | PASS | dashboard -> HTTP 302 |
| 5 | Authentication | Wrong OTP rejected | PASS | HTTP 401 |
| 6 | Authentication | Correct OTP accepted | PASS | verify HTTP 302, dashboard HTTP 200 |
| 7 | Authentication | OTP cannot be reused (single-use) | PASS | replay HTTP 400 |
| 8 | Authentication | Expired OTP rejected | PASS | HTTP 400 |
| 9 | Authentication | OTP locked after 5 wrong attempts (even correct code fails) | PASS | 6th try HTTP 400 |
| 10 | Authentication | OTP resend rate-limited | PASS | cooldown message shown |
| 11 | Authentication | Account locked after 5 failed logins (correct password also blocked) | PASS | HTTP 429 |
| 12 | Authentication | Logout ends the session | PASS | dashboard after logout -> HTTP 302 |
| 13 | Web security | POST without CSRF token rejected | PASS | HTTP 400 |
| 14 | Web security | Unauthenticated access redirected to login | PASS | dashboard 302, download 302 |
| 15 | Web security | Security headers present | PASS | CSP, X-Frame-Options, nosniff |
| 16 | Encrypted storage | File stored as encrypted .bin | PASS | 49 B plaintext -> 77 B on disk (12 nonce + 16 tag) |
| 17 | Encrypted storage | No plaintext found in storage folder or database | PASS | scanned every stored file + SQLite file |
| 18 | Encrypted storage | Download is byte-for-byte identical to original | PASS | SHA-256 91177db994a4e6f8... matches |
| 19 | Encrypted storage | Same content encrypts differently each time (random nonce + key) | PASS | two identical uploads -> different ciphertext |
| 20 | Access control | Second account does not see first account's files | PASS | files page + overview checked; owner still sees it |
| 21 | Access control | Direct download URL of another user's file blocked | PASS | HTTP 404 |
| 22 | Access control | Another user cannot delete the file | PASS | HTTP 404 |
| 23 | Access control | Cross-user attempt recorded in activity log | PASS | 1 unauthorized_download event(s) |
| 24 | Integrity / tampering | Flipping 1 bit in the stored ciphertext blocks download | PASS | HTTP 302, no file served |
| 25 | Integrity / tampering | Integrity failure recorded in activity log | PASS | integrity_failure event logged |
| 26 | Integrity / tampering | File downloads again after the original bytes are restored | PASS | control test |
| 27 | Integrity / tampering | Swapping ciphertext between files is detected (AAD binding) | PASS | HTTP 302 |
| 28 | Integrity / tampering | Built-in live tamper test passes all 3 checks | PASS | 2 x rejected + control OK |
| 29 | Upload validation | Disallowed file type rejected | PASS | malware.exe not stored |
| 30 | Upload validation | Empty file rejected | PASS | empty.txt not stored |
| 31 | Upload validation | Oversized file (>10 MB) rejected | PASS | HTTP 413 |
| 32 | Upload validation | Path-traversal filename sanitised | PASS | stored as plain 'evil.txt' |
| 33 | Monitoring | All app pages render for a signed-in user | PASS | {'/dashboard': 200, '/files': 200, '/activity': 200, '/security': 200} |
| 34 | Monitoring | Activity log shows events | PASS | login_success + upload visible |
| 35 | Monitoring | Normal user activity is NOT flagged | PASS | no false alarm for a quiet account |
| 36 | Monitoring | Simulated attack IS flagged as anomaly | PASS | window flagged on /security |
| 37 | Monitoring | Simulated events can be cleared | PASS | back to normal |
| 38 | Password reset | Reset request gives the same answer for unknown and known emails | PASS | no account enumeration; no code issued for unknown email |
| 39 | Password reset | Wrong reset code rejected | PASS | HTTP 400 |
| 40 | Password reset | Weak new password rejected | PASS | HTTP 400 |
| 41 | Password reset | A sign-in code cannot be used to reset a password (codes are purpose-bound) | PASS | HTTP 400 |
| 42 | Password reset | Correct code sets the new password | PASS | HTTP 302 |
| 43 | Password reset | Old password stops working, new password works | PASS | old 401, new 302 |
| 44 | Password reset | Reset code is single-use | PASS | HTTP 400 |
| 45 | Email alerts | Password change emails the owner | PASS | password_changed alert sent |
| 46 | Email alerts | Account lockout emails the owner | PASS | account_locked alert sent |
| 47 | Email alerts | Blocked access to a file alerts its owner | PASS | owner notified when another user probes the file |
| 48 | Email alerts | File integrity failure alerts the owner | PASS | integrity_failure alert sent |
| 49 | Email alerts | Detected attack alerts the user | PASS | anomaly alert sent |
| 50 | Email alerts | New sign-in notification is sent | PASS | 1 new_login alert(s) |
| 51 | Email alerts | Alerts can be switched off (routine alerts stop) | PASS | no new sign-in email after opting out |
| 52 | Email alerts | Critical alerts are still sent when alerts are off | PASS | lockout alert delivered |
| 53 | Email alerts | Alerts are throttled (no email flooding) | PASS | 2 sign-ins in 2 min -> 1 email |
| 54 | Email alerts | Alerts are listed on the Security page | PASS | alert history visible |
| 55 | Admin panel | Regular user cannot open the admin panel | PASS | HTTP 403, attempt logged |
| 56 | Admin panel | Regular user cannot use admin actions | PASS | HTTP 403 |
| 57 | Admin panel | Admin can open the panel and sees all users | PASS | HTTP 200 |
| 58 | Admin panel | Admin panel never shows file names | PASS | metadata only |
| 59 | Admin panel | Admin has no special access to other users' files | PASS | HTTP 404 |
| 60 | Admin panel | Disabling a user ends their session and blocks sign-in | PASS | session 302, sign-in 403 |
| 61 | Admin panel | Re-enabling a user restores access | PASS | HTTP 302 |
| 62 | Admin panel | Admin cannot disable their own account | PASS | self-lockout prevented |
| 63 | Admin panel | Admin can unlock a locked account | PASS | before 429, after 302 |
| 64 | Admin panel | System log shows all users' events but hides file names | PASS | HTTP 200 |
| 65 | Admin panel | Admin actions are recorded in the log | PASS | admin_disable + admin_unlock events |
| 66 | Upgrade | An existing (older) database is upgraded automatically and old accounts keep working | PASS | new columns added, legacy user signs in |
| 67 | Reliability | No 'database is locked' / 500 errors under 100 concurrent requests | PASS | 100 requests, statuses [401, 429], errors 0 |
