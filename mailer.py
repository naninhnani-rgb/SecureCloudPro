"""Sends emails (OTP codes and security alerts) over SMTP."""
import os
import smtplib
from email.message import EmailMessage


def smtp_configured() -> bool:
    return bool(os.environ.get("SMTP_USER") and os.environ.get("SMTP_PASSWORD"))


def send_mail(to_addr: str, subject: str, body: str):
    """Returns (ok, error_message)."""
    if not smtp_configured():
        return False, "SMTP not configured"
    host = os.environ.get("SMTP_HOST", "smtp.gmail.com")
    port = int(os.environ.get("SMTP_PORT", "587"))
    user = os.environ["SMTP_USER"]
    password = os.environ["SMTP_PASSWORD"].replace(" ", "")
    sender = os.environ.get("SMTP_FROM", user)

    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = sender
    msg["To"] = to_addr
    msg.set_content(body)
    try:
        with smtplib.SMTP(host, port, timeout=15) as smtp:
            smtp.starttls()
            smtp.login(user, password)
            smtp.send_message(msg)
        return True, None
    except Exception as exc:  # noqa: BLE001 - report any failure to the caller
        return False, f"{type(exc).__name__}: {exc}"


def send_otp_email(to_addr: str, code: str, ttl_minutes: int, purpose: str = "login"):
    if purpose == "reset":
        subject = "Reset your SecureCloud Pro password"
        intro = f"Your SecureCloud Pro password reset code is: {code}"
        outro = "If you did not request a password reset, ignore this email - your password is unchanged."
    else:
        subject = "Your SecureCloud Pro verification code"
        intro = f"Your SecureCloud Pro verification code is: {code}"
        outro = "If you did not try to sign in, ignore this email."
    return send_mail(to_addr, subject,
                     f"{intro}\n\nIt expires in {ttl_minutes} minutes and can be used once.\n{outro}\n")
