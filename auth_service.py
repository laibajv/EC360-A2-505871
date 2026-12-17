"""
QuickCart Microservices - Authentication Service
Jira Story: QM-5 Customer Registration with Email Verification
"""
import hashlib
import hmac
import os
import re
import secrets
import time

SECRET_KEY = b"quickcart-dev-secret"
TOKEN_TTL_SECONDS = 24 * 60 * 60  # 24-hour verification token
EMAIL_PATTERN = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

# In-memory "database" table of users
_users = {}


class RegistrationError(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status
        self.message = message


def hash_password(password, salt=None):
    """Hash a password with PBKDF2-HMAC-SHA256 and a random salt."""
    salt = salt or os.urandom(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 100_000)
    return salt.hex() + "$" + digest.hex()


def verify_password(password, stored):
    salt_hex, _ = stored.split("$")
    return hmac.compare_digest(hash_password(password, bytes.fromhex(salt_hex)), stored)


def make_verification_token(email, issued_at=None):
    """Create a signed HMAC token that is valid for 24 hours."""
    issued_at = int(issued_at or time.time())
    payload = f"{email}|{issued_at}"
    signature = hmac.new(SECRET_KEY, payload.encode(), hashlib.sha256).hexdigest()
    return f"{payload}|{signature}"


def check_verification_token(token, now=None):
    try:
        email, issued_at, signature = token.split("|")
    except ValueError:
        return None
    expected = hmac.new(SECRET_KEY, f"{email}|{issued_at}".encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(signature, expected):
        return None
    if (now or time.time()) - int(issued_at) > TOKEN_TTL_SECONDS:
        return None
    return email


def register_user(email, password):
    """POST /register - returns (http_status, response_body)."""
    email = email.strip().lower()
    if not EMAIL_PATTERN.match(email):
        raise RegistrationError(400, "Invalid email address")
    if len(password) < 12:
        raise RegistrationError(400, "Password must be at least 12 characters")
    if email in _users:
        raise RegistrationError(409, "An account with this email already exists")

    _users[email] = {
        "email": email,
        "password_hash": hash_password(password),
        "verified": False,
        "user_id": secrets.token_hex(8),
    }
    token = make_verification_token(email)
    send_verification_email(email, token)
    return 201, {"email": email, "status": "pending_verification"}


def verify_email(token):
    email = check_verification_token(token)
    if email is None or email not in _users:
        raise RegistrationError(400, "Invalid or expired verification token")
    _users[email]["verified"] = True
    return 200, {"email": email, "status": "verified"}


def send_verification_email(email, token):
    # Placeholder for the asynchronous email worker (SendGrid relay)
    print(f"[email-worker] Verification link sent to {email}")


def reset_store():
    _users.clear()
