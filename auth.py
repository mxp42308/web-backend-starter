"""Sign-in backends. LocalAuth keeps passwords in SQLite. SupabaseAuth delegates to Supabase Auth.

Both give the browser one opaque session token. The database stores only the token's hash.
"""
import base64
import hashlib
import hmac
import json
import re
import secrets
import time
from typing import NamedTuple
from urllib.parse import urlencode
from uuid import UUID, uuid4

import requests
from cryptography.fernet import Fernet, InvalidToken

from errors import AppFailure

SESSION_SECONDS = 7 * 24 * 3600
ATTEMPT_WINDOW = 15 * 60


class AuthFailure(AppFailure):
    def __init__(self, message, status=401):
        super().__init__(message, status)


class Session(NamedTuple):
    token: str
    user: dict


def fingerprint(value):
    return hashlib.sha256(value.encode()).hexdigest()


def password_hash(password, salt):
    return hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), 240000).hex()


def throttle(db, ip, email, action):
    """Count one try per IP and per email. Commit first, so a failed sign-in still counts."""
    now = time.time()
    limits = (("ip:" + ip, 60), ("email:" + email, 6 if action == "otp" else 12))
    counts = [db.execute("""
        INSERT INTO attempts AS a (key, started, count) VALUES (?, ?, 1)
        ON CONFLICT (key) DO UPDATE SET
          count = CASE WHEN a.started < ? THEN 1 ELSE a.count + 1 END,
          started = CASE WHEN a.started < ? THEN excluded.started ELSE a.started END
        RETURNING count
    """, (fingerprint(f"{action}:{subject}"), now, now - ATTEMPT_WINDOW, now - ATTEMPT_WINDOW)).fetchone()["count"]
        for subject, _ in limits]
    db.execute("DELETE FROM attempts WHERE started < ?", (now - 86400,))
    db.commit()
    if any(count > limit for count, (_, limit) in zip(counts, limits)):
        raise AuthFailure("Too many tries. Wait 15 minutes and try again.", 429)


class LocalAuth:
    mode = "sqlite"

    def signup(self, db, ip, email, password):
        throttle(db, ip, email, "password")
        salt = secrets.token_hex(16)
        user = db.execute(
            "INSERT INTO users (id, email, salt, password, created_at) VALUES (?, ?, ?, ?, ?) "
            "ON CONFLICT (email) DO NOTHING RETURNING id, email",
            (str(uuid4()), email, salt, password_hash(password, salt), time.time())).fetchone()
        if user is None:
            raise AuthFailure("An account with this email already exists. Log in instead.", 409)
        return self._start(db, user)

    def login(self, db, ip, email, password):
        throttle(db, ip, email, "password")
        row = db.execute("SELECT id, email, salt, password FROM users WHERE email = ?", (email,)).fetchone()
        actual = password_hash(password, row["salt"] if row else "0" * 32)
        if row is None or not hmac.compare_digest(row["password"], actual):
            raise AuthFailure("The email or password does not match.")
        return self._start(db, {"id": row["id"], "email": row["email"]})

    def current(self, db, token):
        return db.execute(
            "SELECT u.id, u.email FROM users u JOIN sessions s ON s.user_id = u.id WHERE s.token = ? AND s.expires > ?",
            (fingerprint(token), time.time())).fetchone()

    def logout(self, db, token):
        db.execute("DELETE FROM sessions WHERE token = ?", (fingerprint(token),))

    def update_user(self, db, token, *, email=None, password=None):
        user = self.current(db, token)
        if user is None:
            raise AuthFailure("Log in to update your account.")
        if email:
            if db.execute("SELECT 1 FROM users WHERE email = ? AND id <> ?", (email, user["id"])).fetchone():
                raise AuthFailure("An account with this email already exists.", 409)
            db.execute("UPDATE users SET email = ? WHERE id = ?", (email, user["id"]))
        if password:
            salt = secrets.token_hex(16)
            db.execute("UPDATE users SET salt = ?, password = ? WHERE id = ?",
                       (salt, password_hash(password, salt), user["id"]))
            db.execute("DELETE FROM sessions WHERE user_id = ? AND token <> ?", (user["id"], fingerprint(token)))
        return {**user, "email": email or user["email"]}

    def _start(self, db, user):
        token = secrets.token_urlsafe(32)
        now = time.time()
        db.execute("DELETE FROM sessions WHERE expires <= ?", (now,))
        db.execute("INSERT INTO sessions (token, user_id, expires) VALUES (?, ?, ?)",
                   (fingerprint(token), user["id"], now + SESSION_SECONDS))
        return Session(token, user)


class SupabaseAuth:
    """Supabase Auth over HTTPS.

    cloud_sessions holds each user's Supabase tokens, encrypted with a key derived from the
    browser's session token. A copy of the database alone cannot decrypt them.
    """
    mode = "supabase"

    def __init__(self, config, origin):
        self.url = config.url + "/auth/v1/"
        self.key = config.anon_key
        self.home = origin + "/"
        self.callback = origin + "/auth/callback"

    def oauth_start(self):
        verifier, challenge = _pkce()
        return self.url + "authorize?" + urlencode(
            {"provider": "google", "redirect_to": self.callback, **challenge}), verifier

    def oauth_exchange(self, db, verifier, code):
        """Trade a callback code for a session. Google, email links and sign-up confirmations all end here."""
        denied = AuthFailure("Open the latest sign-in link in the browser that requested it.")
        if not re.fullmatch(r"[A-Za-z0-9_-]{43,128}", verifier) or not 0 < len(code) <= 512:
            raise denied
        return self._start(db, self._request(
            "POST", "token", denied, params={"grant_type": "pkce"}, body={"auth_code": code, "code_verifier": verifier}))

    def send_otp(self, db, ip, email):
        """Email a sign-in link and code. Return the verifier that the link's callback needs."""
        throttle(db, ip, email, "otp")
        verifier, challenge = _pkce()
        self._request("POST", "otp", AuthFailure("The email could not be sent. Check the address.", 400),
                      params={"redirect_to": self.callback}, body={"email": email, "create_user": True, **challenge})
        return verifier

    def verify_otp(self, db, ip, email, code):
        throttle(db, ip, email, "verify")
        return self._start(db, self._request(
            "POST", "verify", AuthFailure("That code is invalid or has expired. Request a new one."),
            body={"email": email, "token": code, "type": "email"}))

    def signup_password(self, db, ip, email, password):
        """Return (session, verifier). The session is None until the user confirms their email."""
        throttle(db, ip, email, "password")
        verifier, challenge = _pkce()
        result = self._request(
            "POST", "signup", AuthFailure("That sign-up was not accepted. Try a different email or password.", 400),
            params={"redirect_to": self.callback}, body={"email": email, "password": password, **challenge})
        return self._start(db, result) if result.get("access_token") else None, verifier

    def login_password(self, db, ip, email, password):
        throttle(db, ip, email, "password")
        return self._start(db, self._request(
            "POST", "token", AuthFailure("The email or password does not match."),
            params={"grant_type": "password"}, body={"email": email, "password": password}))

    def current(self, db, token):
        session = self._resume(db, token)
        if session is None:
            return None
        user_id, access = session
        try:
            user = self._user(self._request("GET", "user", AuthFailure("Log in again."), access=access))
        except AuthFailure as error:
            if error.status != 401:
                raise
            user = None
        if user is None or user["id"] != user_id:
            self._end(db, token)
            return None
        return user

    def logout(self, db, token):
        """End the session here even when Supabase cannot be reached."""
        try:
            session = self._resume(db, token)
            if session:
                self._request("POST", "logout", AuthFailure("Already logged out."),
                              params={"scope": "local"}, access=session[1])
        except AuthFailure:
            pass
        self._end(db, token)

    def update_user(self, db, token, *, email=None, password=None):
        """Change the account. A new email takes effect after the user confirms it."""
        session = self._resume(db, token)
        if session is None:
            raise AuthFailure("Log in to update your account.")
        user_id, access = session
        changes = {name: value for name, value in (("email", email), ("password", password)) if value}
        user = self._user(self._request(
            "PUT", "user", AuthFailure("That email or password was not accepted. Try a different one.", 400),
            params={"redirect_to": self.home}, body=changes, access=access))
        if password:
            db.execute("DELETE FROM cloud_sessions WHERE user_id = ? AND token <> ?", (user_id, fingerprint(token)))
        return user

    def _request(self, method, path, denied, *, params=None, body=None, access=None):
        """Call Supabase Auth and return its JSON object. Raise `denied` when Supabase rejects the request."""
        headers = {"apikey": self.key}
        if access:
            headers["Authorization"] = "Bearer " + access
        unavailable = AuthFailure("Sign-in is unavailable. Try again shortly.", 503)
        try:
            response = requests.request(method, self.url + path, headers=headers, params=params, json=body,
                                        timeout=(4, 12), allow_redirects=False)
            if response.status_code == 429:
                raise AuthFailure("Too many tries. Wait a minute and try again.", 429)
            if response.status_code in (400, 401, 403, 422):
                raise denied
            if not 200 <= response.status_code < 300:
                raise unavailable
            result = response.json() if response.content else {}
        except (requests.RequestException, ValueError):
            raise unavailable from None
        if not isinstance(result, dict):
            raise unavailable
        return result

    def _start(self, db, result):
        credentials = _credentials(result)
        user = self._user(self._request("GET", "user", AuthFailure("Log in again."), access=credentials["access"]))
        token = secrets.token_urlsafe(32)
        now = time.time()
        db.execute("DELETE FROM cloud_sessions WHERE expires <= ?", (now,))
        db.execute("INSERT INTO cloud_sessions (token, user_id, expires, credentials) VALUES (?, ?, ?, ?)",
                   (fingerprint(token), user["id"], now + SESSION_SECONDS, _encrypt(token, credentials)))
        return Session(token, user)

    def _resume(self, db, token):
        """Return (user_id, access_token) for a live session, or None.

        The row lock stops two requests from spending the same single-use refresh token. The
        commit releases it, and keeps refreshed tokens even if the rest of the request fails.
        """
        row = db.execute("SELECT user_id, credentials FROM cloud_sessions WHERE token = ? AND expires > ?" + db.lock,
                         (fingerprint(token), time.time())).fetchone()
        if row is None:
            return None
        try:
            credentials = json.loads(_vault(token).decrypt(row["credentials"]))
            if credentials["until"] < time.time() + 60:
                credentials = _credentials(self._request(
                    "POST", "token", AuthFailure("Log in again."),
                    params={"grant_type": "refresh_token"}, body={"refresh_token": credentials["refresh"]}))
                db.execute("UPDATE cloud_sessions SET credentials = ? WHERE token = ?",
                           (_encrypt(token, credentials), fingerprint(token)))
            db.commit()
        except (InvalidToken, AuthFailure) as error:
            if isinstance(error, AuthFailure) and error.status != 401:
                raise
            self._end(db, token)
            return None
        return str(row["user_id"]), credentials["access"]

    def _end(self, db, token):
        db.execute("DELETE FROM cloud_sessions WHERE token = ?", (fingerprint(token),))
        db.commit()

    @staticmethod
    def _user(data):
        try:
            if not data["email_confirmed_at"] or "@" not in data["email"]:
                raise ValueError
            return {"id": str(UUID(data["id"])), "email": data["email"]}
        except (KeyError, TypeError, ValueError, AttributeError):
            raise AuthFailure("Confirm your email to log in.") from None


def _pkce():
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
    return verifier, {"code_challenge": challenge, "code_challenge_method": "s256"}


def _credentials(result):
    if not all(isinstance(result.get(name), str) and result[name] for name in ("access_token", "refresh_token")):
        raise AuthFailure("The session could not be verified. Log in again.")
    return {"access": result["access_token"], "refresh": result["refresh_token"],
            "until": time.time() + min(int(result.get("expires_in", 3600)), 3600)}


def _vault(token):
    return Fernet(base64.urlsafe_b64encode(hashlib.sha256(("session:" + token).encode()).digest()))


def _encrypt(token, credentials):
    return _vault(token).encrypt(json.dumps(credentials).encode())
