"""HTTP server: routes, cookies, CSRF checks, security headers and static files."""
import argparse
import json
import mimetypes
import os
import re
import signal
import sqlite3
import sys
import time
import traceback
from dataclasses import dataclass, field
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Callable, NamedTuple
from urllib.parse import parse_qs, unquote, urlsplit
from uuid import uuid4

import psycopg

from auth import SESSION_SECONDS, AuthFailure, LocalAuth, SupabaseAuth
from database import PostgresStore, SqliteStore
from errors import AppFailure
from mailer import ResendMailer
from payments import PRODUCTS, UUID_PATTERN, StripePayments, list_payments
from settings import LOOPBACK, load_env, read_config

ROOT = Path(__file__).resolve().parent
PUBLIC = ROOT / "public"
SESSION_COOKIE = "app_session"
VERIFIER_COOKIE = "app_verifier"
WEBHOOK_PATH = "/api/stripe/webhook"
MAX_BODY = 256 * 1024
SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; "
        "object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"),
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "X-Frame-Options": "DENY",
}


@dataclass(frozen=True)
class Response:
    body: dict | bytes
    status: int = 200
    cookies: tuple = ()
    headers: dict = field(default_factory=dict)


class Route(NamedTuple):
    method: str
    pattern: re.Pattern
    signed_in: bool
    mode: str | None
    handler: Callable


ROUTES = []


def route(method, pattern, *, signed_in=False, mode=None):
    """Register a handler. Pattern groups become its arguments after the request."""
    def register(handler):
        ROUTES.append(Route(method, re.compile(pattern), signed_in, mode, handler))
        return handler
    return register


@route("GET", "/api/health")
def health(request):
    request.db.execute("SELECT 1")
    return Response({"ok": True, "mode": request.server.auth.mode})


@route("GET", "/api/config")
def config(request):
    server = request.server
    return Response({
        "app_name": server.config.app_name,
        "auth_mode": server.auth.mode,
        "google_oauth": server.auth.mode == "supabase",
        "stripe_enabled": server.payments is not None,
        "email_enabled": server.mailer.enabled,
    })


@route("GET", "/api/me")
def me(request):
    return Response({"user": request.server.auth.current(request.db, request.cookie(SESSION_COOKIE))})


@route("POST", "/api/auth/signup")
def signup(request):
    auth, (email, password) = request.server.auth, request.credentials()
    if auth.mode == "sqlite":
        return request.signed_in(auth.signup(request.db, request.client_ip, email, password))
    session, verifier = auth.signup_password(request.db, request.client_ip, email, password)
    if session is None:
        return Response({"confirmation_required": True}, cookies=(request.verifier_cookie(verifier),))
    return request.signed_in(session)


@route("POST", "/api/auth/login")
def login(request):
    auth, (email, password) = request.server.auth, request.credentials()
    log_in = auth.login if auth.mode == "sqlite" else auth.login_password
    return request.signed_in(log_in(request.db, request.client_ip, email, password))


@route("POST", "/api/auth/otp", mode="supabase")
def send_otp(request):
    email = parse_email(request.json_body())
    verifier = request.server.auth.send_otp(request.db, request.client_ip, email)
    return Response({"sent": True}, cookies=(request.verifier_cookie(verifier),))


@route("POST", "/api/auth/verify", mode="supabase")
def verify_otp(request):
    data = request.json_body()
    code = parse_text(data, "code", 10)
    if not re.fullmatch(r"[0-9]{6,10}", code):
        raise AppFailure("Enter the code from your email.")
    return request.signed_in(
        request.server.auth.verify_otp(request.db, request.client_ip, parse_email(data), code))


@route("POST", "/api/auth/logout")
def logout(request):
    request.server.auth.logout(request.db, request.cookie(SESSION_COOKIE))
    return Response({"ok": True}, cookies=(request.session_cookie(""), request.verifier_cookie("")))


@route("GET", "/auth/google", mode="supabase")
def google_start(request):
    url, verifier = request.server.auth.oauth_start()
    return Response({}, 303, (request.verifier_cookie(verifier),), {"Location": url})


@route("GET", "/auth/callback", mode="supabase")
def oauth_callback(request):
    code = parse_qs(urlsplit(request.path).query).get("code", [""])[0]
    try:
        session = request.server.auth.oauth_exchange(request.db, request.cookie(VERIFIER_COOKIE), code)
    except AuthFailure:
        return Response({}, 303, (request.verifier_cookie(""),), {"Location": "/?auth=failed"})
    return Response({}, 303, (request.session_cookie(session.token), request.verifier_cookie("")), {"Location": "/"})


@route("PATCH", "/api/account", signed_in=True)
def update_account(request):
    data = request.json_body()
    email = parse_email(data) if "email" in data else None
    password = parse_password(data) if "password" in data else None
    if not email and not password:
        raise AppFailure("Send a new email or password.")
    user = request.server.auth.update_user(request.db, request.cookie(SESSION_COOKIE), email=email, password=password)
    return Response({"user": user, "email_change_pending": bool(email) and user["email"] != email})


@route("GET", "/api/items", signed_in=True)
def list_items(request):
    return Response({"items": request.db.execute(
        "SELECT id, title, notes, created_at, updated_at FROM items WHERE user_id = ? ORDER BY created_at DESC",
        (request.user["id"],)).fetchall()})


@route("POST", "/api/items", signed_in=True)
def create_item(request):
    data, now = request.json_body(), time.time()
    title = parse_text(data, "title", 200)
    notes = parse_text(data, "notes", 5000, required=False)
    return Response({"item": request.db.execute(
        "INSERT INTO items (id, user_id, title, notes, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?) "
        "RETURNING id, title, notes, created_at, updated_at",
        (str(uuid4()), request.user["id"], title, notes, now, now)).fetchone()}, 201)


@route("PATCH", f"/api/items/({UUID_PATTERN})", signed_in=True)
def update_item(request, item_id):
    data = request.json_body()
    title = parse_text(data, "title", 200) if "title" in data else None
    notes = parse_text(data, "notes", 5000, required=False) if "notes" in data else None
    if title is None and notes is None:
        raise AppFailure("Send a new title or notes.")
    item = request.db.execute(
        "UPDATE items SET title = COALESCE(?, title), notes = COALESCE(?, notes), updated_at = ? "
        "WHERE id = ? AND user_id = ? RETURNING id, title, notes, created_at, updated_at",
        (title, notes, time.time(), item_id, request.user["id"])).fetchone()
    if item is None:
        raise AppFailure("Item not found.", 404)
    return Response({"item": item})


@route("DELETE", f"/api/items/({UUID_PATTERN})", signed_in=True)
def delete_item(request, item_id):
    if request.db.execute("DELETE FROM items WHERE id = ? AND user_id = ? RETURNING id",
                          (item_id, request.user["id"])).fetchone() is None:
        raise AppFailure("Item not found.", 404)
    return Response({"ok": True})


@route("POST", "/api/billing/checkout", signed_in=True)
def checkout(request):
    payments, data = request.payments(), request.json_body()
    key = parse_text(data, "product", 100)
    if key not in PRODUCTS:
        raise AppFailure("Choose a product.")
    product = PRODUCTS[key]
    return Response(payments.create_checkout(
        request.db, request.user, amount_cents=product.amount_cents, currency=product.currency,
        product_name=product.name, description=product.description, metadata={"product": key},
        idempotency_key=parse_text(data, "idempotency_key", 100, required=False) or str(uuid4())))


@route("GET", "/api/billing/payments", signed_in=True)
def payment_history(request):
    return Response({"payments": list_payments(request.db, request.user["id"])})


@route("POST", WEBHOOK_PATH)
def stripe_webhook(request):
    return Response(request.payments().handle_webhook(
        request.db, request.raw_body(), request.headers.get("Stripe-Signature", "")))


def parse_text(data, name, maximum, *, required=True):
    text = data.get(name, "")
    if not isinstance(text, str):
        raise AppFailure(f"{name} must be text.")
    text = text.strip()
    if required and not text:
        raise AppFailure(f"{name} is required.")
    if len(text) > maximum:
        raise AppFailure(f"{name} must be {maximum} characters or fewer.")
    if any(ord(character) < 32 and character not in "\n\r\t" for character in text):
        raise AppFailure(f"{name} contains an unsupported character.")
    return text


def parse_email(data):
    email = parse_text(data, "email", 254).lower()
    if not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", email):
        raise AppFailure("Enter a valid email address.")
    return email


def parse_password(data):
    password = data.get("password")
    if not isinstance(password, str) or not 10 <= len(password) <= 128:
        raise AppFailure("Use a password between 10 and 128 characters.")
    return password


class Handler(BaseHTTPRequestHandler):
    server_version = "app"
    sys_version = ""
    timeout = 30
    db = None
    user = None

    def do_GET(self):
        try:
            self.reply(self.answer())
        except ConnectionError:
            self.close_connection = True

    do_HEAD = do_POST = do_PATCH = do_DELETE = do_GET

    def log_message(self, *args):
        """Stay quiet. The callback URL holds a sign-in code, and the hosting proxy logs requests."""

    def end_headers(self):
        for name, value in SECURITY_HEADERS.items():
            self.send_header(name, value)
        super().end_headers()

    def answer(self):
        try:
            return self.dispatch()
        except AppFailure as error:
            return Response({"error": error.message}, error.status)
        except (sqlite3.IntegrityError, psycopg.IntegrityError):
            return Response({"error": "That change conflicts with an existing record."}, 409)
        except Exception:
            print(f"[500] {self.command} {urlsplit(self.path).path}", file=sys.stderr)
            traceback.print_exc(file=sys.stderr)
            return Response({"error": "Something went wrong. Try again."}, 500)

    def dispatch(self):
        path = urlsplit(self.path).path
        method = "GET" if self.command == "HEAD" else self.command
        if method != "GET" and path != WEBHOOK_PATH and self.cross_site():
            raise AppFailure("This request came from another site.", 403)
        matches = [(entry, found) for entry in ROUTES if (found := entry.pattern.fullmatch(path))
                   and entry.mode in (None, self.server.auth.mode)]
        for entry, found in matches:
            if entry.method == method:
                return self.run(entry, found.groups())
        if matches:
            raise AppFailure("Method not allowed.", 405)
        if path.startswith(("/api/", "/auth/")):
            raise AppFailure("Not found.", 404)
        return self.static(path)

    def run(self, entry, args):
        with self.server.store.open() as self.db:
            if entry.signed_in:
                self.user = self.server.auth.current(self.db, self.cookie(SESSION_COOKIE))
                if self.user is None:
                    raise AuthFailure("Log in to continue.")
                self.db.scope(self.user["id"])
            return entry.handler(self, *args)

    def static(self, path):
        if self.command not in ("GET", "HEAD"):
            raise AppFailure("Method not allowed.", 405)
        name = unquote(path).lstrip("/")
        target = PUBLIC / "index.html" if "\0" in name else (PUBLIC / name).resolve()
        if not target.is_relative_to(PUBLIC):
            raise AppFailure("Not found.", 404)
        if not target.is_file():
            if target.suffix:
                raise AppFailure("Not found.", 404)
            target = PUBLIC / "index.html"
        mime = mimetypes.guess_type(target.name)[0] or "application/octet-stream"
        if mime.startswith("text/"):
            mime += "; charset=utf-8"
        return Response(target.read_bytes(), headers={"Content-Type": mime, "Cache-Control": "no-cache"})

    def reply(self, response):
        body = response.body
        if not isinstance(body, bytes):
            body = json.dumps(body, ensure_ascii=False, default=str).encode()
        self.send_response(response.status)
        headers = {"Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store",
                   "Content-Length": str(len(body)), **response.headers}
        for name, value in headers.items():
            self.send_header(name, value)
        for cookie in response.cookies:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def cross_site(self):
        origin = self.headers.get("Origin")
        return (origin is not None and origin not in self.server.origins
                or self.headers.get("Sec-Fetch-Site", "same-origin") not in ("same-origin", "none"))

    def raw_body(self):
        length = self.headers.get("Content-Length", "")
        if not re.fullmatch(r"[0-9]{1,9}", length):
            raise AppFailure("Send a Content-Length header.", 411)
        if int(length) > MAX_BODY:
            raise AppFailure("The request is too large.", 413)
        try:
            return self.rfile.read(int(length))
        except TimeoutError:
            raise AppFailure("The request body did not arrive in time.", 408) from None

    def json_body(self):
        if self.headers.get_content_type() != "application/json":
            raise AppFailure("Send application/json content.", 415)
        raw = self.raw_body()
        try:
            data = json.loads(raw)
            # Lone surrogates parse as JSON but cannot be stored or sent back as UTF-8.
            json.dumps(data, ensure_ascii=False).encode()
        except ValueError:
            raise AppFailure("The request body is not valid JSON.") from None
        if not isinstance(data, dict):
            raise AppFailure("Send a JSON object.")
        return data

    def credentials(self):
        data = self.json_body()
        return parse_email(data), parse_password(data)

    def payments(self):
        if self.server.payments is None:
            raise AppFailure("Payments are not configured.", 503)
        return self.server.payments

    @property
    def client_ip(self):
        header = self.server.config.client_ip_header
        return (self.headers.get(header) if header else None) or self.client_address[0]

    def signed_in(self, session):
        return Response({"user": session.user}, cookies=(
            self.session_cookie(session.token), self.verifier_cookie("")))

    def cookie(self, name):
        jar = SimpleCookie()
        try:
            jar.load(self.headers.get("Cookie", ""))
        except CookieError:
            return ""
        return jar[name].value if name in jar else ""

    def session_cookie(self, token):
        return self.set_cookie(SESSION_COOKIE, token, "/", SESSION_SECONDS)

    def verifier_cookie(self, verifier):
        return self.set_cookie(VERIFIER_COOKIE, verifier, "/auth/callback", 3600)

    def set_cookie(self, name, value, path, max_age):
        secure = "; Secure" if self.server.config.secure_cookies else ""
        return f"{name}={value}; Path={path}; HttpOnly; SameSite=Lax; Max-Age={max_age if value else 0}{secure}"


class AppServer(ThreadingHTTPServer):
    daemon_threads = False
    request_queue_size = 128

    def __init__(self, address, config):
        self.config = config
        self.origins = {config.origin}
        origin = urlsplit(config.origin)
        if origin.hostname in LOOPBACK:
            self.origins |= {f"{origin.scheme}://{name}:{origin.port}" for name in ("localhost", "127.0.0.1")}
        self.payments = StripePayments(config.stripe, config.origin) if config.stripe else None
        self.mailer = ResendMailer(config.resend)
        if config.supabase:
            self.auth = SupabaseAuth(config.supabase, config.origin)
            self.store = PostgresStore(config.supabase.db_url)
        else:
            self.auth = LocalAuth()
            self.store = SqliteStore(config.data_dir / "app.sqlite3")
        super().__init__(address, Handler)

    def server_close(self):
        super().server_close()
        self.store.close()


def interrupt(*_):
    raise KeyboardInterrupt


def main():
    load_env(ROOT)
    parser = argparse.ArgumentParser(description="Run the backend.")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=int(os.getenv("PORT") or 8000))
    parser.add_argument("--preview", action="store_true",
                        help="allow SQLite behind a temporary https://*.trycloudflare.com tunnel")
    args = parser.parse_args()
    try:
        config = read_config(os.environ, base_dir=ROOT, host=args.host, port=args.port, preview=args.preview)
        server = AppServer((args.host, args.port), config)
    except (RuntimeError, OSError) as error:
        sys.exit(str(error))
    # As PID 1 in a container, Python ignores SIGTERM unless a handler is installed.
    signal.signal(signal.SIGTERM, interrupt)
    print(f"{config.app_name} is ready at {config.origin} ({server.auth.mode})", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
