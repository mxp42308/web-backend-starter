import base64
import hashlib
import json
import sys
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit
from uuid import uuid4

import psycopg
import requests

from auth import SupabaseAuth
from database import PostgresStore
from settings import AppConfig, SupabaseConfig, read_config
from support import PASSWORD, STRIPE_ENV, Client, FakeStripe, ServerCase, deliver_webhook

try:
    import pgserver
except ImportError:
    pgserver = None

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from setup_database import apply_migrations, verify_isolation

SUPABASE_ENV = {
    "SUPABASE_URL": "https://project.supabase.co",
    "SUPABASE_PUBLISHABLE_KEY": "sb_publishable_fixture",
    "SUPABASE_DB_URL": "postgresql://postgres.project:secret@aws-0-us-east-1.pooler.supabase.com:5432/postgres",
}


class FakeSupabase:
    """Stands in for the Supabase Auth HTTP API."""

    def __init__(self):
        self.users = {}
        self.access = {}
        self.refresh = {}
        self.challenge = None
        self.pending = None
        self.expires_in = 3600
        self.down = False
        self.confirm_signups = True

    def add_user(self, email, password=PASSWORD):
        self.users[email] = {"id": str(uuid4()), "email": email, "email_confirmed_at": "2026-01-01", "password": password}
        return self.users[email]

    def grant(self, user):
        access, refresh = f"access-{uuid4()}", f"refresh-{uuid4()}"
        self.access[access], self.refresh[refresh] = user, user
        return 200, {"access_token": access, "refresh_token": refresh, "expires_in": self.expires_in}

    def request(self, method, url, **sent):
        if self.down:
            raise requests.ConnectionError("offline")
        assert sent["headers"]["apikey"] == "sb_publishable_fixture"
        status, body = self.answer(method, url.removeprefix("https://project.supabase.co/auth/v1/"),
                                   sent["params"] or {}, sent["json"] or {},
                                   sent["headers"].get("Authorization", "").removeprefix("Bearer "))
        response = requests.Response()
        response.status_code = status
        response._content = b"" if body is None else json.dumps(body).encode()
        return response

    def answer(self, method, path, params, body, access):
        denied = 400, {"msg": "denied"}
        if (method, path) in (("POST", "otp"), ("POST", "signup")):
            self.challenge = body["code_challenge"]
            self.pending = self.users.get(body["email"]) or self.add_user(body["email"], body.get("password"))
            return (200, {}) if path == "otp" or self.confirm_signups else self.grant(self.pending)
        if (method, path) == ("POST", "verify"):
            return self.grant(self.pending) if body["token"] == "123456" and body["type"] == "email" else denied
        if (method, path) == ("POST", "token"):
            if params["grant_type"] == "password":
                user = self.users.get(body["email"])
                return self.grant(user) if user and user["password"] == body["password"] else denied
            if params["grant_type"] == "refresh_token":
                user = self.refresh.pop(body["refresh_token"], None)
                return self.grant(user) if user else denied
            digest = hashlib.sha256(body["code_verifier"].encode()).digest()
            matches = base64.urlsafe_b64encode(digest).decode().rstrip("=") == self.challenge
            return self.grant(self.pending) if matches and body["auth_code"] == "good-code" else denied
        user = self.access.get(access)
        if user is None:
            return 401, {"msg": "bad token"}
        if (method, path) == ("POST", "logout"):
            self.access = {token: owner for token, owner in self.access.items() if token != access}
            return 204, None
        if (method, path) == ("PUT", "user"):
            user["password"] = body.get("password", user["password"])
            return 200, {**user, "new_email": body.get("email")}
        assert (method, path) == ("GET", "user"), (method, path)
        return 200, user


class SupabaseCase(ServerCase):
    def setUp(self):
        super().setUp()
        self.supabase = FakeSupabase()
        patcher = patch("requests.request", self.supabase.request)
        patcher.start()
        self.addCleanup(patcher.stop)

    def me(self, client=None):
        return (client or self.client).request("GET", "/api/me")[1].get("user")

    def login(self, email="ada@example.com"):
        self.supabase.add_user(email)
        status, body, _ = self.client.request("POST", "/api/auth/login", {"email": email, "password": PASSWORD})
        self.assertEqual(status, 200, body)
        return body["user"]

    def stored_session(self):
        with self.server.store.open() as db:
            return db.execute("SELECT * FROM cloud_sessions").fetchone()


class SupabaseAuthTests(SupabaseCase):
    """Supabase sign-in against a SQLite copy of cloud_sessions, so the tests need no Postgres."""

    def setUp(self):
        super().setUp()
        self.server.auth = SupabaseAuth(SupabaseConfig("https://project.supabase.co", "sb_publishable_fixture", ""), self.origin)
        with self.server.store.open() as db:
            db.execute("CREATE TABLE cloud_sessions (token TEXT PRIMARY KEY, user_id TEXT NOT NULL, "
                       "expires REAL NOT NULL, credentials NOT NULL)")

    def test_google_sign_in(self):
        status, _, headers = self.client.request("GET", "/auth/google")
        location = urlsplit(headers["Location"])
        query = {name: values[0] for name, values in parse_qs(location.query).items()}
        self.assertEqual((status, location.netloc, location.path), (303, "project.supabase.co", "/auth/v1/authorize"))
        self.assertEqual((query["provider"], query["redirect_to"], query["code_challenge_method"]),
                         ("google", self.origin + "/auth/callback", "s256"))
        self.assertNotIn(self.client.cookies["app_verifier"], headers["Location"])

        self.supabase.challenge = query["code_challenge"]
        self.supabase.pending = self.supabase.add_user("ada@example.com")
        status, _, headers = self.client.request("GET", "/auth/callback?code=good-code")
        self.assertEqual((status, headers["Location"]), (303, "/"))
        self.assertEqual(self.me()["email"], "ada@example.com")
        self.assertNotIn("app_verifier", self.client.cookies)

    def test_callback_fails_without_the_browser_that_started_it(self):
        self.client.request("POST", "/api/auth/otp", {"email": "ada@example.com"})
        other_browser = Client(self.port)
        other_browser.request("GET", "/auth/google")
        for client, code in ((Client(self.port), "good-code"), (other_browser, "good-code"), (self.client, "bad-code")):
            status, _, headers = client.request("GET", f"/auth/callback?code={code}")
            self.assertEqual((status, headers["Location"]), (303, "/?auth=failed"))
            self.assertIsNone(self.me(client))

    def test_email_code_and_email_link(self):
        self.assertEqual(self.client.request("POST", "/api/auth/otp", {"email": "ada@example.com"})[1], {"sent": True})
        link_browser = Client(self.port)
        link_browser.cookies = dict(self.client.cookies)
        for code, expected in (("abc", 400), ("654321", 401), ("123456", 200)):
            status, body, _ = self.client.request("POST", "/api/auth/verify", {"email": "ada@example.com", "code": code})
            self.assertEqual(status, expected, body)
        self.assertEqual(self.me()["email"], "ada@example.com")
        link_browser.request("GET", "/auth/callback?code=good-code")
        self.assertEqual(self.me(link_browser), self.me())

    def test_password_signup_waits_for_confirmation(self):
        signup = {"email": "ada@example.com", "password": PASSWORD}
        self.assertEqual(self.client.request("POST", "/api/auth/signup", signup)[1], {"confirmation_required": True})
        self.assertIsNone(self.me())
        self.client.request("GET", "/auth/callback?code=good-code")
        self.assertEqual(self.me()["email"], "ada@example.com")

        self.supabase.confirm_signups = False
        instant = Client(self.port)
        self.assertEqual(instant.request("POST", "/api/auth/signup", {**signup, "email": "grace@example.com"})[1]["user"]["email"],
                         "grace@example.com")

    def test_wrong_password_and_unconfirmed_email(self):
        self.supabase.add_user("ada@example.com")["email_confirmed_at"] = None
        for password in ("wrong password", PASSWORD):
            self.assertEqual(self.client.request(
                "POST", "/api/auth/login", {"email": "ada@example.com", "password": password})[0], 401)
        self.assertIsNone(self.stored_session())

    def test_supabase_tokens_are_encrypted_and_never_reach_the_browser(self):
        self.login()
        row = self.stored_session()
        tokens = [*self.supabase.access, *self.supabase.refresh]
        self.assertEqual(len(tokens), 2)
        for token in tokens:
            self.assertNotIn(token.encode(), row["credentials"])
            self.assertNotIn(token, str(self.client.cookies))
        self.assertNotEqual(row["token"], self.client.cookies["app_session"])

    def test_expiring_tokens_are_refreshed_and_saved(self):
        self.supabase.expires_in = 30
        user = self.login()
        before = self.stored_session()["credentials"]
        for _ in range(3):
            self.assertEqual(self.me(), user)
        self.assertNotEqual(self.stored_session()["credentials"], before)
        self.assertEqual(self.client.request("POST", "/api/items", {})[0], 400)
        self.assertEqual(self.me(), user)

    def test_revoked_session_ends_but_an_outage_does_not_end_it(self):
        user = self.login()
        self.supabase.down = True
        self.assertEqual(self.client.request("GET", "/api/me")[0], 503)
        self.supabase.down = False
        self.assertEqual(self.me(), user)
        self.supabase.access.clear()
        self.assertIsNone(self.me())
        self.assertIsNone(self.stored_session())

    def test_logout_works_during_an_outage(self):
        self.supabase.expires_in = 30
        self.login()
        self.supabase.down = True
        self.assertEqual(self.client.request("POST", "/api/auth/logout")[0], 200)
        self.assertIsNone(self.stored_session())

    def test_logout_revokes_the_supabase_session(self):
        self.login()
        self.client.request("POST", "/api/auth/logout")
        self.assertEqual(self.supabase.access, {})

    def test_account_update_reports_a_pending_email(self):
        self.login()
        other_device = Client(self.port)
        other_device.request("POST", "/api/auth/login", {"email": "ada@example.com", "password": PASSWORD})
        body = self.client.request("PATCH", "/api/account", {"email": "new@example.com"})[1]
        self.assertEqual((body["user"]["email"], body["email_change_pending"]), ("ada@example.com", True))
        body = self.client.request("PATCH", "/api/account", {"password": "a different password"})[1]
        self.assertFalse(body["email_change_pending"])
        self.assertIsNone(self.me(other_device))
        self.assertEqual(self.me()["email"], "ada@example.com")

    def test_email_requests_are_rate_limited(self):
        statuses = [self.client.request("POST", "/api/auth/otp", {"email": "ada@example.com"})[0] for _ in range(7)]
        self.assertEqual(statuses, [200] * 6 + [429])


@unittest.skipUnless(pgserver, "pip install pgserver to test against Postgres")
class PostgresTests(SupabaseCase):
    """The hosted setup on a real Postgres: migrations, row security and the full app."""

    def config(self):
        postgres = pgserver.get_server(self.folder / "postgres")
        self.addCleanup(postgres.cleanup)
        self.db_url = postgres.get_uri()
        with psycopg.connect(self.db_url) as connection:
            connection.execute("CREATE ROLE anon; CREATE ROLE authenticated; CREATE SCHEMA auth; "
                               "CREATE TABLE auth.users (id uuid PRIMARY KEY)")
        with self.assertRaisesRegex(RuntimeError, "setup_database"):
            PostgresStore(self.db_url)
        apply_migrations(self.db_url)
        apply_migrations(self.db_url)
        base = read_config(STRIPE_ENV, base_dir=self.folder, port=self.port)
        return AppConfig(**{**vars(base), "supabase": SupabaseConfig(
            "https://project.supabase.co", "sb_publishable_fixture", self.db_url)})

    def sql(self, statement, args=()):
        with psycopg.connect(self.db_url) as connection:
            return connection.execute(statement, args)

    def login(self, email="ada@example.com"):
        user = self.supabase.add_user(email)
        self.sql("INSERT INTO auth.users VALUES (%s)", (user["id"],))
        client = Client(self.port)
        client.request("POST", "/api/auth/login", {"email": email, "password": PASSWORD})
        self.assertEqual(self.me(client)["id"], user["id"])
        return client, user["id"]

    def test_app_runs_on_postgres(self):
        self.assertEqual(self.client.request("GET", "/api/health")[1], {"ok": True, "mode": "supabase"})
        self.supabase.expires_in = 30
        ada, _ = self.login()
        item = ada.request("POST", "/api/items", {"title": "100% private?"})[1]["item"]
        path = f"/api/items/{item['id']}"
        self.assertEqual(ada.request("PATCH", path, {"notes": "kept"})[1]["item"]["title"], "100% private?")

        grace, _ = self.login("grace@example.com")
        self.assertEqual(grace.request("GET", "/api/items")[1], {"items": []})
        self.assertEqual(grace.request("DELETE", path)[0], 404)
        self.assertEqual(len(ada.request("GET", "/api/items")[1]["items"]), 1)
        self.assertEqual(ada.request("DELETE", path)[0], 200)
        self.assertEqual(ada.request("POST", "/api/auth/logout")[0], 200)
        self.assertIsNone(self.me(ada))

    def test_row_security_holds_without_a_where_clause(self):
        ada, ada_id = self.login()
        _, grace_id = self.login("grace@example.com")
        ada.request("POST", "/api/items", {"title": "Private"})
        with self.server.store.open() as db:
            self.assertEqual(db.execute("SELECT * FROM items").fetchall(), [])
            db.scope(grace_id)
            self.assertEqual(db.execute("SELECT * FROM items").fetchall(), [])
            db.scope(ada_id)
            self.assertEqual(len(db.execute("SELECT * FROM items").fetchall()), 1)
            db.commit()
            self.assertEqual(db.execute("SELECT * FROM items").fetchall(), [])
        with self.assertRaises(psycopg.errors.InsufficientPrivilege), self.server.store.open() as db:
            db.scope(ada_id)
            db.execute("DELETE FROM payments")

    def test_setup_check_passes_and_detects_missing_row_security(self):
        verify_isolation(self.db_url)
        self.assertEqual(self.sql("SELECT count(*) FROM app.items").fetchone()[0], 0)
        self.sql("ALTER TABLE app.payments DISABLE ROW LEVEL SECURITY")
        with self.assertRaisesRegex((RuntimeError, psycopg.Error), "payments"):
            verify_isolation(self.db_url)

    def test_paid_webhook_on_postgres(self):
        ada, _ = self.login()
        fake = FakeStripe()
        with patch("stripe.checkout.Session.create", fake.create), patch("stripe.checkout.Session.retrieve", fake.retrieve):
            self.assertEqual(ada.request("POST", "/api/billing/checkout", {"product": "example"})[0], 200)
            session_id = fake.pay()
            self.assertEqual(deliver_webhook(self.port, session_id), (200, {"received": True}))
            self.assertEqual(deliver_webhook(self.port, session_id), (200, {"received": True, "duplicate": True}))
        self.assertEqual(ada.request("GET", "/api/billing/payments")[1]["payments"][0]["status"], "paid")


class SettingsTests(unittest.TestCase):
    def read(self, env, **options):
        return read_config(env, base_dir=Path("/tmp/app"), **options)

    def test_defaults_to_local_mode(self):
        config = self.read({"SUPABASE_URL": "", "PORT": "1"})
        self.assertEqual((config.origin, config.secure_cookies, config.supabase, config.stripe, config.resend),
                         ("http://127.0.0.1:8000", False, None, None, None))

    def test_hosted_configuration(self):
        config = self.read({
            **SUPABASE_ENV, "APP_ORIGIN": "https://app.example.com/", "APP_REQUIRE_SUPABASE": "1",
            "STRIPE_SECRET_KEY": "rk_live_fixture", "STRIPE_WEBHOOK_SECRET": "whsec_fixture",
            "RESEND_API_KEY": "re_fixture", "RESEND_FROM_EMAIL": "App <app@example.com>",
        }, host="0.0.0.0", port=8080)
        self.assertEqual((config.origin, config.secure_cookies, config.stripe.live_mode, config.supabase.url),
                         ("https://app.example.com", True, True, "https://project.supabase.co"))
        for secret in ("secret@", "rk_live_fixture", "whsec_fixture", "re_fixture"):
            self.assertNotIn(secret, repr(config))

    def test_direct_database_host_is_accepted(self):
        self.read({**SUPABASE_ENV, "SUPABASE_DB_URL": "postgresql://postgres:secret@db.project.supabase.co:5432/postgres"})

    def test_invalid_configuration_is_rejected(self):
        hosted = {**SUPABASE_ENV, "APP_ORIGIN": "https://app.example.com"}
        for env in (
            {"APP_ORIGIN": "http://app.example.com"}, {"APP_ORIGIN": "https://app.example.com"},
            {**hosted, "APP_ORIGIN": "https://app.example.com/path"}, {**hosted, "APP_ORIGIN": "https://u:p@app.example.com"},
            {"APP_REQUIRE_SUPABASE": "1"}, {"SUPABASE_URL": SUPABASE_ENV["SUPABASE_URL"]},
            {**SUPABASE_ENV, "SUPABASE_URL": "https://project.example.com"},
            {**SUPABASE_ENV, "SUPABASE_PUBLISHABLE_KEY": "sb_secret_fixture"},
            {**SUPABASE_ENV, "SUPABASE_DB_URL": SUPABASE_ENV["SUPABASE_DB_URL"].replace("postgres.project", "postgres.other")},
            {**SUPABASE_ENV, "SUPABASE_DB_URL": "postgresql://postgres.project:[YOUR-PASSWORD]@host/postgres"},
            {"STRIPE_SECRET_KEY": "sk_test_fixture"}, {**STRIPE_ENV, "STRIPE_SECRET_KEY": "pk_test_fixture"},
            {**STRIPE_ENV, "STRIPE_WEBHOOK_SECRET": "fixture"},
            {"RESEND_API_KEY": "re_fixture"}, {"RESEND_API_KEY": "fixture", "RESEND_FROM_EMAIL": "app@example.com"},
        ):
            with self.subTest(env=env), self.assertRaises(RuntimeError):
                self.read(env)
        with self.assertRaises(RuntimeError):
            self.read({}, host="0.0.0.0")

    def test_preview_allows_sqlite_only_behind_a_tunnel(self):
        tunnel = {"APP_ORIGIN": "https://quiet-river.trycloudflare.com"}
        config = self.read(tunnel, preview=True)
        self.assertEqual((config.secure_cookies, config.supabase), (True, None))
        for env, options in ((tunnel, {"host": "0.0.0.0"}), ({}, {}), ({"APP_ORIGIN": "https://app.example.com"}, {})):
            with self.subTest(env=env, options=options), self.assertRaises(RuntimeError):
                self.read(env, preview=True, **options)


if __name__ == "__main__":
    unittest.main()
