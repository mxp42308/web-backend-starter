import json
import stat
import unittest
from unittest.mock import patch

from mailer import ResendMailer
from server import SECURITY_HEADERS
from settings import ResendConfig
from support import PASSWORD, Client, ServerCase


class LocalAuthTests(ServerCase):
    def test_signup_login_and_logout(self):
        user = self.client.signup("Ada@Example.com")
        self.assertEqual(user["email"], "ada@example.com")
        self.assertEqual(self.client.request("GET", "/api/me")[1], {"user": user})

        old_session = dict(self.client.cookies)
        self.assertEqual(self.client.request("POST", "/api/auth/logout")[0], 200)
        self.assertEqual(self.client.request("GET", "/api/me")[1], {"user": None})
        self.client.cookies = old_session
        self.assertEqual(self.client.request("GET", "/api/me")[1], {"user": None})

        status, body, _ = self.client.request(
            "POST", "/api/auth/login", {"email": "ada@example.com", "password": PASSWORD})
        self.assertEqual((status, body), (200, {"user": user}))

    def test_session_cookie_is_http_only_and_the_database_never_stores_it(self):
        _, _, headers = self.client.request(
            "POST", "/api/auth/signup", {"email": "ada@example.com", "password": PASSWORD})
        self.assertIn("HttpOnly; SameSite=Lax", headers["Set-Cookie"])
        with self.server.store.open() as db:
            stored = str(db.execute("SELECT * FROM sessions").fetchall()) + str(
                db.execute("SELECT * FROM users").fetchall())
        self.assertNotIn(self.client.cookies["app_session"], stored)
        self.assertNotIn(PASSWORD, stored)

    def test_rejected_sign_ins(self):
        self.client.signup("ada@example.com")
        guest = Client(self.port)
        for path, body, expected in (
            ("/api/auth/login", {"email": "ada@example.com", "password": "wrong password"}, 401),
            ("/api/auth/login", {"email": "nobody@example.com", "password": PASSWORD}, 401),
            ("/api/auth/signup", {"email": "ada@example.com", "password": PASSWORD}, 409),
            ("/api/auth/signup", {"email": "not-an-email", "password": PASSWORD}, 400),
            ("/api/auth/signup", {"email": "new@example.com", "password": "short"}, 400),
        ):
            with self.subTest(path=path, body=body):
                self.assertEqual(guest.request("POST", path, body)[0], expected)
        self.assertEqual(guest.cookies, {})

    def test_repeated_failures_are_rate_limited(self):
        attempt = {"email": "ada@example.com", "password": "wrong password"}
        statuses = [self.client.request("POST", "/api/auth/login", attempt)[0] for _ in range(13)]
        self.assertEqual(statuses, [401] * 12 + [429])

    def test_account_update(self):
        self.client.signup("ada@example.com")
        other_device = Client(self.port)
        other_device.request("POST", "/api/auth/login", {"email": "ada@example.com", "password": PASSWORD})
        Client(self.port).signup("grace@example.com")

        status, body, _ = self.client.request(
            "PATCH", "/api/account", {"email": "lovelace@example.com", "password": "a different password"})
        self.assertEqual((status, body["user"]["email"], body["email_change_pending"]),
                         (200, "lovelace@example.com", False))
        self.assertEqual(self.client.request("GET", "/api/me")[1]["user"]["email"], "lovelace@example.com")
        self.assertIsNone(other_device.request("GET", "/api/me")[1]["user"])
        self.assertEqual(self.client.request("PATCH", "/api/account", {"email": "grace@example.com"})[0], 409)
        self.assertEqual(self.client.request("PATCH", "/api/account", {})[0], 400)

        fresh = Client(self.port)
        login = {"email": "lovelace@example.com", "password": PASSWORD}
        self.assertEqual(fresh.request("POST", "/api/auth/login", login)[0], 401)
        login["password"] = "a different password"
        self.assertEqual(fresh.request("POST", "/api/auth/login", login)[0], 200)

    def test_supabase_routes_do_not_exist_in_local_mode(self):
        for method, path in (("GET", "/auth/google"), ("GET", "/auth/callback"), ("POST", "/api/auth/otp")):
            with self.subTest(path=path):
                self.assertEqual(self.client.request(method, path)[0], 404)


class ItemTests(ServerCase):
    def test_create_read_update_and_delete(self):
        self.client.signup("ada@example.com")
        status, body, _ = self.client.request("POST", "/api/items", {"title": " First ", "notes": "a\nb"})
        item = body["item"]
        self.assertEqual((status, item["title"], item["notes"]), (201, "First", "a\nb"))

        path = f"/api/items/{item['id']}"
        self.assertEqual(self.client.request("PATCH", path, {"title": "Renamed"})[1]["item"]["notes"], "a\nb")
        self.assertEqual([found["title"] for found in self.client.request("GET", "/api/items")[1]["items"]], ["Renamed"])
        self.assertEqual(self.client.request("DELETE", path)[0], 200)
        self.assertEqual(self.client.request("GET", "/api/items")[1], {"items": []})
        self.assertEqual(self.client.request("DELETE", path)[0], 404)

    def test_users_cannot_reach_each_others_items(self):
        self.client.signup("ada@example.com")
        item = self.client.request("POST", "/api/items", {"title": "Private"})[1]["item"]
        stranger = Client(self.port)
        stranger.signup("grace@example.com")
        path = f"/api/items/{item['id']}"
        self.assertEqual(stranger.request("GET", "/api/items")[1], {"items": []})
        self.assertEqual(stranger.request("PATCH", path, {"title": "Taken"})[0], 404)
        self.assertEqual(stranger.request("DELETE", path)[0], 404)
        self.assertEqual(self.client.request("GET", "/api/items")[1]["items"], [item])

    def test_items_need_a_session(self):
        for method, body in (("GET", None), ("POST", {"title": "x"})):
            with self.subTest(method=method):
                self.assertEqual(self.client.request(method, "/api/items", body)[0], 401)

    def test_invalid_bodies(self):
        self.client.signup("ada@example.com")
        as_json = {"Content-Type": "application/json"}
        for body, headers, expected in (
            ({"title": ""}, {}, 400), ({"title": 5}, {}, 400), ({"title": "x" * 201}, {}, 400),
            ({"title": "a\0b"}, {}, 400), (b"[]", as_json, 400), (b"{", as_json, 400),
            (b'{"title": "\\ud800"}', as_json, 400), (b"title=x", {}, 415), (b"x" * (256 * 1024 + 1), as_json, 413),
        ):
            with self.subTest(body=body[:20] if isinstance(body, bytes) else body):
                self.assertEqual(self.client.request("POST", "/api/items", body, headers)[0], expected)
        self.assertEqual(self.client.request("GET", "/api/items")[1], {"items": []})


class HttpTests(ServerCase):
    def test_health_config_and_signed_out_user(self):
        self.assertEqual(self.client.request("GET", "/api/health")[:2], (200, {"ok": True, "mode": "sqlite"}))
        self.assertEqual(self.client.request("GET", "/api/me")[:2], (200, {"user": None}))
        self.assertEqual(self.client.request("GET", "/api/config")[1], {
            "app_name": "Web Backend Starter", "auth_mode": "sqlite", "google_oauth": False,
            "stripe_enabled": False, "email_enabled": False})

    def test_cross_site_changes_are_rejected(self):
        signup = {"email": "ada@example.com", "password": PASSWORD}
        for headers in ({"Origin": "https://evil.example"}, {"Origin": "null"}, {"Sec-Fetch-Site": "cross-site"},
                        {"Sec-Fetch-Site": "same-site"}):
            with self.subTest(headers=headers):
                self.assertEqual(self.client.request("POST", "/api/auth/signup", signup, headers)[0], 403)
        same_origin = {"Origin": self.origin, "Sec-Fetch-Site": "same-origin"}
        self.assertEqual(self.client.request("POST", "/api/auth/signup", signup, same_origin)[0], 200)
        for method in ("PATCH", "DELETE"):
            self.assertEqual(self.client.request(
                method, "/api/account", {}, {"Origin": "https://evil.example"})[0], 403)

    def test_every_response_has_security_headers(self):
        for method, path, expected in (
            ("GET", "/", 200), ("HEAD", "/", 200), ("GET", "/app.js", 200), ("GET", "/api/health", 200),
            ("GET", "/api/missing", 404), ("GET", "/api/items", 401), ("DELETE", "/api/health", 405), ("PUT", "/", 501),
        ):
            with self.subTest(method=method, path=path):
                status, _, headers = self.client.request(method, path)
                self.assertEqual(status, expected)
                for name, value in SECURITY_HEADERS.items():
                    self.assertEqual(headers.get_all(name), [value])

    def test_static_files_and_page_fallback(self):
        page = self.client.request("GET", "/")[1]
        self.assertIn(b"<!doctype html>", page)
        self.assertNotRegex(page, rb"<script>|<style|style=|onclick")
        self.assertEqual(self.client.request("GET", "/settings/profile")[1], page)
        self.assertIn("javascript", self.client.request("GET", "/app.js")[2]["Content-Type"])
        self.assertEqual(self.client.request("GET", "/missing.js")[0], 404)
        for path in ("/../settings.py", "/%2e%2e/settings.py", "/..%2f..%2fetc/passwd"):
            with self.subTest(path=path):
                self.assertEqual(self.client.request("GET", path)[0], 404)
        self.assertEqual(self.client.request("GET", "/%00")[1], page)

    def test_database_file_is_private(self):
        path = self.folder / "data" / "app.sqlite3"
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)

    def test_failed_request_saves_nothing(self):
        with self.assertRaises(ZeroDivisionError), self.server.store.open() as db:
            db.execute("INSERT INTO stripe_events (id, type, created_at) VALUES ('evt', 'probe', 0)")
            1 / 0
        with self.server.store.open() as db:
            self.assertEqual(db.execute("SELECT * FROM stripe_events").fetchall(), [])


class ClientIpTests(ServerCase):
    env = {"APP_CLIENT_IP_HEADER": "X-Real-IP"}

    def test_rate_limit_uses_the_proxy_header(self):
        def attempt(number, ip):
            body = {"email": f"user{number}@example.com", "password": "wrong password"}
            return self.client.request("POST", "/api/auth/login", body, {"X-Real-IP": ip})[0]

        self.assertEqual({attempt(number, "203.0.113.1") for number in range(60)}, {401})
        self.assertEqual(attempt(61, "203.0.113.1"), 429)
        self.assertEqual(attempt(62, "203.0.113.2"), 401)


class MailerTests(unittest.TestCase):
    message = {"to": "ada@example.com", "subject": "Hello", "text": "Hi", "idempotency_key": "welcome-1"}

    def test_disabled_without_configuration(self):
        mailer = ResendMailer()
        with patch("http.client.HTTPSConnection") as connection:
            self.assertIsNone(mailer.send(**self.message))
        self.assertFalse(mailer.enabled)
        connection.assert_not_called()

    def test_sends_through_resend(self):
        mailer = ResendMailer(ResendConfig("re_fixture", "App <app@example.com>"))
        with patch("http.client.HTTPSConnection") as connection:
            response = connection.return_value.getresponse.return_value
            response.status, response.read.return_value = 200, b'{"id": "email-1"}'
            self.assertEqual(mailer.send(**self.message), "email-1")
            method, path, body, headers = connection.return_value.request.call_args.args
            response.status, response.read.return_value = 422, b'{"message": "bad sender"}'
            with self.assertRaises(RuntimeError):
                mailer.send(**self.message)
        self.assertTrue(mailer.enabled)
        self.assertEqual(connection.call_args.args, ("api.resend.com",))
        self.assertEqual((method, path, headers["Idempotency-Key"]), ("POST", "/emails", "welcome-1"))
        self.assertEqual(json.loads(body), {
            "from": "App <app@example.com>", "to": ["ada@example.com"], "subject": "Hello", "text": "Hi"})


if __name__ == "__main__":
    unittest.main()
