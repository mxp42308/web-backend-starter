"""A running server, an HTTP client with cookies and a fake Stripe, shared by the tests."""
import hashlib
import hmac
import http.client
import json
import socket
import tempfile
import threading
import time
import unittest
from http.cookies import SimpleCookie
from pathlib import Path

import stripe

from server import AppServer
from settings import read_config

PASSWORD = "correct horse battery"
STRIPE_ENV = {"STRIPE_SECRET_KEY": "sk_test_fixture", "STRIPE_WEBHOOK_SECRET": "whsec_fixture"}


class Client:
    def __init__(self, port):
        self.port = port
        self.cookies = {}

    def request(self, method, path, body=None, headers=None):
        """Return (status, body, headers). JSON bodies are parsed."""
        sent = {"Cookie": "; ".join(f"{name}={value}" for name, value in self.cookies.items())}
        if isinstance(body, dict):
            body = json.dumps(body).encode()
            sent["Content-Type"] = "application/json"
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=20)
        try:
            connection.request(method, path, body, {**sent, **(headers or {})})
            response = connection.getresponse()
            content = response.read()
        finally:
            connection.close()
        for header in response.headers.get_all("Set-Cookie", []):
            for name, morsel in SimpleCookie(header).items():
                if morsel["max-age"] == "0":
                    self.cookies.pop(name, None)
                else:
                    self.cookies[name] = morsel.value
        if response.headers.get_content_type() == "application/json" and content:
            content = json.loads(content)
        return response.status, content, response.headers

    def signup(self, email):
        status, body, _ = self.request("POST", "/api/auth/signup", {"email": email, "password": PASSWORD})
        assert status == 200, body
        return body["user"]


class ServerCase(unittest.TestCase):
    env = {}

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            self.port = probe.getsockname()[1]
        self.origin = f"http://127.0.0.1:{self.port}"
        self.server = AppServer(("127.0.0.1", self.port), self.config())
        thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.01})
        thread.start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(thread.join)
        self.addCleanup(self.server.shutdown)
        self.client = Client(self.port)

    def config(self):
        return read_config(self.env, base_dir=self.folder, port=self.port)


class FakeStripe:
    """Stands in for Stripe's Checkout Session API and remembers what the app sent."""

    def __init__(self):
        self.sessions = {}
        self.requests = []
        self.url = "https://checkout.stripe.com/c/pay/cs_test_1"
        self.livemode = False
        self.failure = None

    def create(self, **params):
        if self.failure:
            raise self.failure
        self.requests.append(params)
        session = self.sessions.setdefault(params["idempotency_key"], {
            "id": f"cs_test_{len(self.sessions) + 1}", "object": "checkout.session", "url": self.url,
            "livemode": self.livemode, "mode": params["mode"], "payment_status": "unpaid",
            "currency": params["line_items"][0]["price_data"]["currency"],
            "amount_total": params["line_items"][0]["price_data"]["unit_amount"],
            "client_reference_id": params["client_reference_id"], "metadata": params["metadata"],
            "payment_intent": None})
        return stripe.checkout.Session.construct_from(session, "key")

    def retrieve(self, session_id, **_):
        session = next(found for found in self.sessions.values() if found["id"] == session_id)
        return stripe.checkout.Session.construct_from(session, "key")

    def pay(self, **changes):
        session = list(self.sessions.values())[-1]
        session.update(payment_status="paid", payment_intent="pi_1", **changes)
        return session["id"]


def deliver_webhook(port, session_id, *, event_id="evt_1", livemode=False, secret="whsec_fixture",
                    kind="checkout.session.completed"):
    """Post a webhook the way Stripe does: signed, from another site, with no cookies."""
    payload = json.dumps({"id": event_id, "object": "event", "type": kind, "livemode": livemode,
                          "data": {"object": {"id": session_id, "object": "checkout.session"}}})
    sent_at = int(time.time())
    signature = hmac.new(secret.encode(), f"{sent_at}.{payload}".encode(), hashlib.sha256).hexdigest()
    return Client(port).request("POST", "/api/stripe/webhook", payload.encode(), {
        "Stripe-Signature": f"t={sent_at},v1={signature}", "Content-Type": "application/json",
        "Origin": "https://stripe.example", "Sec-Fetch-Site": "cross-site"})[:2]
