import unittest
from unittest.mock import patch

import stripe

from support import STRIPE_ENV, Client, FakeStripe, ServerCase, deliver_webhook


class PaymentTests(ServerCase):
    env = STRIPE_ENV

    def setUp(self):
        super().setUp()
        self.stripe = FakeStripe()
        for name in ("create", "retrieve"):
            patcher = patch.object(stripe.checkout.Session, name, getattr(self.stripe, name))
            patcher.start()
            self.addCleanup(patcher.stop)
        self.user = self.client.signup("ada@example.com")

    def checkout(self, **body):
        return self.client.request("POST", "/api/billing/checkout", {"product": "example", **body})

    def payments(self, client=None):
        return (client or self.client).request("GET", "/api/billing/payments")[1]["payments"]

    def deliver(self, session_id, **options):
        return deliver_webhook(self.port, session_id, **options)

    def test_checkout_uses_the_server_price_and_starts_pending(self):
        status, body, _ = self.checkout(amount_cents=1)
        self.assertEqual((status, body["url"]), (200, self.stripe.url))
        sent = self.stripe.requests[0]
        self.assertEqual(sent["line_items"][0]["price_data"]["unit_amount"], 1000)
        self.assertEqual(sent["metadata"], {
            "product": "example", "payment_id": body["payment_id"], "user_id": self.user["id"]})
        self.assertEqual(sent["success_url"], self.origin + "/?checkout=success")
        self.assertEqual([(found["id"], found["status"], found["amount_cents"]) for found in self.payments()],
                         [(body["payment_id"], "pending", 1000)])

    def test_unexpected_checkout_pages_are_rejected(self):
        for url, livemode in (("https://checkout.stripe.com.evil.example/pay", False),
                              ("http://checkout.stripe.com/pay", False), (None, False),
                              ("https://checkout.stripe.com/pay", True)):
            with self.subTest(url=url, livemode=livemode):
                self.stripe.url, self.stripe.livemode = url, livemode
                status, body, _ = self.checkout()
                self.assertEqual(status, 502)
                self.assertNotIn("url", body)

    def test_repeating_a_checkout_reuses_its_payment(self):
        first, second = self.checkout(idempotency_key="cart-1")[1], self.checkout(idempotency_key="cart-1")[1]
        self.assertEqual(first, second)
        self.assertEqual(len(self.payments()), 1)
        self.assertEqual(self.checkout(idempotency_key="cart-2")[0], 200)
        self.assertEqual(len(self.payments()), 2)

    def test_a_checkout_can_be_retried_after_a_stripe_outage(self):
        self.stripe.failure = stripe.APIConnectionError("offline")
        self.assertEqual(self.checkout(idempotency_key="cart-1")[0], 502)
        self.stripe.failure = None
        self.assertEqual(self.checkout(idempotency_key="cart-1")[0], 200)
        self.assertEqual(len(self.payments()), 1)

    def test_paid_webhook_is_recorded_once(self):
        self.checkout(idempotency_key="cart-1")
        session_id = self.stripe.pay()
        self.assertEqual(self.deliver(session_id), (200, {"received": True}))
        paid = self.payments()
        self.assertEqual(paid[0]["status"], "paid")
        self.assertEqual(self.deliver(session_id), (200, {"received": True, "duplicate": True}))
        self.assertEqual(self.deliver(session_id, event_id="evt_2"), (200, {"received": True}))
        self.assertEqual(self.payments(), paid)
        self.assertEqual(self.checkout(idempotency_key="cart-1")[0], 409)

    def test_bad_signature_and_wrong_mode_are_rejected(self):
        self.checkout()
        session_id = self.stripe.pay()
        self.assertEqual(self.deliver(session_id, secret="whsec_other")[0], 400)
        self.assertEqual(self.deliver(session_id, livemode=True)[0], 400)
        self.assertEqual(self.payments()[0]["status"], "pending")
        self.assertEqual(self.deliver(session_id)[0], 200)
        self.assertEqual(self.payments()[0]["status"], "paid")

    def test_mismatched_session_is_rejected_and_can_be_redelivered(self):
        self.checkout()
        session_id = self.stripe.pay(amount_total=1)
        self.assertEqual(self.deliver(session_id)[0], 400)
        self.assertEqual(self.payments()[0]["status"], "pending")
        self.stripe.pay(amount_total=1000)
        self.assertEqual(self.deliver(session_id), (200, {"received": True}))
        self.assertEqual(self.payments()[0]["status"], "paid")

    def test_events_for_other_apps_are_accepted_and_ignored(self):
        self.checkout()
        for metadata in ({}, {"payment_id": "1", "user_id": "2"},
                         {"payment_id": "0" * 8 + "-0000-0000-0000-" + "0" * 12, "user_id": self.user["id"]}):
            with self.subTest(metadata=metadata):
                session_id = self.stripe.pay(metadata=metadata)
                self.assertEqual(self.deliver(session_id), (200, {"received": True, "ignored": True}))
        self.assertEqual(self.deliver("cs_other", event_id="evt_3", kind="invoice.paid"), (200, {"received": True}))
        self.assertEqual(self.payments()[0]["status"], "pending")

    def test_payments_are_listed_only_for_their_user(self):
        self.checkout()
        stranger = Client(self.port)
        stranger.signup("grace@example.com")
        self.assertEqual(self.payments(stranger), [])
        self.assertEqual(len(self.payments()), 1)

    def test_checkout_needs_a_session_and_a_known_product(self):
        self.assertEqual(Client(self.port).request("POST", "/api/billing/checkout", {"product": "example"})[0], 401)
        self.assertEqual(self.checkout(product="missing")[0], 400)
        self.assertEqual(self.stripe.requests, [])


class UnconfiguredPaymentTests(ServerCase):
    def test_payment_routes_report_unavailable(self):
        self.client.signup("ada@example.com")
        self.assertEqual(self.client.request("POST", "/api/billing/checkout", {"product": "example"})[0], 503)
        self.assertEqual(self.client.request("POST", "/api/stripe/webhook", b"{}")[0], 503)


if __name__ == "__main__":
    unittest.main()
