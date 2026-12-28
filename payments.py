"""One-time payments through Stripe Checkout, confirmed only by signed webhooks."""
import json
import re
import sys
import time
from typing import NamedTuple
from urllib.parse import urlsplit
from uuid import uuid4

import stripe

from errors import AppFailure

UUID_PATTERN = r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}"


class PaymentFailure(AppFailure):
    pass


class Product(NamedTuple):
    name: str
    description: str
    amount_cents: int
    currency: str = "usd"


# The browser sends a product key, never a price.
PRODUCTS = {
    "example": Product("Example product", "Replace this entry in payments.py.", 1000),
}


class StripePayments:
    def __init__(self, config, origin):
        self.config = config
        self.origin = origin

    def create_checkout(self, db, user, *, amount_cents, currency, product_name, description, metadata,
                        idempotency_key):
        """Return a Stripe Checkout URL. Repeating a call with the same key reuses its payment."""
        db.scope(user["id"])
        db.execute(
            "INSERT INTO payments (id, user_id, idempotency_key, status, amount_cents, currency, product_name, "
            "description, metadata, created_at) VALUES (?, ?, ?, 'pending', ?, ?, ?, ?, ?, ?) "
            "ON CONFLICT (user_id, idempotency_key) DO NOTHING",
            (str(uuid4()), user["id"], idempotency_key, amount_cents, currency, product_name, description,
             json.dumps(metadata), time.time()))
        payment = db.execute("SELECT * FROM payments WHERE user_id = ? AND idempotency_key = ?",
                             (user["id"], idempotency_key)).fetchone()
        if (payment["amount_cents"], payment["currency"], payment["product_name"]) != (
                amount_cents, currency, product_name):
            raise PaymentFailure("Use a new idempotency key for a different purchase.", 409)
        if payment["status"] == "paid":
            raise PaymentFailure("This purchase is already paid.", 409)
        # The webhook looks this row up, so it must exist before the customer can pay.
        db.commit()

        payment_id = str(payment["id"])
        try:
            session = stripe.checkout.Session.create(
                api_key=self.config.secret_key,
                idempotency_key=f"checkout-{payment_id}",
                mode="payment",
                allowed_payment_method_types=["card"],
                client_reference_id=payment_id,
                customer_email=user["email"],
                metadata={**metadata, "payment_id": payment_id, "user_id": str(user["id"])},
                success_url=self.origin + "/?checkout=success",
                cancel_url=self.origin + "/?checkout=canceled",
                line_items=[{"quantity": 1, "price_data": {
                    "currency": currency, "unit_amount": amount_cents,
                    "product_data": {"name": product_name, "description": description}}}],
            )
        except stripe.StripeError:
            raise PaymentFailure("Stripe is unavailable. Try again shortly.", 502) from None
        url = urlsplit(session.url or "")
        if (url.scheme, url.netloc) != ("https", "checkout.stripe.com") or session.livemode != self.config.live_mode:
            raise PaymentFailure("Stripe returned an unexpected checkout page.", 502)

        db.scope(user["id"])
        db.execute("UPDATE payments SET checkout_session_id = ? WHERE id = ? AND user_id = ?",
                   (session.id, payment_id, user["id"]))
        return {"url": session.url, "payment_id": payment_id}

    def handle_webhook(self, db, payload, signature):
        """Record a paid checkout once. An error response makes Stripe deliver the event again."""
        try:
            event = stripe.Webhook.construct_event(payload, signature, self.config.webhook_secret)
        except (ValueError, stripe.SignatureVerificationError):
            raise PaymentFailure("Invalid Stripe signature.") from None
        if event.livemode != self.config.live_mode:
            raise PaymentFailure("The event's Stripe mode does not match this server.")
        if event.type != "checkout.session.completed":
            return {"received": True}

        try:
            session = stripe.checkout.Session.retrieve(event.data.object.id, api_key=self.config.secret_key)
        except stripe.StripeError:
            raise PaymentFailure("Stripe is unavailable.", 502) from None
        metadata = session.metadata.to_dict() if session.metadata else {}
        payment_id, user_id = metadata.get("payment_id", ""), metadata.get("user_id", "")
        if not re.fullmatch(UUID_PATTERN, payment_id) or not re.fullmatch(UUID_PATTERN, user_id):
            return self._ignore(event, "it was not created by this app")

        db.scope(user_id)
        if db.execute("INSERT INTO stripe_events (id, type, created_at) VALUES (?, ?, ?) "
                      "ON CONFLICT (id) DO NOTHING RETURNING id", (event.id, event.type, time.time())).fetchone() is None:
            return {"received": True, "duplicate": True}
        payment = db.execute("SELECT * FROM payments WHERE id = ? AND user_id = ?" + db.lock,
                             (payment_id, user_id)).fetchone()
        if payment is None:
            return self._ignore(event, "its payment is not in this database")
        expected = ("payment", "paid", self.config.live_mode, payment["currency"], payment["amount_cents"], payment_id)
        if expected != (session.mode, session.payment_status, session.livemode, session.currency,
                        session.amount_total, session.client_reference_id):
            raise PaymentFailure("The Stripe session does not match the payment record.")
        db.execute("UPDATE payments SET status = 'paid', paid_at = ?, payment_intent = ?, checkout_session_id = ? "
                   "WHERE id = ? AND user_id = ? AND status = 'pending'",
                   (time.time(), session.payment_intent, session.id, payment_id, user_id))
        return {"received": True}

    @staticmethod
    def _ignore(event, reason):
        """Accept an event for another app on the same Stripe account, so Stripe stops sending it."""
        print(f"[stripe] Ignored {event.id}: {reason}.", file=sys.stderr, flush=True)
        return {"received": True, "ignored": True}


def list_payments(db, user_id):
    db.scope(user_id)
    return db.execute(
        "SELECT id, status, amount_cents, currency, product_name, description, created_at, paid_at "
        "FROM payments WHERE user_id = ? ORDER BY created_at DESC", (user_id,)).fetchall()
