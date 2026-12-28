"""Optional transactional email through Resend."""
import http.client
import json


class ResendMailer:
    def __init__(self, config=None):
        self.config = config

    @property
    def enabled(self):
        return self.config is not None

    def send(self, *, to, subject, text, idempotency_key, html=None):
        """Send one email and return its Resend ID, or return None when email is not configured.

        Resend sends one email per idempotency key, so derive the key from the event that caused it.
        """
        if not self.enabled:
            return None
        message = {"from": self.config.from_email, "to": [to], "subject": subject, "text": text}
        if html:
            message["html"] = html
        connection = http.client.HTTPSConnection("api.resend.com", timeout=15)
        try:
            connection.request("POST", "/emails", json.dumps(message).encode(), {
                "Authorization": f"Bearer {self.config.api_key}",
                "Content-Type": "application/json",
                "Idempotency-Key": idempotency_key,
            })
            response = connection.getresponse()
            body = response.read(65536).decode("utf-8", errors="replace")
        finally:
            connection.close()
        if not 200 <= response.status < 300:
            raise RuntimeError(f"Resend returned HTTP {response.status}: {body[:200]}")
        return json.loads(body)["id"]
