"""Read and validate the environment once, at startup."""
import re
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

from dotenv import load_dotenv

LOOPBACK = ("localhost", "127.0.0.1", "::1")


@dataclass(frozen=True)
class SupabaseConfig:
    url: str
    anon_key: str
    db_url: str = field(repr=False)


@dataclass(frozen=True)
class StripeConfig:
    secret_key: str = field(repr=False)
    webhook_secret: str = field(repr=False)
    live_mode: bool


@dataclass(frozen=True)
class ResendConfig:
    api_key: str = field(repr=False)
    from_email: str


@dataclass(frozen=True)
class AppConfig:
    app_name: str
    origin: str
    secure_cookies: bool
    require_supabase: bool
    data_dir: Path
    supabase: SupabaseConfig | None = None
    stripe: StripeConfig | None = None
    resend: ResendConfig | None = None
    client_ip_header: str | None = None


def load_env(base_dir):
    load_dotenv(Path(base_dir) / ".env.local", interpolate=False, override=False)


def read_config(env, *, base_dir, host="127.0.0.1", port=8000, preview=False):
    def value(name):
        return env.get(name, "").strip()

    def provider(label, *names):
        values = [value(name) for name in names]
        if not any(values):
            return None
        missing = [name for name, found in zip(names, values) if not found]
        if missing:
            raise RuntimeError(f"Incomplete {label} configuration. Set {', '.join(missing)}.")
        return values

    supabase = provider("Supabase", "SUPABASE_URL", "SUPABASE_PUBLISHABLE_KEY", "SUPABASE_DB_URL")
    stripe = provider("Stripe", "STRIPE_SECRET_KEY", "STRIPE_WEBHOOK_SECRET")
    resend = provider("Resend", "RESEND_API_KEY", "RESEND_FROM_EMAIL")
    origin = _origin(value("APP_ORIGIN") or f"http://{host}:{port}")
    secure = origin.startswith("https://")
    required = value("APP_REQUIRE_SUPABASE") == "1"

    if preview and not (host in LOOPBACK and secure and urlsplit(origin).hostname.endswith(".trycloudflare.com")):
        raise RuntimeError("--preview needs a loopback host and an https://*.trycloudflare.com APP_ORIGIN.")
    if not supabase and (required or (secure and not preview)):
        raise RuntimeError("Set SUPABASE_URL, SUPABASE_PUBLISHABLE_KEY and SUPABASE_DB_URL for a hosted site.")

    return AppConfig(
        app_name=value("APP_NAME") or "Web Backend Starter",
        origin=origin,
        secure_cookies=secure or value("APP_SECURE_COOKIES") == "1",
        require_supabase=required,
        data_dir=Path(value("APP_DATA_DIR") or Path(base_dir) / "data"),
        supabase=_supabase(*supabase) if supabase else None,
        stripe=_stripe(*stripe) if stripe else None,
        resend=_resend(*resend) if resend else None,
        client_ip_header=value("APP_CLIENT_IP_HEADER") or None,
    )


def _origin(origin):
    origin = origin.rstrip("/")
    parsed = urlsplit(origin)
    if parsed.scheme != "https" and not (parsed.scheme == "http" and parsed.hostname in LOOPBACK):
        raise RuntimeError("Set APP_ORIGIN to the site's HTTPS URL or an http loopback address.")
    if not parsed.hostname or parsed.username or parsed.password or parsed.path or parsed.query or parsed.fragment:
        raise RuntimeError("APP_ORIGIN must be a scheme, a host and an optional port.")
    return origin


def _supabase(url, key, db_url):
    project = re.fullmatch(r"https://([a-z0-9-]+)\.supabase\.co/?", url)
    if not project:
        raise RuntimeError("SUPABASE_URL must look like https://<project>.supabase.co.")
    if not key.startswith("sb_publishable_"):
        raise RuntimeError("SUPABASE_PUBLISHABLE_KEY must start with sb_publishable_. Never use a secret key here.")
    try:
        parsed = urlsplit(db_url)
        host, user = parsed.hostname or "", parsed.username or ""
    except ValueError:
        raise RuntimeError("SUPABASE_DB_URL is not a valid URI. Percent-encode the database password.") from None
    direct = host == f"db.{project[1]}.supabase.co"
    pooled = host.endswith(".pooler.supabase.com") and user == f"postgres.{project[1]}"
    if parsed.scheme not in ("postgresql", "postgres") or not (direct or pooled):
        raise RuntimeError("SUPABASE_DB_URL must be a Postgres URI for the same project as SUPABASE_URL.")
    return SupabaseConfig(url.rstrip("/"), key, db_url)


def _stripe(key, secret):
    if not key.startswith(("sk_test_", "rk_test_", "sk_live_", "rk_live_")):
        raise RuntimeError("STRIPE_SECRET_KEY must be a Stripe secret or restricted key.")
    if not secret.startswith("whsec_"):
        raise RuntimeError("STRIPE_WEBHOOK_SECRET must start with whsec_.")
    return StripeConfig(key, secret, key.startswith(("sk_live_", "rk_live_")))


def _resend(key, sender):
    if not key.startswith("re_"):
        raise RuntimeError("RESEND_API_KEY must start with re_.")
    if "@" not in sender:
        raise RuntimeError("RESEND_FROM_EMAIL must contain an email address.")
    return ResendConfig(key, sender)
