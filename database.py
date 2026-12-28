"""One store interface with two backends: SQLite for local work, Supabase Postgres when hosted.

Write SQL once, with ? placeholders. Rows are dictionaries. A transaction starts on the first
execute() and commits when the open() block exits without an error.
"""
import os
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from uuid import UUID

from psycopg.conninfo import conninfo_to_dict
from psycopg.rows import dict_row
from psycopg_pool import ConnectionPool

SQLITE_SCHEMA = """
PRAGMA journal_mode=WAL;
CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY, email TEXT UNIQUE NOT NULL,
  salt TEXT NOT NULL, password TEXT NOT NULL, created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
  token TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE, expires REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS sessions_user ON sessions (user_id);
CREATE TABLE IF NOT EXISTS attempts (
  key TEXT PRIMARY KEY, started REAL NOT NULL, count INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS items (
  id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  title TEXT NOT NULL, notes TEXT NOT NULL DEFAULT '', created_at REAL NOT NULL, updated_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS items_user ON items (user_id, created_at DESC);
CREATE TABLE IF NOT EXISTS payments (
  id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  idempotency_key TEXT NOT NULL, status TEXT NOT NULL CHECK (status IN ('pending', 'paid')),
  amount_cents INTEGER NOT NULL CHECK (amount_cents > 0), currency TEXT NOT NULL,
  product_name TEXT NOT NULL, description TEXT NOT NULL, metadata TEXT NOT NULL,
  checkout_session_id TEXT UNIQUE, payment_intent TEXT, created_at REAL NOT NULL, paid_at REAL,
  UNIQUE (user_id, idempotency_key)
);
CREATE INDEX IF NOT EXISTS payments_user ON payments (user_id, created_at DESC);
CREATE TABLE IF NOT EXISTS stripe_events (
  id TEXT PRIMARY KEY, type TEXT NOT NULL, created_at REAL NOT NULL
);
"""


class SqliteTransaction:
    lock = ""

    def __init__(self, path):
        self.connection = sqlite3.connect(path, timeout=15, isolation_level=None)
        self.connection.row_factory = lambda cursor, row: {
            column[0]: cell for column, cell in zip(cursor.description, row)}
        self.connection.execute("PRAGMA foreign_keys=ON")

    def execute(self, sql, args=()):
        if not self.connection.in_transaction:
            self.connection.execute("BEGIN IMMEDIATE")
        return self.connection.execute(sql, args)

    def scope(self, uid):
        """Do nothing. SQLite has no row security, so every query must also filter by user_id."""

    def commit(self):
        self.connection.commit()

    def close(self):
        self.connection.close()


class SqliteStore:
    def __init__(self, path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.path.touch(mode=0o600)
        os.chmod(self.path, 0o600)
        connection = sqlite3.connect(self.path, timeout=15)
        try:
            connection.executescript(SQLITE_SCHEMA)
        finally:
            connection.close()

    @contextmanager
    def open(self):
        db = SqliteTransaction(self.path)
        try:
            yield db
            db.commit()
        finally:
            db.close()

    def close(self):
        """Do nothing. Each transaction owns its connection."""


class PostgresTransaction:
    lock = " FOR UPDATE"

    def __init__(self, pool):
        self.pool = pool
        self.connection = pool.getconn()
        self.started = False

    def execute(self, sql, args=()):
        if not self.started:
            self.connection.execute("SET LOCAL ROLE app_backend")
            self.connection.execute("SET LOCAL search_path = pg_catalog, app")
            self.started = True
        return self.connection.execute(sql.replace("?", "%s"), args)

    def scope(self, uid):
        """Show row security which user this transaction acts for. A commit clears it."""
        self.execute("SELECT set_config('app.user_id', ?, true)", (str(UUID(str(uid))),))

    def commit(self):
        self.connection.commit()
        self.started = False

    def close(self):
        try:
            if not self.connection.closed:
                self.connection.rollback()
        finally:
            self.pool.putconn(self.connection)


class PostgresStore:
    def __init__(self, url):
        self.pool = ConnectionPool(kwargs=postgres_options(url), min_size=0, max_size=5, timeout=12,
                                   open=True, check=ConnectionPool.check_connection)
        try:
            with self.open() as db:
                db.execute("SELECT 1 FROM items LIMIT 0")
        except Exception as error:
            self.close()
            raise RuntimeError(
                f"Cannot open the Postgres store ({type(error).__name__}). "
                "Check SUPABASE_DB_URL and run scripts/setup_database.py.") from None

    @contextmanager
    def open(self):
        db = PostgresTransaction(self.pool)
        try:
            yield db
            db.commit()
        finally:
            db.close()

    def close(self):
        self.pool.close()


def postgres_options(url):
    options = conninfo_to_dict(url)
    host = options.get("host", "")
    local = host.startswith("/") or host in ("127.0.0.1", "localhost", "::1")
    if not local and options.get("sslmode") not in ("verify-full", "verify-ca"):
        options["sslmode"] = "require"
    return {**options, "connect_timeout": 8, "prepare_threshold": None, "row_factory": dict_row}
