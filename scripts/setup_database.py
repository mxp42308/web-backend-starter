"""Apply the migrations to the configured Supabase project, then prove that row security works."""
import os
import sys
from pathlib import Path
from uuid import uuid4

import psycopg

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from database import PostgresStore, postgres_options
from settings import load_env, read_config

MIGRATIONS = ROOT / "supabase" / "migrations"
PROBES = {
    "items": "INSERT INTO items (id, user_id, title, created_at, updated_at) VALUES (?, ?, 'probe', 0, 0)",
    "payments": "INSERT INTO payments (id, user_id, idempotency_key, status, amount_cents, currency, product_name, "
                "description, metadata, created_at) VALUES (?, ?, 'probe', 'pending', 1, 'usd', 'probe', '', '{}', 0)",
}


def apply_migrations(db_url):
    with psycopg.connect(**postgres_options(db_url)) as connection:
        connection.execute("SET lock_timeout = '5s'")
        for migration in sorted(path for path in MIGRATIONS.iterdir() if path.suffix == ".sql"):
            connection.execute(migration.read_text())


def verify_isolation(db_url):
    """Check each user table as app_backend. No probe leaves a row behind.

    The probe user does not exist. An insert that row security allows therefore stops at the
    foreign key, and an insert for someone else must stop at row security.
    """
    store = PostgresStore(db_url)
    try:
        with store.open() as db:
            if db.execute("SELECT has_schema_privilege('anon', 'app', 'USAGE') "
                          "OR has_schema_privilege('authenticated', 'app', 'USAGE') AS exposed").fetchone()["exposed"]:
                raise RuntimeError("The app schema is open to Supabase API roles.")
        for table, insert in PROBES.items():
            with store.open() as db:
                if db.execute(f"SELECT 1 FROM {table} LIMIT 1").fetchone():
                    raise RuntimeError(f"Row security failed: {table} shows rows without a user.")
            owner = uuid4()
            _expect(store, owner, insert, owner, psycopg.errors.ForeignKeyViolation, table)
            _expect(store, uuid4(), insert, owner, psycopg.errors.InsufficientPrivilege, table)
    finally:
        store.close()


def _expect(store, acting_user, insert, owner, rejection, table):
    try:
        with store.open() as db:
            db.scope(acting_user)
            db.execute(insert, (uuid4(), owner))
            db.connection.rollback()
    except rejection:
        return
    raise RuntimeError(f"Row security failed: an insert into {table} was not rejected as expected.")


def main():
    load_env(ROOT)
    try:
        supabase = read_config(os.environ, base_dir=ROOT).supabase
        if supabase is None:
            sys.exit("Set SUPABASE_URL, SUPABASE_PUBLISHABLE_KEY and SUPABASE_DB_URL in .env.local.")
        apply_migrations(supabase.db_url)
        verify_isolation(supabase.db_url)
    except psycopg.Error as error:
        sys.exit(f"Database setup failed ({error.sqlstate or 'connection'}). Check SUPABASE_DB_URL and its role.")
    except RuntimeError as error:
        sys.exit(str(error))
    print("Migrations applied. Row security verified on " + ", ".join(PROBES) + ".")


if __name__ == "__main__":
    main()
