-- Every statement here can run again. scripts/setup_database.py applies all migrations on each run.

CREATE SCHEMA IF NOT EXISTS app;
REVOKE ALL ON SCHEMA app FROM PUBLIC, anon, authenticated;

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_backend') THEN
    CREATE ROLE app_backend NOLOGIN NOSUPERUSER NOBYPASSRLS;
  END IF;
END
$$;
GRANT app_backend TO CURRENT_USER;
GRANT USAGE ON SCHEMA app TO app_backend;

-- Times are Unix seconds, so the same queries run on SQLite and Postgres.
CREATE TABLE IF NOT EXISTS app.cloud_sessions (
  token text PRIMARY KEY,
  user_id uuid NOT NULL REFERENCES auth.users (id) ON DELETE CASCADE,
  expires double precision NOT NULL,
  credentials bytea NOT NULL
);
CREATE INDEX IF NOT EXISTS cloud_sessions_expires ON app.cloud_sessions (expires);
CREATE INDEX IF NOT EXISTS cloud_sessions_user ON app.cloud_sessions (user_id);

CREATE TABLE IF NOT EXISTS app.attempts (
  key text PRIMARY KEY,
  started double precision NOT NULL,
  count integer NOT NULL
);
CREATE INDEX IF NOT EXISTS attempts_started ON app.attempts (started);

CREATE TABLE IF NOT EXISTS app.items (
  id uuid PRIMARY KEY,
  user_id uuid NOT NULL REFERENCES auth.users (id) ON DELETE CASCADE,
  title text NOT NULL,
  notes text NOT NULL DEFAULT '',
  created_at double precision NOT NULL,
  updated_at double precision NOT NULL
);
CREATE INDEX IF NOT EXISTS items_user ON app.items (user_id, created_at DESC);

CREATE TABLE IF NOT EXISTS app.payments (
  id uuid PRIMARY KEY,
  user_id uuid NOT NULL REFERENCES auth.users (id) ON DELETE CASCADE,
  idempotency_key text NOT NULL,
  status text NOT NULL CHECK (status IN ('pending', 'paid')),
  amount_cents integer NOT NULL CHECK (amount_cents > 0),
  currency text NOT NULL,
  product_name text NOT NULL,
  description text NOT NULL,
  metadata text NOT NULL,
  checkout_session_id text UNIQUE,
  payment_intent text,
  created_at double precision NOT NULL,
  paid_at double precision,
  UNIQUE (user_id, idempotency_key)
);
CREATE INDEX IF NOT EXISTS payments_user ON app.payments (user_id, created_at DESC);

CREATE TABLE IF NOT EXISTS app.stripe_events (
  id text PRIMARY KEY,
  type text NOT NULL,
  created_at double precision NOT NULL
);

-- Add each new table that holds user data to this list.
DO $$
DECLARE
  t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['items', 'payments'] LOOP
    EXECUTE format('ALTER TABLE app.%I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE app.%I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format('DROP POLICY IF EXISTS account_only ON app.%I', t);
    EXECUTE format($sql$CREATE POLICY account_only ON app.%I TO app_backend
      USING (user_id = (SELECT nullif(current_setting('app.user_id', true), '')::uuid))
      WITH CHECK (user_id = (SELECT nullif(current_setting('app.user_id', true), '')::uuid))$sql$, t);
  END LOOP;
END
$$;

REVOKE ALL ON ALL TABLES IN SCHEMA app FROM PUBLIC, anon, authenticated, app_backend;
GRANT SELECT, INSERT, UPDATE, DELETE ON app.cloud_sessions, app.attempts, app.items TO app_backend;
GRANT SELECT, INSERT, UPDATE ON app.payments TO app_backend;
GRANT SELECT, INSERT ON app.stripe_events TO app_backend;
