# Web Backend Starter

A small Python backend to clone for new web projects. It uses the standard library's HTTP server and six packages.

- **Accounts.** Email and password, Google, and emailed links or codes through Supabase Auth.
- **Database.** Supabase Postgres with row-level security. SQLite replaces it on your machine, so you can start without any accounts.
- **Payments.** Stripe Checkout, confirmed by signed webhooks that are safe to deliver twice.
- **Email.** Optional sending through Resend.
- **Hosting.** A Dockerfile for Railway, with Cloudflare for the domain.

## Run it locally

You need Python 3.12.

```sh
python3.12 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python server.py
```

Open http://127.0.0.1:8000. Sign up with any email address and a password of 10 characters or more, then add an item. SQLite stores everything in `data/app.sqlite3`.

## Start a new project from it

1. Clone the repository under the new name.

   ```sh
   git clone <this-repository-url> my-app
   cd my-app
   git remote remove origin
   ```

2. Copy the settings file and set `APP_NAME`.

   ```sh
   cp .env.example .env.local
   chmod 600 .env.local
   ```

3. Replace the `items` example with your own table and routes, as described in [Add a table](#add-a-table).
4. Replace the `PRODUCTS` entry in `payments.py` with what you sell.
5. Replace the page in `public/`.
6. Create separate Supabase, Stripe and Railway projects, then follow the [deployment guide](docs/deployment.md).

## Add a table

1. Add the table to `SQLITE_SCHEMA` in `database.py`.
2. Create `supabase/migrations/0002_<name>.sql` with the same columns. Copy the row security and `GRANT` statements for `items` from `0001_initial_schema.sql`.
3. Write each statement so that it can run twice, for example `ADD COLUMN IF NOT EXISTS`. `scripts/setup_database.py` applies every migration on each run.
4. Add an insert for the table to `PROBES` in `scripts/setup_database.py`. The script then checks its row security.
5. Add handlers to `server.py` with the `@route` decorator. Use `signed_in=True` for user data.

Write queries once, with `?` placeholders. Always filter by `user_id`, because SQLite has no row security.

A commit clears the current user in Postgres. If a handler calls `db.commit()`, call `db.scope(user_id)` before the next query.

## Send an email

`server.mailer.send()` returns `None` when Resend is not configured, so callers need no check.

```python
request.server.mailer.send(
    to=request.user["email"],
    subject="Welcome",
    text="Your account is ready.",
    idempotency_key=f"welcome-{request.user['id']}",
)
```

## Files

| File | Purpose |
| --- | --- |
| `server.py` | Routes, cookies, CSRF checks, security headers and static files |
| `settings.py` | Reads and validates environment variables at startup |
| `database.py` | `SqliteStore` and `PostgresStore`, which share one interface |
| `auth.py` | `LocalAuth` for SQLite and `SupabaseAuth` for Supabase |
| `payments.py` | Stripe Checkout, the webhook handler and the product list |
| `mailer.py` | Resend client |
| `errors.py` | `AppFailure`, the error whose message the client can see |
| `scripts/setup_database.py` | Applies the migrations and checks row security |

## Routes

| Route | Notes |
| --- | --- |
| `GET /api/health` | Queries the database and reports `sqlite` or `supabase` |
| `GET /api/config` | Lists which providers are on |
| `GET /api/me` | Returns the current user or `null` |
| `POST /api/auth/signup`, `/login`, `/logout` | Work in both modes |
| `POST /api/auth/otp`, `/verify` | Send and check an emailed code. Supabase only |
| `GET /auth/google`, `/auth/callback` | Google and email link sign-in. Supabase only |
| `PATCH /api/account` | Changes the email or password |
| `GET` and `POST /api/items` | Lists and creates items |
| `PATCH` and `DELETE /api/items/<id>` | Changes and deletes one item |
| `POST /api/billing/checkout` | Takes a `product` key and returns a Stripe URL |
| `GET /api/billing/payments` | Lists the user's payments |
| `POST /api/stripe/webhook` | Accepts only requests that Stripe signed |

Any other path outside `/api/` and `/auth/` returns a file from `public/`, or `index.html` if the path has no file extension.

## Test

```sh
.venv/bin/python -m unittest discover -s tests -v
```

The tests contact no outside service. The Postgres tests are skipped unless `pgserver` is installed. To run them, install it with `.venv/bin/python -m pip install pgserver`.

## Limits

- `http.server` starts one thread per request and has no HTTP/2 or connection reuse. Keep Railway or Cloudflare in front of it.
- In Supabase mode, each signed-in request calls Supabase Auth to check the user.
- Checkout accepts cards. To accept a payment method that settles later, also handle `checkout.session.async_payment_succeeded` in `payments.py`.
- SQLite data does not move to Postgres when you switch.
