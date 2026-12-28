# Deploy the backend

This guide sets up Supabase, Stripe, Railway and Cloudflare, in that order. Do the Supabase and Stripe sections on your machine first. Use a separate project in each service for every app.

Keep secrets in `.env.local` and in Railway's variables. Never commit them.

## Set up Supabase

1. Create a Supabase project.
2. Copy these values into `.env.local`.

   | Variable | Where to find it |
   | --- | --- |
   | `SUPABASE_URL` | The project URL, `https://<project>.supabase.co` |
   | `SUPABASE_PUBLISHABLE_KEY` | The API key that starts with `sb_publishable_` |
   | `SUPABASE_DB_URL` | **Connect**, then the Session pooler URI |

3. Replace the password placeholder in `SUPABASE_DB_URL`. Percent-encode any special characters.
4. Apply the migrations.

   ```sh
   .venv/bin/python scripts/setup_database.py
   ```

   The script refuses a database URL from a different project. It then checks that one user cannot write rows for another, and prints `Row security verified on items, payments.`

5. In **Authentication**, open **URL Configuration**. Set the site URL to your public origin.
6. Add both callback URLs to the redirect list.

   ```text
   http://127.0.0.1:8000/auth/callback
   https://app.example.com/auth/callback
   ```

7. Restart `server.py`. The startup line ends with `(supabase)`.

Run `scripts/setup_database.py` again after you add a migration.

### Turn on Google sign-in

1. Create an OAuth client in Google Cloud.
2. Add `https://<project>.supabase.co/auth/v1/callback` as its authorized redirect URI.
3. In Supabase, enable the Google provider with the client's ID and secret.

The page shows the Google link whenever Supabase is on. Remove the link from `public/index.html` if you skip this section.

### Send sign-in codes

Supabase emails a link by default. To send a code as well, add `{{ .Token }}` to the **Magic Link** and **Confirm signup** email templates.

Supabase's built-in email service is for testing. Connect your own SMTP provider before you invite users. `RESEND_API_KEY` does not affect these emails.

## Set up Stripe

1. Turn on test mode in Stripe and copy the secret key into `STRIPE_SECRET_KEY`.
2. Start the Stripe CLI and leave it running.

   ```sh
   stripe login
   stripe listen --events checkout.session.completed --forward-to 127.0.0.1:8000/api/stripe/webhook
   ```

3. Copy the `whsec_` value that it prints into `STRIPE_WEBHOOK_SECRET`.
4. Restart `server.py` and log in on the page.
5. Run this in the browser console, then open the URL that it returns.

   ```js
   await (await fetch("/api/billing/checkout", {
     method: "POST",
     headers: { "Content-Type": "application/json" },
     body: JSON.stringify({ product: "example" }),
   })).json()
   ```

6. Pay with card number `4242 4242 4242 4242`, any future date and any CVC.
7. Open `/api/billing/payments`. The payment's status is `paid`.

The success page does not prove payment. Only the webhook changes a payment to `paid`.

## Deploy to Railway

1. Create the project, a service and a public domain.

   ```sh
   railway login
   railway init --name my-app
   railway add --service web
   railway domain --service web --port 8080
   ```

2. Add these variables to the service in the Railway dashboard.

   | Variable | Value |
   | --- | --- |
   | `PORT` | `8080` |
   | `APP_NAME` | The app's name |
   | `APP_ORIGIN` | The Railway domain with `https://` and no path |
   | `APP_CLIENT_IP_HEADER` | `X-Real-IP` |
   | `SUPABASE_URL`, `SUPABASE_PUBLISHABLE_KEY`, `SUPABASE_DB_URL` | The values from `.env.local` |
   | `STRIPE_SECRET_KEY`, `STRIPE_WEBHOOK_SECRET` | Optional. See [Add the Stripe webhook](#add-the-stripe-webhook) |
   | `RESEND_API_KEY`, `RESEND_FROM_EMAIL` | Optional |

   Without `APP_CLIENT_IP_HEADER`, the server sees every visitor at the proxy's address. All visitors then share one sign-in limit.

3. In the service settings, set the healthcheck path to `/api/health`.
4. Set the draining time to 30 seconds, so that open requests can finish during a deploy.
5. Deploy.

   ```sh
   railway up --service web
   ```

6. Check the result.

   ```sh
   curl https://<railway-domain>/api/health
   ```

   The response is `{"ok": true, "mode": "supabase"}`.

7. Add `https://<railway-domain>/auth/callback` to the Supabase redirect list, then test a login.

`.railwayignore` and `.dockerignore` list the only files that leave your machine. If you add a folder that the server needs, add it to both files and to the `Dockerfile`.

The server refuses to start if a setting is missing or malformed. The deploy log names the variable.

### Add the Stripe webhook

1. In Stripe, add a webhook endpoint for `https://<your-domain>/api/stripe/webhook`.
2. Select only the `checkout.session.completed` event.
3. Copy the endpoint's signing secret into `STRIPE_WEBHOOK_SECRET` on Railway. It differs from the one that `stripe listen` printed.
4. For real payments, repeat these steps in live mode and set both live values together. The server rejects events from the other mode.

## Add a domain with Cloudflare

1. Add the domain to Railway.

   ```sh
   railway domain app.example.com --service web --port 8080
   ```

2. In Cloudflare DNS, add the `CNAME` and `TXT` records that Railway shows. Without the `TXT` record, the domain returns a 404.
3. Set the `CNAME` record to **DNS only** until Railway shows the domain as verified and issues its certificate.
4. In **SSL/TLS**, choose the encryption mode. See [Choose the SSL mode](#choose-the-ssl-mode).
5. Set the `CNAME` record to **Proxied**.
6. Update these settings to the new domain.
   - `APP_ORIGIN` on Railway. The server rejects changes sent from any other origin.
   - `APP_CLIENT_IP_HEADER` on Railway, to `CF-Connecting-IP`.
   - The site URL and callback URL in Supabase.
   - The webhook endpoint URL in Stripe.
7. Delete the generated Railway domain. A visitor who bypasses Cloudflare can fake `CF-Connecting-IP`.

### Choose the SSL mode

| Mode | Use with Railway |
| --- | --- |
| Flexible | Never. It causes a redirect loop. |
| Full | Railway's recommendation. Traffic is encrypted, but Cloudflare does not check Railway's certificate. |
| Full (strict) | Cloudflare also checks the certificate. Visitors can see error 526 while Railway issues or renews it. |

Start with **Full**. [Railway advises against Full (strict)](https://docs.railway.com/networking/troubleshooting/ssl) because it can serve a certificate for its own domain during a renewal. If you need the certificate check, switch to **Full (strict)** after Railway issues the certificate, and monitor `/api/health` for error 526.

### Keep Cloudflare from blocking Stripe

Stripe's webhooks are automated requests, so Cloudflare's bot protection can challenge them. Stripe cannot answer a challenge. The customer pays, but the payment stays `pending`.

- **On the Free plan, turn Bot Fight Mode off.** [WAF rules cannot skip it](https://developers.cloudflare.com/bots/get-started/bot-fight-mode/).
- **On a paid plan, use Super Bot Fight Mode with an exception.** Add a WAF custom rule that skips Super Bot Fight Mode when the URI path equals `/api/stripe/webhook`.

The webhook stays protected without the bot check, because the server verifies Stripe's signature on every request.

To check for blocked webhooks, send a test event from Stripe and read its response code. A 403 with an HTML body comes from Cloudflare. In Cloudflare, **Security**, **Analytics**, **Events** shows which product blocked it. After you fix the rule, resend the failed events from Stripe.

Bot Fight Mode also adds an inline script to pages. This app's Content-Security-Policy blocks that script, so the browser console shows an error.

## Share a temporary preview

A Cloudflare quick tunnel gives your local server a public HTTPS address. Anyone with the address can reach it.

1. Start the tunnel and copy the address that it prints.

   ```sh
   cloudflared tunnel --url http://127.0.0.1:8001
   ```

2. In a second terminal, start the server with that address.

   ```sh
   APP_ORIGIN=https://<name>.trycloudflare.com APP_CLIENT_IP_HEADER=CF-Connecting-IP \
     .venv/bin/python server.py --port 8001 --preview
   ```

3. If Supabase is on, add `https://<name>.trycloudflare.com/auth/callback` to its redirect list.

`--preview` allows SQLite behind HTTPS, and only for a loopback host and a `trycloudflare.com` address. The address changes each time you start the tunnel.

## Fix common problems

| Symptom | Cause |
| --- | --- |
| `Set SUPABASE_URL, ... for a hosted site` | `APP_ORIGIN` is HTTPS, but Supabase is not configured |
| `Cannot open the Postgres store` | The migrations have not run, or `SUPABASE_DB_URL` is wrong |
| 403 `This request came from another site` | `APP_ORIGIN` does not match the address in the browser |
| Sign-in returns to `/?auth=failed` | The link opened in a different browser, or it expired |
| Sign-in goes to the wrong site | The callback URL is not in Supabase's redirect list |
| 400 `Invalid Stripe signature` | `STRIPE_WEBHOOK_SECRET` belongs to another endpoint |
| A payment stays `pending` | The webhook did not arrive. Read the endpoint's log in Stripe |
