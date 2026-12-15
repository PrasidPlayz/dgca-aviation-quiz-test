# Backend setup (test repository only)

This repository uses a Cloudflare Worker with static assets and a D1 database. The authentication layer supports Google OAuth and email/password accounts. It is intentionally separate from the production repository.

## What is implemented

- Email/password registration and sign-in.
- Google OAuth sign-in with state, nonce, PKCE and server-side ID-token signature verification.
- Secure, HTTP-only, SameSite session cookies.
- Password hashing with PBKDF2-SHA-256.
- Basic per-IP/email attempt throttling.
- A mandatory sign-in screen before the quiz dashboard can be used.

Email verification and password-reset emails are not enabled yet because no email-delivery service has been configured. Do not treat this as a production-ready identity system until those flows, recovery, account deletion, privacy terms and security review are complete.

## Free-tier architecture

- Cloudflare Workers serves the site and authentication API.
- Cloudflare D1 stores account and session records.
- The test site uses a free `workers.dev` address. No custom domain is required.
- Keep the account on Cloudflare's Free plan. Do not upgrade to Workers Paid or enable paid add-ons.

Cloudflare currently documents 100,000 Worker requests per day on the Free plan and D1 Free allowances of 5 million rows read/day, 100,000 rows written/day and 5 GB total storage. These are usage limits, not a guarantee that every future feature will fit. If limits are exceeded, requests may fail rather than silently becoming paid.

## One-time setup

### 1. Create the D1 database

Install Node.js, then from this repository run:

```bash
npx wrangler login
npx wrangler d1 create skylead-dgca-test
```

Copy the returned database ID into `wrangler.toml`, replacing:

```toml
database_id = "REPLACE_WITH_YOUR_D1_DATABASE_ID"
```

Apply the schema to the remote test database:

```bash
npx wrangler d1 execute skylead-dgca-test --remote --file=schema.sql
```

### 2. Create Google OAuth credentials

In Google Cloud Console:

1. Create a project for the test website.
2. Configure the OAuth consent screen.
3. Create an OAuth Client ID of type **Web application**.
4. After the Worker is deployed once, add this exact redirect URI:

```
https://skylead-dgca-test.<your-workers-subdomain>.workers.dev/api/auth/google/callback
```

The exact hostname is shown by the first successful Worker deployment. Add the corresponding Worker origin to the authorized JavaScript origins if the Google console requests it.

Do not put the client secret in this repository.

### 3. Store secrets in Cloudflare

From the repository folder:

```bash
npx wrangler secret put GOOGLE_CLIENT_ID
npx wrangler secret put GOOGLE_CLIENT_SECRET
```

Paste each value when prompted. These secrets belong in Cloudflare, never in GitHub files or frontend JavaScript.

### 4. Deploy the test site

```bash
npx wrangler deploy
```

The Worker serves the website and its `/api/auth/*` endpoints from one origin. Use the generated `workers.dev` URL as the test site.

### 5. Smoke-test

Open:

```
https://skylead-dgca-test.<your-workers-subdomain>.workers.dev/api/health
```

It should return JSON with `"ok": true`. Then test:

- Register with a test email and a password of at least 10 characters.
- Sign out by clearing the site's cookies, then sign in again.
- Test Google sign-in after the OAuth redirect URI has been configured.
- Confirm the quiz dashboard remains behind the sign-in screen when signed out.

## Important current limitations

- The test website's account gate is active, but the backend is not deployed until the Cloudflare steps above are completed.
- Email verification, password reset and account deletion are not yet implemented.
- Quiz progress is still stored in the browser. Saving attempts to D1 is the next development milestone.
- Question-bank JSON files remain part of the public repository. The sign-in gate controls the practice interface; it does not make public repository contents confidential.
- Do not copy these changes to the production repository until the test deployment and security review pass.

## Cost guardrail

Use only the Cloudflare Free plan. The project does not require a paid Workers subscription, custom domain, paid database or paid email provider for this initial test. Check the Cloudflare dashboard's plan and usage before deploying. Never paste API tokens, OAuth client secrets or passwords into chat or commit them to Git.
