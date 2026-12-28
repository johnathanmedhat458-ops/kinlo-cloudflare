# Deploy Kinlo on Cloudflare Workers

This copy runs the Flask app through Cloudflare's Python Workers WSGI adapter. It stores app records and chunked avatar/encrypted attachment bytes in D1, and sends OTP email through the Workers Email binding. The PythonAnywhere copy is separate.

## 1. Prepare Cloudflare resources

Install Node.js (for Wrangler) and `uv`, open a terminal in this folder, and sign in:

```sh
uv run pywrangler login
```

Create the database:

```sh
uv run pywrangler d1 create kinlo-db
```

Copy the D1 database ID printed by the command into `wrangler.jsonc`, replacing `REPLACE_WITH_D1_DATABASE_ID`.

Set up Cloudflare Email Sending for a sender domain and replace `EMAIL_FROM` in `wrangler.jsonc` with an address from that domain. The sending domain must be configured in Cloudflare Email Service.

## 2. Create the session secret and database tables

Create a long random value and save it as a Worker secret:

```sh
uv run pywrangler secret put SESSION_SECRET
```

Apply the included D1 migration to your Cloudflare database:

```sh
uv run pywrangler d1 migrations apply kinlo-db --remote
```

## 3. Run locally

For local development, copy `.dev.vars.example` to `.dev.vars`, then use a different long random value for `SESSION_SECRET` in `.dev.vars`.

```sh
uv run pywrangler d1 migrations apply kinlo-db --local
uv run pywrangler dev
```

Open the local URL printed by `pywrangler`.

## 4. Deploy

```sh
uv run pywrangler deploy
```

Wrangler prints the public `workers.dev` address after deployment. Add a custom domain later from the Worker’s Domains and Routes settings.

## Notes

- Cloudflare Workers uses an ephemeral filesystem, so this copy does not use local SQLite files or local upload folders. D1 is the persistent store. Avatar and attachment bytes are split into small D1 rows so they do not need an R2 bucket.
- Cloudflare Email Sending on Workers Free can send only to verified destination addresses. Public sign-up to arbitrary email addresses requires a plan that permits those recipients or a different transactional email provider.
- Workers Free allows 10 ms CPU per request. Kinlo uses scrypt password hashing, which may exceed that limit on registration or login. If Cloudflare reports CPU limit errors, the current security settings need a compatible higher CPU allowance; do not lower password hashing cost just to hide that error.
- Kinlo uses short polling for message updates on Cloudflare. The PythonAnywhere copy retains its existing transport settings.
- This is a deployment adaptation, not a cryptographic security review. See `README.md` for the app’s current security limitations.
