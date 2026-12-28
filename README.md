# Kinlo

Kinlo is a small, self-hostable private messaging app with a warm, illustrated identity. It has a Flask/SQLite backend and a mobile-first browser client. The server stores message envelopes and encrypted attachment bytes; the browser creates and opens message content.

For the Cloudflare Workers version in this folder, follow [CLOUDFLARE.md](CLOUDFLARE.md). It uses D1 for persistent records and media instead of local SQLite and upload directories.

## Run locally

Use Python 3.11 or newer. From this folder:

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

Set up a transactional SMTP account before registering users. Copy `.env.example` values into your process environment or a private environment file loader. Kinlo does not have a fake or development OTP path. If `SMTP_HOST` or `EMAIL_FROM` is missing, registration stops with a configuration error.

```powershell
$env:SESSION_SECRET = "use-a-long-random-secret-here"
$env:SMTP_HOST = "smtp.your-provider.example"
$env:SMTP_PORT = "587"
$env:SMTP_USER = "your-provider-user"
$env:SMTP_PASSWORD = "your-provider-password"
$env:EMAIL_FROM = "Kinlo <hello@your-domain.example>"
python app.py
```

Open [http://127.0.0.1:8000](http://127.0.0.1:8000). Browser cryptography is available on localhost and HTTPS origins. Keep SMTP credentials and `SESSION_SECRET` in the host's secret store; do not put them in frontend code or source control.

## Production-shaped start

Install the pinned dependency ranges from `requirements.txt`, set `APP_ENV=production`, use a unique randomly generated `SESSION_SECRET`, and put Waitress behind a TLS reverse proxy. Keep Waitress bound to loopback or a private network. Set `KINLO_DATA_DIR` to a private persistent volume with restrictive file permissions. Configure database and file backups, and encrypt those backups separately.

```powershell
$env:APP_ENV = "production"
python -m waitress --listen=127.0.0.1:8000 app:app
```

The [Dockerfile](Dockerfile) runs as a non-root user. Mount a persistent volume at `/var/lib/kinlo`, make it writable by UID 10001, and set the required session and SMTP secrets through the hosting provider. Deploy the container behind the provider's HTTPS endpoint.

The production cookie is marked Secure. The reverse proxy must enforce HTTPS and should forward only trusted host and scheme information. Kinlo's current database is a single SQLite file with WAL journaling. It is suitable for local use and a small single-host deployment; it is not a managed PostgreSQL cluster, and there is no Redis tier or automated migration runner yet.

## What works

- Registration validates usernames, email and password on the server. Usernames are normalized with Unicode NFKC and casefolding and have a database uniqueness constraint.
- Passwords use Werkzeug's scrypt hash. Login requires a fresh email OTP. OTPs are six digits, HMAC-hashed in SQLite, expire after five minutes, are single-use, have a five-attempt cap and have a 60-second resend delay.
- OTP delivery uses authenticated SMTP with STARTTLS (or implicit TLS on port 465). No OTP is printed or returned by the API.
- Sessions use random opaque tokens, database-stored token hashes, `HttpOnly`, `SameSite=Strict`, a 14-day expiry and Secure cookies in production. API writes require a same-origin custom header; security headers and route/IP throttles are enabled.
- Each verified user receives a pinned, database-backed **My Notes** conversation. Exact username search, one-to-one conversations, profile edits, processed avatar uploads, per-user appearance settings, message reactions, replies, edits, deletion, typing updates and encrypted file transfer are connected to the database.
- Messages use server-sent events (SSE) by default, with paged history. Set `KINLO_REALTIME=poll` for hosts that do not support long-lived WSGI responses; this uses short authenticated polling requests. This is not WebSocket delivery.
- Browser message encryption uses Web Crypto: an ephemeral P-256 ECDH key per recipient envelope, HKDF-SHA-256, and AES-GCM with fresh salts and nonces. Conversation/sender/recipient identifiers are authenticated as associated data. Self-chat is encrypted to the same account key. Attachments are AES-GCM encrypted in the browser before upload.
- The account private key is wrapped in the browser with AES-GCM using a PBKDF2-SHA-256 key (310,000 iterations) derived from the account password. The server stores and returns only the wrapped bundle.

## Security limits before real-world use

Kinlo does **not** implement the Signal Protocol, a double ratchet, forward secrecy, safety-number/key verification, multi-device sessions, or secure account recovery. The P-256/HKDF/AES-GCM envelope format is a custom protocol built from browser Web Crypto primitives. It has not had an independent cryptographic review. A later compromise of an account's private key can expose recorded messages, and a server that substitutes public identity keys can impersonate a conversation partner. Do not treat this build as Signal-level or independently reviewed security.

The database is SQLite, not PostgreSQL. Rate limiting is stored in SQLite and is not coordinated across multiple app instances. There is no Redis, automated dependency audit job, database-at-rest encryption layer, migration framework, automatic secure backup, recovery key, password-reset flow, email-change flow, account deletion flow, blocked-user controls, or active-session management. Email, WebSocket scaling, and responsive browser coverage still depend on your deployment and should receive a security review before public launch.

Use this build for local evaluation and as a functional starting point. For a public service, first replace the custom message protocol with a maintained and reviewed Signal-compatible implementation, add device/key verification and recovery, move to managed PostgreSQL plus shared rate limiting, set up migrations/backups/monitoring, and complete an external security review.

## Tests

```powershell
python -m unittest discover -s tests -v
```

The tests cover server-side registration/password storage, self-chat creation, login/email OTP, OTP expiry/replay, exact case-insensitive username search, username uniqueness, settings, logout, conversation member validation and authorization, encrypted attachment access control, and static web asset delivery. The test suite uses an in-process email callback; live SMTP and browser cryptography/UI are not covered by these unit tests.

For the PythonAnywhere deployment path, use [PYTHONANYWHERE.md](PYTHONANYWHERE.md). It includes a WSGI file template, the private environment-file setup, and the polling-mode setting.
