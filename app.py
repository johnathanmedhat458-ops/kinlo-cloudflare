"""Kinlo: a small, self-hostable encrypted messaging application."""
from __future__ import annotations

import base64
import hashlib
import hmac
import io
import json
import os
import re
import secrets
import smtplib
import sqlite3
import time
import unicodedata
import uuid
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from pathlib import Path
from typing import Any

from flask import Flask, Response, abort, g, jsonify, render_template, request, send_file, stream_with_context
from werkzeug.security import check_password_hash, generate_password_hash

ROOT = Path(__file__).resolve().parent
DATA_DIR = Path(os.environ.get("KINLO_DATA_DIR", ROOT / "data"))
DB_PATH = Path(os.environ.get("DATABASE_PATH", DATA_DIR / "kinlo.sqlite3"))
UPLOAD_DIR = Path(os.environ.get("UPLOAD_DIR", DATA_DIR / "encrypted-files"))
OTP_TTL = 300
OTP_COOLDOWN = 60
MAX_ATTACHMENT = 10 * 1024 * 1024
REACTIONS = {"❤️", "😂", "👍", "😮", "😢", "🔥", "🎉"}


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def iso(dt: datetime | None = None) -> str:
    return (dt or utcnow()).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def normalize_username(value: str) -> str:
    return unicodedata.normalize("NFKC", value.strip()).casefold()


def normalize_email(value: str) -> str:
    return unicodedata.normalize("NFKC", value.strip()).casefold()


class ClosingConnection(sqlite3.Connection):
    def __exit__(self, exc_type, exc_value, traceback):
        try:
            return super().__exit__(exc_type, exc_value, traceback)
        finally:
            self.close()


def valid_email(value: str) -> bool:
    return len(value) <= 254 and re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", value) is not None


def valid_password(value: str) -> bool:
    return 12 <= len(value) <= 128 and not value.isspace()


def public_user(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "id": row["id"], "username": row["username"], "displayName": row["display_name"],
        "avatar": row["avatar"], "status": row["status"], "createdAt": row["created_at"],
        "publicKey": json.loads(row["public_key"]),
    }


def create_app(test_config: dict[str, Any] | None = None) -> Flask:
    cloudflare = os.environ.get("KINLO_BACKEND") == "cloudflare"
    app = Flask(
        __name__,
        static_folder=None if cloudflare else "static",
        template_folder=None if cloudflare else "templates",
    )
    app.config.update(
        SECRET_KEY=os.environ.get("SESSION_SECRET") or secrets.token_hex(32),
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SECURE=os.environ.get("APP_ENV") == "production",
        SESSION_COOKIE_SAMESITE="Strict",
        MAX_CONTENT_LENGTH=MAX_ATTACHMENT + 1024 * 1024,
        TESTING=False,
    )
    if test_config:
        app.config.update(test_config)
    secret = str(app.config["SECRET_KEY"]).encode()
    if os.environ.get("APP_ENV") == "production" and not os.environ.get("SESSION_SECRET") and not cloudflare:
        raise RuntimeError("SESSION_SECRET must be configured in production.")

    def connect() -> sqlite3.Connection:
        if cloudflare:
            from cloudflare_db import D1Connection
            worker_env = request.environ.get("workers.env")
            if worker_env is None:
                raise RuntimeError("Cloudflare Workers environment is not available to the Flask request.")
            return D1Connection(worker_env.DB)  # type: ignore[return-value]
        db = sqlite3.connect(str(DB_PATH), timeout=10, isolation_level=None, factory=ClosingConnection)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("PRAGMA busy_timeout=10000")
        return db

    def init_db() -> None:
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        DB_PATH.parent.mkdir(parents=True, exist_ok=True)
        UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
        with connect() as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.executescript("""
            CREATE TABLE IF NOT EXISTS users (
                id TEXT PRIMARY KEY, username TEXT NOT NULL, normalized_username TEXT NOT NULL UNIQUE,
                email TEXT NOT NULL UNIQUE, password_hash TEXT NOT NULL, display_name TEXT NOT NULL,
                avatar TEXT, status TEXT NOT NULL DEFAULT '', public_key TEXT NOT NULL,
                encrypted_private_key TEXT NOT NULL, verified INTEGER NOT NULL DEFAULT 0,
                online_visible INTEGER NOT NULL DEFAULT 1, last_active TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS otp_challenges (
                id TEXT PRIMARY KEY, user_id TEXT REFERENCES users(id) ON DELETE CASCADE,
                email TEXT NOT NULL, purpose TEXT NOT NULL, otp_hash TEXT NOT NULL,
                expires_at TEXT NOT NULL, created_at TEXT NOT NULL, attempts INTEGER NOT NULL DEFAULT 0,
                used_at TEXT
            );
            CREATE INDEX IF NOT EXISTS otp_lookup ON otp_challenges(email, purpose, created_at);
            CREATE TABLE IF NOT EXISTS sessions (
                token_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                created_at TEXT NOT NULL, expires_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS sessions_user ON sessions(user_id);
            CREATE TABLE IF NOT EXISTS api_limits (
                key TEXT PRIMARY KEY, window_started TEXT NOT NULL, attempts INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS conversations (
                id TEXT PRIMARY KEY, type TEXT NOT NULL CHECK(type IN ('self','direct')),
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS conversation_members (
                conversation_id TEXT NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
                user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                pinned INTEGER NOT NULL DEFAULT 0, last_read_at TEXT,
                PRIMARY KEY(conversation_id, user_id)
            );
            CREATE INDEX IF NOT EXISTS members_user ON conversation_members(user_id, conversation_id);
            CREATE TABLE IF NOT EXISTS messages (
                seq INTEGER PRIMARY KEY AUTOINCREMENT, id TEXT NOT NULL UNIQUE,
                conversation_id TEXT NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
                sender_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                encrypted_payload TEXT NOT NULL, created_at TEXT NOT NULL, edited_at TEXT,
                deleted_at TEXT
            );
            CREATE INDEX IF NOT EXISTS messages_conversation ON messages(conversation_id, seq DESC);
            CREATE TABLE IF NOT EXISTS message_receipts (
                message_id TEXT NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
                user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                delivered_at TEXT, read_at TEXT, PRIMARY KEY(message_id, user_id)
            );
            CREATE TABLE IF NOT EXISTS reactions (
                message_id TEXT NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
                user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                emoji TEXT NOT NULL, created_at TEXT NOT NULL,
                PRIMARY KEY(message_id, user_id, emoji)
            );
            CREATE TABLE IF NOT EXISTS typing (
                conversation_id TEXT NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
                user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                updated_at TEXT NOT NULL, PRIMARY KEY(conversation_id, user_id)
            );
            CREATE TABLE IF NOT EXISTS settings (
                user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
                data TEXT NOT NULL DEFAULT '{}'
            );
            CREATE TABLE IF NOT EXISTS conversation_settings (
                conversation_id TEXT NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
                user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                data TEXT NOT NULL DEFAULT '{}', PRIMARY KEY(conversation_id, user_id)
            );
            CREATE TABLE IF NOT EXISTS attachments (
                id TEXT PRIMARY KEY, conversation_id TEXT NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
                sender_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                path TEXT NOT NULL, size INTEGER NOT NULL, created_at TEXT NOT NULL
            );
            """)

    if not cloudflare:
        init_db()

    def db() -> sqlite3.Connection:
        if "db" not in g:
            g.db = connect()
        return g.db

    @app.teardown_appcontext
    def close_db(_error: BaseException | None = None) -> None:
        conn = g.pop("db", None)
        if conn is not None:
            conn.close()

    def fail(message: str, status: int = 400, **extra: Any):
        return jsonify({"error": message, **extra}), status

    def worker_env():
        return request.environ.get("workers.env") if cloudflare else None

    def put_media(key: str, content: bytes) -> None:
        from pyodide.ffi import run_sync
        env = worker_env()
        if env is None:
            raise RuntimeError("Cloudflare D1 binding is unavailable.")
        # Keep each row small enough for D1 and batch writes to limit subrequests.
        chunk_size = 16 * 1024
        chunks = [content[start:start + chunk_size] for start in range(0, len(content), chunk_size)] or [b""]
        run_sync(env.DB.prepare("DELETE FROM media_objects WHERE key=?").bind(key).run())
        statements = [
            env.DB.prepare("INSERT INTO media_objects(key,chunk_index,content) VALUES(?,?,?)")
            .bind(key, index, chunk)
            for index, chunk in enumerate(chunks)
        ]
        for offset in range(0, len(statements), 50):
            run_sync(env.DB.batch(statements[offset:offset + 50]))

    def get_media(key: str) -> bytes | None:
        summary = db().execute("SELECT MAX(chunk_index) AS last_chunk FROM media_objects WHERE key=?", (key,)).fetchone()
        if not summary or summary["last_chunk"] is None:
            return None
        pieces: list[bytes] = []
        last_chunk = int(summary["last_chunk"])
        for start in range(0, last_chunk + 1, 32):
            rows = db().execute(
                "SELECT content FROM media_objects WHERE key=? AND chunk_index>=? AND chunk_index<? ORDER BY chunk_index",
                (key, start, start + 32),
            ).fetchall()
            pieces.extend(bytes(row["content"]) for row in rows)
        return b"".join(pieces)

    def email_is_configured() -> bool:
        if cloudflare:
            env = worker_env()
            return bool(env is not None and getattr(env, "SMTP_PASSWORD", None) and getattr(env, "EMAIL_FROM", None))
        return bool(os.environ.get("SMTP_HOST") and os.environ.get("EMAIL_FROM"))

    @app.before_request
    def load_cloudflare_secrets() -> None:
        nonlocal secret
        if not cloudflare:
            return
        env = worker_env()
        session_secret = getattr(env, "SESSION_SECRET", None) if env is not None else None
        if not session_secret:
            raise RuntimeError("Set the Cloudflare SESSION_SECRET Worker secret before using Kinlo.")
        secret = str(session_secret).encode()
        app.config["SECRET_KEY"] = str(session_secret)
        app.config["SESSION_COOKIE_SECURE"] = True

    def token_digest(token: str) -> str:
        return hmac.new(secret, b"session:" + token.encode(), hashlib.sha256).hexdigest()

    def otp_digest(challenge_id: str, code: str) -> str:
        return hmac.new(secret, f"otp:{challenge_id}:{code}".encode(), hashlib.sha256).hexdigest()

    def current_user() -> sqlite3.Row | None:
        if hasattr(g, "user"):
            return g.user
        token = request.cookies.get("kinlo_session", "")
        if not token:
            g.user = None
            return None
        g.user = db().execute("""SELECT u.* FROM sessions s JOIN users u ON u.id=s.user_id
            WHERE s.token_hash=? AND s.expires_at>? AND u.verified=1""", (token_digest(token), iso())).fetchone()
        if g.user:
            db().execute("UPDATE users SET last_active=? WHERE id=?", (iso(), g.user["id"]))
        return g.user

    def require_user() -> sqlite3.Row:
        user = current_user()
        if not user:
            abort(401)
        return user

    @app.before_request
    def protect_mutations() -> Response | None:
        if request.method in {"POST", "PUT", "PATCH", "DELETE"} and request.path.startswith("/api/"):
            if request.headers.get("X-Kinlo-Request") != "1":
                return fail("This request could not be validated.", 403)
            origin = request.headers.get("Origin")
            if origin and origin.rstrip("/") != request.host_url.rstrip("/"):
                return fail("This request could not be validated.", 403)
        if request.path.startswith("/api/") and request.path != "/api/health":
            limits: dict[str, tuple[int, int]] = {
                "/api/auth/login": (8, 900), "/api/auth/register": (6, 3600),
                "/api/auth/resend": (8, 3600), "/api/auth/verify": (20, 900),
            }
            limit, window = limits.get(request.path, (180, 60))
            client_ip = request.headers.get("CF-Connecting-IP") or request.remote_addr or "unknown"
            key = f"{client_ip}:{request.method}:{request.path}"
            now = utcnow()
            row = db().execute("SELECT window_started,attempts FROM api_limits WHERE key=?", (key,)).fetchone()
            if not row or now - datetime.fromisoformat(row["window_started"].replace("Z", "+00:00")) >= timedelta(seconds=window):
                db().execute("INSERT INTO api_limits(key,window_started,attempts) VALUES(?,?,1) ON CONFLICT(key) DO UPDATE SET window_started=excluded.window_started,attempts=1", (key, iso(now)))
            elif row["attempts"] >= limit:
                elapsed = (now - datetime.fromisoformat(row["window_started"].replace("Z", "+00:00"))).total_seconds()
                return fail("Please wait a little before trying again.", 429, retryAfter=max(1, int(window-elapsed)))
            else:
                db().execute("UPDATE api_limits SET attempts=attempts+1 WHERE key=?", (key,))
        return None

    @app.after_request
    def harden_headers(response: Response) -> Response:
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; img-src 'self' data: blob:; style-src 'self'; script-src 'self'; "
            "connect-src 'self'; font-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'"
        )
        if request.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        if os.environ.get("APP_ENV") == "production":
            response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        return response

    def deliver_otp(email: str, code: str) -> bool:
        test_sender = app.config.get("EMAIL_SENDER")
        if callable(test_sender):
            return bool(test_sender(email, code))
        if cloudflare:
            from pyodide.ffi import run_sync
            from workers import fetch
            env = worker_env()
            api_key = getattr(env, "SMTP_PASSWORD", None) if env is not None else None
            sender = getattr(env, "EMAIL_FROM", None) if env is not None else None
            if not api_key or not sender:
                return False
            message = {
                "from": str(sender),
                "to": [email],
                "subject": "Your Kinlo sign-in code",
                "text": f"Your Kinlo verification code is {code}. It expires in five minutes.\n\nIf you did not request it, you can ignore this message.",
            }
            try:
                response = run_sync(fetch(
                    "https://api.resend.com/emails",
                    method="POST",
                    headers={
                        "Authorization": f"Bearer {api_key}",
                        "Content-Type": "application/json",
                    },
                    body=json.dumps(message),
                ))
                if 200 <= int(response.status) < 300:
                    return True
                app.logger.warning("Resend email delivery failed (HTTP %s)", response.status)
                return False
            except Exception:
                app.logger.warning("Resend email delivery failed")
                return False
        host = os.environ.get("SMTP_HOST")
        sender = os.environ.get("EMAIL_FROM")
        if not host or not sender:
            return False
        message = EmailMessage()
        message["Subject"] = "Your Kinlo sign-in code"
        message["From"] = sender
        message["To"] = email
        message.set_content(f"Your Kinlo verification code is {code}. It expires in five minutes.\n\nIf you did not request it, you can ignore this message.")
        port = int(os.environ.get("SMTP_PORT", "587"))
        try:
            if port == 465:
                client = smtplib.SMTP_SSL(host, port, timeout=12)
            else:
                client = smtplib.SMTP(host, port, timeout=12)
                client.starttls()
            with client:
                user, password = os.environ.get("SMTP_USER"), os.environ.get("SMTP_PASSWORD")
                if user:
                    client.login(user, password or "")
                client.send_message(message)
            return True
        except (OSError, smtplib.SMTPException):
            app.logger.warning("Transactional email delivery failed")
            return False

    def issue_otp(email: str, user_id: str | None, purpose: str) -> tuple[str | None, int]:
        now = utcnow()
        previous = db().execute("SELECT created_at FROM otp_challenges WHERE email=? AND purpose=? ORDER BY created_at DESC LIMIT 1", (email, purpose)).fetchone()
        if previous:
            age = (now - datetime.fromisoformat(previous["created_at"].replace("Z", "+00:00"))).total_seconds()
            if age < OTP_COOLDOWN:
                return None, int(OTP_COOLDOWN - age) + 1
        db().execute("UPDATE otp_challenges SET used_at=? WHERE email=? AND purpose=? AND used_at IS NULL", (iso(now), email, purpose))
        challenge_id = str(uuid.uuid4())
        code = f"{secrets.randbelow(1_000_000):06d}"
        db().execute("INSERT INTO otp_challenges(id,user_id,email,purpose,otp_hash,expires_at,created_at) VALUES(?,?,?,?,?,?,?)",
                     (challenge_id, user_id, email, purpose, otp_digest(challenge_id, code), iso(now + timedelta(seconds=OTP_TTL)), iso(now)))
        if user_id and not deliver_otp(email, code):
            db().execute("UPDATE otp_challenges SET used_at=? WHERE id=?", (iso(), challenge_id))
            return None, -1
        return challenge_id, 0

    def issue_session(user_id: str) -> str:
        raw = secrets.token_urlsafe(32)
        db().execute("INSERT INTO sessions(token_hash,user_id,created_at,expires_at) VALUES(?,?,?,?)",
                     (token_digest(raw), user_id, iso(), iso(utcnow() + timedelta(days=14))))
        return raw

    def create_self_chat(user_id: str) -> str:
        row = db().execute("SELECT c.id FROM conversations c JOIN conversation_members m ON m.conversation_id=c.id WHERE c.type='self' AND m.user_id=?", (user_id,)).fetchone()
        if row:
            return row["id"]
        conversation_id = str(uuid.uuid4())
        now = iso()
        db().execute("INSERT INTO conversations(id,type,created_at) VALUES(?,'self',?)", (conversation_id, now))
        db().execute("INSERT INTO conversation_members(conversation_id,user_id,pinned,last_read_at) VALUES(?,?,1,?)", (conversation_id, user_id, now))
        return conversation_id

    def member(conversation_id: str, user_id: str) -> sqlite3.Row | None:
        return db().execute("SELECT c.id,c.type,c.created_at FROM conversations c JOIN conversation_members m ON m.conversation_id=c.id WHERE c.id=? AND m.user_id=?", (conversation_id, user_id)).fetchone()

    @app.get("/")
    def index():
        if cloudflare:
            from pyodide.ffi import run_sync
            asset_response = run_sync(worker_env().ASSETS.fetch("https://assets.local/index.html"))
            body = run_sync(asset_response.bytes())
            if asset_response.status >= 400:
                abort(asset_response.status)
            return Response(body, status=asset_response.status, mimetype="text/html")
        return render_template("index.html")

    if cloudflare:
        @app.get("/static/<path:filename>")
        def cloudflare_static(filename: str):
            from pyodide.ffi import run_sync
            asset_response = run_sync(worker_env().ASSETS.fetch(f"https://assets.local/static/{filename}"))
            body = run_sync(asset_response.bytes())
            if asset_response.status >= 400:
                abort(404)
            return Response(
                body,
                status=asset_response.status,
                headers={"Content-Type": asset_response.headers.get("content-type") or "application/octet-stream"},
            )

    @app.get("/api/health")
    def health():
        mode = "poll" if os.environ.get("KINLO_REALTIME", "sse").lower() == "poll" else "sse"
        return jsonify({"ok": True, "emailConfigured": email_is_configured(), "database": "d1" if cloudflare else "sqlite", "realtime": mode})

    @app.post("/api/auth/register")
    def register():
        if not email_is_configured():
            return fail("Email delivery is not configured on this server yet.", 503)
        data = request.get_json(silent=True) or {}
        username = str(data.get("username", ""))
        display = str(data.get("displayName") or username).strip()
        email = normalize_email(str(data.get("email", "")))
        password = str(data.get("password", ""))
        pub = data.get("publicKey")
        bundle = data.get("encryptedPrivateKey")
        normalized = normalize_username(username)
        if not re.fullmatch(r"[A-Za-z0-9_]{3,24}", username.strip()):
            return fail("Choose a username with 3–24 letters, numbers, or underscores.")
        if not valid_email(email):
            return fail("Enter a valid email address.")
        if not valid_password(password):
            return fail("Use a password with at least 12 characters.")
        if len(display) > 48 or not display:
            return fail("Display name must be 1–48 characters.")
        if not isinstance(pub, dict) or pub.get("kty") != "EC" or pub.get("crv") != "P-256" or not isinstance(bundle, dict):
            return fail("Secure key setup could not be completed.")
        if len(json.dumps(bundle)) > 8192:
            return fail("Secure key setup could not be completed.")
        try:
            db().execute("INSERT INTO users(id,username,normalized_username,email,password_hash,display_name,status,public_key,encrypted_private_key,last_active,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                         (str(uuid.uuid4()), username.strip(), normalized, email, generate_password_hash(password, method="scrypt:32768:8:1"), display, "", json.dumps(pub), json.dumps(bundle), iso(), iso()))
            user_id = db().execute("SELECT id FROM users WHERE normalized_username=?", (normalized,)).fetchone()["id"]
            db().execute("INSERT INTO settings(user_id,data) VALUES(?,?)", (user_id, json.dumps({"theme": "system", "fontSize": 16, "wallpaper": "paper", "onlineVisible": True, "notifications": True})))
        except sqlite3.IntegrityError as err:
            if "normalized_username" in str(err):
                return fail("That username is already taken.", 409)
            if "users.email" in str(err):
                return fail("An account already uses that email.", 409)
            raise
        challenge_id, retry = issue_otp(email, user_id, "register")
        if retry == -1:
            db().execute("DELETE FROM users WHERE id=?", (user_id,))
            return fail("Email delivery is unavailable. Check the server email settings and try again.", 503)
        if retry:
            return fail("Please wait before requesting another code.", 429, retryAfter=retry)
        return jsonify({"challengeId": challenge_id, "expiresIn": OTP_TTL, "resendAfter": OTP_COOLDOWN}), 201

    @app.post("/api/auth/login")
    def login():
        data = request.get_json(silent=True) or {}
        email = normalize_email(str(data.get("email", "")))
        password = str(data.get("password", ""))
        user = db().execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
        if not user or not check_password_hash(user["password_hash"], password):
            return fail("We could not sign you in with those details.", 401)
        challenge_id, retry = issue_otp(email, user["id"], "login" if user["verified"] else "register")
        if retry == -1:
            return fail("Email delivery is unavailable. Check the server email settings and try again.", 503)
        if retry:
            return fail("Please wait before requesting another code.", 429, retryAfter=retry)
        return jsonify({"challengeId": challenge_id, "expiresIn": OTP_TTL, "resendAfter": OTP_COOLDOWN})

    @app.post("/api/auth/resend")
    def resend():
        data = request.get_json(silent=True) or {}
        old = db().execute("SELECT * FROM otp_challenges WHERE id=? AND used_at IS NULL", (str(data.get("challengeId", "")),)).fetchone()
        if not old:
            return fail("That verification request has expired. Start again.", 400)
        challenge_id, retry = issue_otp(old["email"], old["user_id"], old["purpose"])
        if retry == -1:
            return fail("Email delivery is unavailable. Check the server email settings and try again.", 503)
        if retry:
            return fail("A new code was sent recently. Wait before trying again.", 429, retryAfter=retry)
        return jsonify({"challengeId": challenge_id, "expiresIn": OTP_TTL, "resendAfter": OTP_COOLDOWN})

    @app.post("/api/auth/verify")
    def verify_otp():
        data = request.get_json(silent=True) or {}
        challenge_id, code = str(data.get("challengeId", "")), str(data.get("code", ""))
        row = db().execute("SELECT * FROM otp_challenges WHERE id=?", (challenge_id,)).fetchone()
        if not row or not re.fullmatch(r"\d{6}", code) or row["used_at"] or row["attempts"] >= 5 or row["expires_at"] <= iso():
            return fail("That code is invalid or has expired.", 400)
        if not hmac.compare_digest(row["otp_hash"], otp_digest(challenge_id, code)):
            db().execute("UPDATE otp_challenges SET attempts=attempts+1 WHERE id=?", (challenge_id,))
            return fail("That code is invalid or has expired.", 400)
        if not row["user_id"]:
            return fail("That code is invalid or has expired.", 400)
        db().execute("UPDATE otp_challenges SET used_at=? WHERE id=?", (iso(), challenge_id))
        db().execute("UPDATE otp_challenges SET used_at=? WHERE email=? AND purpose=? AND used_at IS NULL", (iso(), row["email"], row["purpose"]))
        db().execute("UPDATE users SET verified=1,last_active=? WHERE id=?", (iso(), row["user_id"]))
        if row["purpose"] == "register":
            create_self_chat(row["user_id"])
        raw = issue_session(row["user_id"])
        user = db().execute("SELECT * FROM users WHERE id=?", (row["user_id"],)).fetchone()
        response = jsonify({"user": public_user(user), "settings": json.loads((db().execute("SELECT data FROM settings WHERE user_id=?", (user["id"],)).fetchone() or {"data": "{}"})["data"])})
        response.set_cookie("kinlo_session", raw, httponly=True, secure=app.config["SESSION_COOKIE_SECURE"], samesite="Strict", max_age=14*24*60*60, path="/")
        return response

    @app.get("/api/auth/me")
    def me():
        user = require_user()
        settings_row = db().execute("SELECT data FROM settings WHERE user_id=?", (user["id"],)).fetchone()
        return jsonify({"user": public_user(user), "settings": json.loads(settings_row["data"] if settings_row else "{}")})

    @app.get("/api/auth/key-bundle")
    def key_bundle():
        user = require_user()
        return jsonify({"encryptedPrivateKey": json.loads(user["encrypted_private_key"])})

    @app.post("/api/auth/logout")
    def logout():
        token = request.cookies.get("kinlo_session", "")
        if token:
            db().execute("DELETE FROM sessions WHERE token_hash=?", (token_digest(token),))
        response = jsonify({"ok": True})
        response.delete_cookie("kinlo_session", path="/", httponly=True, samesite="Strict", secure=app.config["SESSION_COOKIE_SECURE"])
        return response

    @app.get("/api/users/search")
    def search_users():
        user = require_user()
        username = request.args.get("username", "")
        normalized = normalize_username(username)
        if not re.fullmatch(r"[a-z0-9_]{3,24}", normalized):
            return jsonify({"user": None})
        row = db().execute("SELECT * FROM users WHERE normalized_username=? AND verified=1 AND id<>?", (normalized, user["id"])).fetchone()
        return jsonify({"user": public_user(row) if row else None})

    @app.get("/api/users/<user_id>")
    def user_profile(user_id: str):
        require_user()
        row = db().execute("SELECT * FROM users WHERE id=? AND verified=1", (user_id,)).fetchone()
        if not row:
            return fail("User not found.", 404)
        return jsonify({"user": public_user(row), "online": bool(row["online_visible"] and row["last_active"] > iso(utcnow()-timedelta(seconds=60)))})

    @app.patch("/api/profile")
    def edit_profile():
        user = require_user()
        data = request.get_json(silent=True) or {}
        display, status = str(data.get("displayName", user["display_name"])).strip(), str(data.get("status", user["status"])).strip()
        username = str(data.get("username", user["username"])).strip()
        if not display or len(display) > 48 or len(status) > 80:
            return fail("Display name must be 1–48 characters and status 80 characters or fewer.")
        normalized = normalize_username(username)
        if not re.fullmatch(r"[A-Za-z0-9_]{3,24}", username):
            return fail("Choose a username with 3–24 letters, numbers, or underscores.")
        try:
            db().execute("UPDATE users SET username=?,normalized_username=?,display_name=?,status=? WHERE id=?", (username, normalized, display, status, user["id"]))
        except sqlite3.IntegrityError:
            return fail("That username is already taken.", 409)
        return jsonify({"user": public_user(db().execute("SELECT * FROM users WHERE id=?", (user["id"],)).fetchone())})

    @app.post("/api/profile/avatar")
    def avatar_upload():
        user = require_user()
        file = request.files.get("file")
        if not file:
            return fail("Choose an image first.")
        try:
            from PIL import Image, UnidentifiedImageError
            Image.MAX_IMAGE_PIXELS = 20_000_000
            image = Image.open(file.stream)
            if image.format not in {"PNG", "JPEG", "WEBP"}:
                return fail("Use a PNG, JPEG, or WebP image.")
            image.load()
            image.thumbnail((512, 512))
            clean = image.convert("RGB") if image.mode not in {"RGB", "RGBA"} else image
            output = io.BytesIO()
            clean.save(output, format="PNG", optimize=True)
            if output.tell() > 2 * 1024 * 1024:
                return fail("That image is too large after processing.", 413)
            name = f"avatar-{user['id']}.png"
            if cloudflare:
                put_media(f"avatars/{name}", output.getvalue())
            else:
                (DATA_DIR / "avatars").mkdir(parents=True, exist_ok=True)
                (DATA_DIR / "avatars" / name).write_bytes(output.getvalue())
        except ImportError:
            return fail("Image processing is unavailable until Pillow is installed.", 503)
        except (OSError, ValueError):
            return fail("That image could not be processed.")
        avatar = f"/media/avatars/{name}"
        db().execute("UPDATE users SET avatar=? WHERE id=?", (avatar, user["id"]))
        return jsonify({"avatar": avatar})

    @app.get("/media/avatars/<name>")
    def avatar_file(name: str):
        if not re.fullmatch(r"avatar-[a-f0-9-]{36}\.png", name):
            abort(404)
        if cloudflare:
            content = get_media(f"avatars/{name}")
            if content is None:
                abort(404)
            response = Response(content, mimetype="image/png")
            response.headers["Cache-Control"] = "public, max-age=300"
            response.headers["Content-Security-Policy"] = "default-src 'none'; sandbox"
            return response
        path = DATA_DIR / "avatars" / name
        if not path.is_file():
            abort(404)
        response = send_file(path, mimetype="image/png", max_age=300)
        response.headers["Content-Security-Policy"] = "default-src 'none'; sandbox"
        return response

    @app.get("/api/conversations")
    def conversations():
        user = require_user()
        rows = db().execute("""SELECT c.id,c.type,c.created_at,m.pinned,m.last_read_at,
            (SELECT COUNT(*) FROM messages x WHERE x.conversation_id=c.id AND x.sender_id<>? AND x.deleted_at IS NULL AND (m.last_read_at IS NULL OR x.created_at>m.last_read_at)) AS unread,
            (SELECT x.id FROM messages x WHERE x.conversation_id=c.id AND x.deleted_at IS NULL ORDER BY x.seq DESC LIMIT 1) AS last_id,
            (SELECT x.encrypted_payload FROM messages x WHERE x.conversation_id=c.id AND x.deleted_at IS NULL ORDER BY x.seq DESC LIMIT 1) AS last_payload,
            (SELECT x.sender_id FROM messages x WHERE x.conversation_id=c.id AND x.deleted_at IS NULL ORDER BY x.seq DESC LIMIT 1) AS last_sender,
            (SELECT x.created_at FROM messages x WHERE x.conversation_id=c.id AND x.deleted_at IS NULL ORDER BY x.seq DESC LIMIT 1) AS last_at
            FROM conversations c JOIN conversation_members m ON m.conversation_id=c.id WHERE m.user_id=?
            ORDER BY CASE WHEN last_at IS NULL THEN c.created_at ELSE last_at END DESC""", (user["id"], user["id"])).fetchall()
        result = []
        for row in rows:
            peers = db().execute("SELECT u.* FROM users u JOIN conversation_members m ON m.user_id=u.id WHERE m.conversation_id=? AND u.id<>?", (row["id"], user["id"])).fetchall()
            peer = public_user(peers[0]) if peers else None
            result.append({"id": row["id"], "type": row["type"], "pinned": bool(row["pinned"]), "unread": row["unread"], "peer": peer,
                           "title": "My Notes" if row["type"] == "self" else (peer["displayName"] if peer else "Conversation"),
                           "last": ({"id": row["last_id"], "payload": json.loads(row["last_payload"]), "senderId": row["last_sender"], "createdAt": row["last_at"]} if row["last_id"] else None)})
        return jsonify({"conversations": result})

    @app.post("/api/conversations/direct")
    def open_direct():
        user = require_user()
        data = request.get_json(silent=True) or {}
        normalized = normalize_username(str(data.get("username", "")))
        if not re.fullmatch(r"[a-z0-9_]{3,24}", normalized):
            return fail("Enter an exact username.")
        peer = db().execute("SELECT * FROM users WHERE normalized_username=? AND verified=1", (normalized,)).fetchone()
        if not peer or peer["id"] == user["id"]:
            return fail("No account matches that username.", 404)
        found = db().execute("""SELECT c.id FROM conversations c JOIN conversation_members a ON a.conversation_id=c.id AND a.user_id=?
            JOIN conversation_members b ON b.conversation_id=c.id AND b.user_id=? WHERE c.type='direct' LIMIT 1""", (user["id"], peer["id"])).fetchone()
        if found:
            return jsonify({"conversationId": found["id"], "peer": public_user(peer)})
        conversation_id, now = str(uuid.uuid4()), iso()
        db().execute("INSERT INTO conversations(id,type,created_at) VALUES(?,'direct',?)", (conversation_id, now))
        db().executemany("INSERT INTO conversation_members(conversation_id,user_id,last_read_at) VALUES(?,?,?)", [(conversation_id, user["id"], now), (conversation_id, peer["id"], None)])
        return jsonify({"conversationId": conversation_id, "peer": public_user(peer)}), 201

    @app.post("/api/conversations/<conversation_id>/pin")
    def pin_conversation(conversation_id: str):
        user = require_user()
        row = db().execute("SELECT pinned FROM conversation_members WHERE conversation_id=? AND user_id=?", (conversation_id, user["id"])).fetchone()
        if not row:
            abort(404)
        pinned = 0 if row["pinned"] else 1
        db().execute("UPDATE conversation_members SET pinned=? WHERE conversation_id=? AND user_id=?", (pinned, conversation_id, user["id"]))
        return jsonify({"pinned": bool(pinned)})

    def message_json(row: sqlite3.Row, user_id: str) -> dict[str, Any]:
        reactions = db().execute("SELECT emoji,user_id FROM reactions WHERE message_id=?", (row["id"],)).fetchall()
        grouped: dict[str, dict[str, Any]] = {}
        for reaction in reactions:
            item = grouped.setdefault(reaction["emoji"], {"emoji": reaction["emoji"], "count": 0, "mine": False})
            item["count"] += 1
            item["mine"] |= reaction["user_id"] == user_id
        return {"id": row["id"], "seq": row["seq"], "conversationId": row["conversation_id"], "senderId": row["sender_id"],
                "payload": json.loads(row["encrypted_payload"]), "createdAt": row["created_at"], "editedAt": row["edited_at"],
                "deleted": bool(row["deleted_at"]), "reactions": list(grouped.values())}

    @app.get("/api/conversations/<conversation_id>/messages")
    def get_messages(conversation_id: str):
        user = require_user()
        if not member(conversation_id, user["id"]):
            abort(404)
        before = request.args.get("before", "")
        try:
            before_seq = int(before) if before else 2**63 - 1
        except ValueError:
            return fail("Invalid message cursor.")
        rows = db().execute("SELECT * FROM messages WHERE conversation_id=? AND seq<? ORDER BY seq DESC LIMIT 40", (conversation_id, before_seq)).fetchall()
        ids = [row["id"] for row in rows]
        if ids:
            marks = ",".join("?" for _ in ids)
            db().execute(f"UPDATE message_receipts SET delivered_at=COALESCE(delivered_at,?) WHERE user_id=? AND message_id IN ({marks})", (iso(), user["id"], *ids))
        db().execute("UPDATE conversation_members SET last_read_at=? WHERE conversation_id=? AND user_id=?", (iso(), conversation_id, user["id"]))
        rows = list(reversed(rows))
        return jsonify({"messages": [message_json(row, user["id"]) for row in rows], "next": str(rows[0]["seq"]) if len(rows) == 40 else None})

    def validate_encrypted_payload(payload: Any) -> bool:
        if not isinstance(payload, dict) or set(payload) != {"v", "envelopes"} or payload.get("v") != 1:
            return False
        envelopes = payload.get("envelopes")
        if not isinstance(envelopes, list) or not 1 <= len(envelopes) <= 8:
            return False
        for entry in envelopes:
            if not isinstance(entry, dict) or set(entry) != {"to", "eph", "salt", "iv", "ct"}:
                return False
            eph = entry["eph"]
            if not isinstance(eph, dict) or eph.get("kty") != "EC" or eph.get("crv") != "P-256" or not all(isinstance(eph.get(k), str) for k in ("x", "y")):
                return False
            if not all(isinstance(entry.get(k), str) and 0 < len(entry[k]) <= 200_000 for k in ("to", "salt", "iv", "ct")):
                return False
            if not re.fullmatch(r"[A-Za-z0-9_-]{22,128}", entry["to"]):
                return False
        return len({entry["to"] for entry in envelopes}) == len(envelopes)

    @app.post("/api/conversations/<conversation_id>/messages")
    def send_message(conversation_id: str):
        user = require_user()
        conv = member(conversation_id, user["id"])
        if not conv:
            abort(404)
        data = request.get_json(silent=True) or {}
        payload = data.get("payload")
        if not validate_encrypted_payload(payload):
            return fail("Message encryption could not be validated.")
        peers = db().execute("SELECT user_id FROM conversation_members WHERE conversation_id=?", (conversation_id,)).fetchall()
        recipients = {row["user_id"] for row in peers}
        envelope_recipients = {entry["to"] for entry in payload["envelopes"]}
        if recipients != envelope_recipients:
            return fail("This message does not contain keys for every conversation member.")
        message_id, created = str(uuid.uuid4()), iso()
        cur = db().execute("INSERT INTO messages(id,conversation_id,sender_id,encrypted_payload,created_at) VALUES(?,?,?,?,?)",
                           (message_id, conversation_id, user["id"], json.dumps(payload, separators=(",", ":")), created))
        for recipient in recipients - {user["id"]}:
            db().execute("INSERT INTO message_receipts(message_id,user_id) VALUES(?,?)", (message_id, recipient))
        row = db().execute("SELECT * FROM messages WHERE seq=?", (cur.lastrowid,)).fetchone()
        return jsonify({"message": message_json(row, user["id"])}), 201

    @app.patch("/api/messages/<message_id>")
    def edit_message(message_id: str):
        user = require_user()
        data = request.get_json(silent=True) or {}
        payload = data.get("payload")
        row = db().execute("SELECT * FROM messages WHERE id=? AND sender_id=? AND deleted_at IS NULL", (message_id, user["id"])).fetchone()
        if not row:
            return fail("Message not found.", 404)
        if utcnow() - datetime.fromisoformat(row["created_at"].replace("Z", "+00:00")) > timedelta(minutes=15):
            return fail("Messages can be edited for 15 minutes.", 403)
        if not validate_encrypted_payload(payload):
            return fail("Message encryption could not be validated.")
        recipients = {r["user_id"] for r in db().execute("SELECT user_id FROM conversation_members WHERE conversation_id=?", (row["conversation_id"],))}
        if recipients != {entry["to"] for entry in payload["envelopes"]}:
            return fail("This message does not contain keys for every conversation member.")
        db().execute("UPDATE messages SET encrypted_payload=?,edited_at=? WHERE id=?", (json.dumps(payload, separators=(",", ":")), iso(), message_id))
        row = db().execute("SELECT * FROM messages WHERE id=?", (message_id,)).fetchone()
        return jsonify({"message": message_json(row, user["id"])})

    @app.delete("/api/messages/<message_id>")
    def delete_message(message_id: str):
        user = require_user()
        row = db().execute("SELECT * FROM messages WHERE id=? AND sender_id=? AND deleted_at IS NULL", (message_id, user["id"])).fetchone()
        if not row:
            return fail("Message not found.", 404)
        if utcnow() - datetime.fromisoformat(row["created_at"].replace("Z", "+00:00")) > timedelta(hours=24):
            return fail("Messages can be deleted for 24 hours.", 403)
        db().execute("UPDATE messages SET encrypted_payload='{}',deleted_at=? WHERE id=?", (iso(), message_id))
        return jsonify({"ok": True})

    @app.post("/api/messages/<message_id>/reactions")
    def toggle_reaction(message_id: str):
        user = require_user()
        data = request.get_json(silent=True) or {}
        emoji = str(data.get("emoji", ""))
        row = db().execute("SELECT m.id FROM messages m JOIN conversation_members cm ON cm.conversation_id=m.conversation_id WHERE m.id=? AND cm.user_id=? AND m.deleted_at IS NULL", (message_id, user["id"])).fetchone()
        if not row or emoji not in REACTIONS:
            return fail("That reaction is unavailable.", 400)
        exists = db().execute("SELECT 1 FROM reactions WHERE message_id=? AND user_id=? AND emoji=?", (message_id, user["id"], emoji)).fetchone()
        if exists:
            db().execute("DELETE FROM reactions WHERE message_id=? AND user_id=? AND emoji=?", (message_id, user["id"], emoji))
        else:
            db().execute("INSERT INTO reactions(message_id,user_id,emoji,created_at) VALUES(?,?,?,?)", (message_id, user["id"], emoji, iso()))
        reactions = db().execute("SELECT emoji,user_id FROM reactions WHERE message_id=?", (message_id,)).fetchall()
        grouped: dict[str, dict[str, Any]] = {}
        for item in reactions:
            group = grouped.setdefault(item["emoji"], {"emoji": item["emoji"], "count": 0, "mine": False})
            group["count"] += 1
            group["mine"] |= item["user_id"] == user["id"]
        return jsonify({"reactions": list(grouped.values())})

    @app.post("/api/conversations/<conversation_id>/typing")
    def typing(conversation_id: str):
        user = require_user()
        if not member(conversation_id, user["id"]):
            abort(404)
        db().execute("INSERT INTO typing(conversation_id,user_id,updated_at) VALUES(?,?,?) ON CONFLICT(conversation_id,user_id) DO UPDATE SET updated_at=excluded.updated_at", (conversation_id, user["id"], iso()))
        return jsonify({"ok": True})

    @app.get("/api/conversations/<conversation_id>/typing")
    def get_typing(conversation_id: str):
        user = require_user()
        if not member(conversation_id, user["id"]):
            abort(404)
        rows = db().execute("SELECT u.username,u.display_name FROM typing t JOIN users u ON u.id=t.user_id WHERE t.conversation_id=? AND t.user_id<>? AND t.updated_at>?", (conversation_id, user["id"], iso(utcnow()-timedelta(seconds=4)))).fetchall()
        return jsonify({"typing": [row["display_name"] for row in rows]})

    @app.post("/api/conversations/<conversation_id>/attachments")
    def upload_attachment(conversation_id: str):
        user = require_user()
        if not member(conversation_id, user["id"]):
            abort(404)
        file = request.files.get("file")
        if not file:
            return fail("Encrypted file is missing.")
        content = file.stream.read(MAX_ATTACHMENT + 1)
        if not content or len(content) > MAX_ATTACHMENT:
            return fail("Files must be 10 MB or smaller.", 413)
        attachment_id = str(uuid.uuid4())
        if cloudflare:
            stored_path = f"attachments/{attachment_id}.blob"
            put_media(stored_path, content)
        else:
            path = UPLOAD_DIR / f"{attachment_id}.blob"
            path.write_bytes(content)
            stored_path = str(path)
        db().execute("INSERT INTO attachments(id,conversation_id,sender_id,path,size,created_at) VALUES(?,?,?,?,?,?)", (attachment_id, conversation_id, user["id"], stored_path, len(content), iso()))
        return jsonify({"attachmentId": attachment_id, "size": len(content)}), 201

    @app.get("/api/attachments/<attachment_id>")
    def download_attachment(attachment_id: str):
        user = require_user()
        row = db().execute("SELECT a.* FROM attachments a JOIN conversation_members m ON m.conversation_id=a.conversation_id WHERE a.id=? AND m.user_id=?", (attachment_id, user["id"])).fetchone()
        if not row:
            abort(404)
        if cloudflare:
            content = get_media(row["path"])
            if content is None:
                abort(404)
            return send_file(io.BytesIO(content), mimetype="application/octet-stream", as_attachment=True, download_name="encrypted-attachment.bin", max_age=0)
        return send_file(row["path"], mimetype="application/octet-stream", as_attachment=True, download_name="encrypted-attachment.bin", max_age=0)

    @app.patch("/api/settings")
    def save_settings():
        user = require_user()
        data = request.get_json(silent=True) or {}
        existing_row = db().execute("SELECT data FROM settings WHERE user_id=?", (user["id"],)).fetchone()
        settings = json.loads(existing_row["data"] if existing_row else "{}")
        if "theme" in data:
            if data["theme"] not in {"light", "dark", "system"}:
                return fail("Choose light, dark, or system theme.")
            settings["theme"] = data["theme"]
        if "fontSize" in data:
            try:
                value = int(data["fontSize"])
            except (TypeError, ValueError):
                return fail("Choose a font size from 14 to 20.")
            if not 14 <= value <= 20:
                return fail("Choose a font size from 14 to 20.")
            settings["fontSize"] = value
        if "wallpaper" in data and data["wallpaper"] in {"paper", "sage", "sky", "night"}:
            settings["wallpaper"] = data["wallpaper"]
        if "onlineVisible" in data:
            settings["onlineVisible"] = bool(data["onlineVisible"])
            db().execute("UPDATE users SET online_visible=? WHERE id=?", (int(settings["onlineVisible"]), user["id"]))
        if "notifications" in data:
            settings["notifications"] = bool(data["notifications"])
        db().execute("INSERT INTO settings(user_id,data) VALUES(?,?) ON CONFLICT(user_id) DO UPDATE SET data=excluded.data", (user["id"], json.dumps(settings)))
        return jsonify({"settings": settings})

    @app.patch("/api/conversations/<conversation_id>/settings")
    def save_conversation_settings(conversation_id: str):
        user = require_user()
        if not member(conversation_id, user["id"]):
            abort(404)
        data = request.get_json(silent=True) or {}
        wallpaper = data.get("wallpaper")
        if wallpaper not in {"paper", "sage", "sky", "night"}:
            return fail("Choose a supported chat background.")
        db().execute("INSERT INTO conversation_settings(conversation_id,user_id,data) VALUES(?,?,?) ON CONFLICT(conversation_id,user_id) DO UPDATE SET data=excluded.data", (conversation_id, user["id"], json.dumps({"wallpaper": wallpaper})))
        return jsonify({"wallpaper": wallpaper})

    @app.post("/api/account/password")
    def change_password():
        user = require_user()
        data = request.get_json(silent=True) or {}
        current, new = str(data.get("currentPassword", "")), str(data.get("newPassword", ""))
        bundle = data.get("encryptedPrivateKey")
        if not check_password_hash(user["password_hash"], current):
            return fail("Current password is incorrect.", 401)
        if not valid_password(new):
            return fail("Use a password with at least 12 characters.")
        if not isinstance(bundle, dict) or len(json.dumps(bundle)) > 8192:
            return fail("Secure key setup could not be completed.")
        db().execute("UPDATE users SET password_hash=?,encrypted_private_key=? WHERE id=?", (generate_password_hash(new, method="scrypt:32768:8:1"), json.dumps(bundle), user["id"]))
        return jsonify({"ok": True})

    @app.get("/api/events")
    def event_stream():
        user = require_user()
        try:
            cursor = max(0, int(request.args.get("after", "0")))
        except ValueError:
            cursor = 0
        last_event_id = request.headers.get("Last-Event-ID", "")
        if last_event_id.isdigit():
            cursor = int(last_event_id)
        elif not request.args.get("after"):
            row = db().execute("SELECT COALESCE(MAX(m.seq),0) AS seq FROM messages m JOIN conversation_members cm ON cm.conversation_id=m.conversation_id WHERE cm.user_id=?", (user["id"],)).fetchone()
            cursor = row["seq"]

        @stream_with_context
        def generate():
            current = cursor
            started = time.monotonic()
            while time.monotonic() - started < 25:
                try:
                    event_db = connect()
                    try:
                        rows = event_db.execute("SELECT m.* FROM messages m JOIN conversation_members cm ON cm.conversation_id=m.conversation_id WHERE cm.user_id=? AND m.seq>? ORDER BY m.seq LIMIT 100", (user["id"], current)).fetchall()
                    finally:
                        event_db.close()
                    for row in rows:
                        current = row["seq"]
                        # Event bodies contain ciphertext and delivery metadata only.
                        yield "id:" + str(row["seq"]) + "\ndata:" + json.dumps({"message": {"id": row["id"], "seq": row["seq"], "conversationId": row["conversation_id"], "senderId": row["sender_id"], "payload": json.loads(row["encrypted_payload"]), "createdAt": row["created_at"], "editedAt": row["edited_at"], "deleted": bool(row["deleted_at"]), "reactions": []}}, separators=(",", ":")) + "\n\n"
                    if not rows:
                        yield ": keepalive\n\n"
                    time.sleep(1)
                except GeneratorExit:
                    return
            yield "event: reconnect\ndata:{}\n\n"
        return Response(generate(), mimetype="text/event-stream", headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})

    @app.get("/api/events/poll")
    def poll_events():
        user = require_user()
        after = request.args.get("after")
        if after is None:
            row = db().execute("SELECT COALESCE(MAX(m.seq),0) AS seq FROM messages m JOIN conversation_members cm ON cm.conversation_id=m.conversation_id WHERE cm.user_id=?", (user["id"],)).fetchone()
            cursor = row["seq"]
        else:
            try:
                cursor = max(0, int(after))
            except ValueError:
                return fail("Invalid message cursor.")
        rows = db().execute("SELECT m.* FROM messages m JOIN conversation_members cm ON cm.conversation_id=m.conversation_id WHERE cm.user_id=? AND m.seq>? ORDER BY m.seq LIMIT 100", (user["id"], cursor)).fetchall()
        ids = [row["id"] for row in rows]
        if ids:
            marks = ",".join("?" for _ in ids)
            db().execute(f"UPDATE message_receipts SET delivered_at=COALESCE(delivered_at,?) WHERE user_id=? AND message_id IN ({marks})", (iso(), user["id"], *ids))
        messages = [{"id": row["id"], "seq": row["seq"], "conversationId": row["conversation_id"], "senderId": row["sender_id"],
                     "payload": json.loads(row["encrypted_payload"]), "createdAt": row["created_at"], "editedAt": row["edited_at"],
                     "deleted": bool(row["deleted_at"]), "reactions": []} for row in rows]
        return jsonify({"messages": messages, "next": rows[-1]["seq"] if rows else cursor})

    @app.errorhandler(401)
    def not_signed_in(_error):
        return jsonify({"error": "Please sign in again."}), 401

    @app.errorhandler(404)
    def missing(_error):
        if request.path.startswith("/api/"):
            return jsonify({"error": "That item could not be found."}), 404
        return "Not found", 404

    @app.errorhandler(413)
    def too_large(_error):
        return jsonify({"error": "That file is too large."}), 413

    return app


app = create_app()

if __name__ == "__main__":
    app.run(host=os.environ.get("HOST", "127.0.0.1"), port=int(os.environ.get("PORT", "8000")), threaded=True)
