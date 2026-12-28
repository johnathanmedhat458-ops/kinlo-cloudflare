"""Cloudflare Workers entry point for the Kinlo Flask application."""
import os

# Keep local SQLite disabled and use polling for Cloudflare Workers.
os.environ["KINLO_BACKEND"] = "cloudflare"
os.environ["APP_ENV"] = "production"
os.environ["KINLO_REALTIME"] = "poll"

from workers import WorkerEntrypoint, wsgi


class Default(WorkerEntrypoint):
    async def fetch(self, request):
        # Runtime bindings are attached after the Worker starts. Set the secret
        # before importing app.py, which creates the Flask app at import time.
        try:
            session_secret = self.env.SESSION_SECRET
        except AttributeError as exc:
            raise RuntimeError("SESSION_SECRET must be configured as a Worker secret.") from exc
        if not session_secret:
            raise RuntimeError("SESSION_SECRET must be configured as a Worker secret.")

        os.environ["SESSION_SECRET"] = str(session_secret)
        from app import app

        return await wsgi.fetch(app, request, self.env)
