"""Cloudflare Workers entry point for the Kinlo Flask application."""
import os

# Keep the existing Flask routes while selecting D1/R2/Email bindings instead
# of the local SQLite filesystem, and use short polling for message updates.
os.environ["KINLO_BACKEND"] = "cloudflare"
os.environ["APP_ENV"] = "production"
os.environ["KINLO_REALTIME"] = "poll"

from app import app
from workers import wsgi

Default = wsgi.entrypoint(app)
