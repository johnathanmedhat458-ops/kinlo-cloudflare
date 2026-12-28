"""Copy this into the WSGI file linked from PythonAnywhere's Web tab."""
import os
import sys
from pathlib import Path

home = Path.home()
kinlo_folder = home / "kinlo"
# Accept either a tidy ~/kinlo checkout or files extracted directly in ~/.
project_home = str(kinlo_folder if (kinlo_folder / "app.py").is_file() else home)
if project_home not in sys.path:
    sys.path.insert(0, project_home)

# Keep the secrets file outside the project directory and restrict it to your account.
from dotenv import load_dotenv
load_dotenv(str(Path.home() / ".config" / "kinlo.env"), override=False)

os.environ.setdefault("APP_ENV", "production")
os.environ.setdefault("KINLO_DATA_DIR", str(Path.home() / "kinlo-data"))
# PythonAnywhere's normal web app uses WSGI, so use short polling for chat updates.
os.environ.setdefault("KINLO_REALTIME", "poll")

from app import app as application
