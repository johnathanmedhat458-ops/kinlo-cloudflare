# Deploy Kinlo to PythonAnywhere

Kinlo is a Flask WSGI application. The WSGI template in `pythonanywhere_wsgi.py` selects the `poll` transport, because PythonAnywhere's standard WSGI web apps do not provide asynchronous server push. The browser checks for new messages with short authenticated requests instead of opening a long-lived SSE response.

## 1. Upload the files

Upload the project ZIP using the PythonAnywhere **Files** page and extract it into your home folder. Keep `app.py`, `requirements.txt`, `static/`, and `templates/` together. The WSGI template detects files either directly in your home folder or inside `~/kinlo`. You can also use a Bash console to clone a repository if you have one.

## 2. Install dependencies

From a PythonAnywhere Bash console, use the Python version you selected for the web app. The current source uses Python 3.11 or newer.

```bash
cd ~
mkvirtualenv --python=python3.13 kinlo-venv
pip install -r requirements.txt
```

Use the matching Python version in PythonAnywhere's **Web** tab. The virtualenv is saved in `~/.virtualenvs/kinlo-venv`.

## 3. Put secrets in a private file

Create `~/.config/kinlo.env` outside the uploaded project and put the values below in it. Replace the SMTP fields with the details from your transactional email provider. Use a strong random `SESSION_SECRET` value.

```text
APP_ENV=production
SESSION_SECRET=replace-with-a-long-random-secret
KINLO_DATA_DIR=/home/YOUR_USERNAME/kinlo-data
KINLO_REALTIME=poll
SMTP_HOST=smtp.your-provider.example
SMTP_PORT=587
SMTP_USER=your-smtp-user
SMTP_PASSWORD=your-smtp-password
EMAIL_FROM=Kinlo <hello@your-domain.example>
```

Replace `YOUR_USERNAME` with the exact case-sensitive PythonAnywhere username. In the Bash console, restrict the file permissions:

```bash
chmod 600 ~/.config/kinlo.env
```

The `kinlo-data` directory holds SQLite, uploaded encrypted attachments, and processed avatars. It must be writable by your PythonAnywhere account. Keep it outside the code directory so code updates do not remove account data.

## 4. Create and configure the web app

1. Open **Web → Add a new web app → Manual configuration** and choose the same Python version as the virtualenv.
2. In the **Virtualenv** section, enter `~/.virtualenvs/kinlo-venv`.
3. Open the WSGI configuration file linked from the Web tab. Replace its contents with `pythonanywhere_wsgi.py` from this project, then save it.
4. Click **Reload** on the Web tab.
5. Open the web app URL. Check `https://YOUR_USERNAME.pythonanywhere.com/api/health`; it should report `emailConfigured: true` and `realtime: "poll"`.

The app serves its own static files, so an additional static-file mapping is optional.

## Domain and account notes

PythonAnywhere's current help pages say custom domains require a paid account. The free hostname is based on your PythonAnywhere username. For a custom domain, add your fully qualified domain in the Web tab and follow the CNAME target shown there. PythonAnywhere's DNS target is account-specific; do not copy a sample value from another site. See [PythonAnywhere custom-domain instructions](https://help.pythonanywhere.com/pages/CustomDomains/).

Free accounts have restricted outbound network access. Kinlo sends OTP using SMTP, so verify your plan can reach your chosen SMTP host before opening registration. PythonAnywhere documents paid accounts as having unrestricted internet access. The current free-account limits also include a single web worker and restricted CPU/storage; this app is intended for evaluation there, not a busy public messaging service. See [PythonAnywhere free-account features](https://help.pythonanywhere.com/pages/FreeAccountsFeatures/) and [outbound network restrictions](https://help.pythonanywhere.com/pages/403ForbiddenError/).

## Limitations

PythonAnywhere's standard WSGI deployment uses short polling for chat updates; it does not use the app's SSE mode. The app still uses SQLite and the experimental, independently unreviewed message-encryption protocol described in the main README. Hosting it on PythonAnywhere does not change those security limits.
