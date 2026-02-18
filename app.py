"""
Web app: sign in with Google and connect Gmail to run the phishing agent.
Background thread optionally runs the agent periodically for all connected accounts.
"""
from __future__ import annotations

import json
import os
import secrets
import threading
import time
import uuid
from pathlib import Path
from typing import Optional

from flask import Flask, jsonify, redirect, render_template_string, request, session, url_for

from auth import (
    credentials_from_dict,
    credentials_to_dict,
    get_flow_for_web,
    credentials_from_token_response,
    get_gmail_service_from_credentials,
    SCOPES,
)
from agent import run_agent, load_config
from google.auth.transport.requests import Request

app = Flask(__name__)
app.secret_key = os.environ.get("FLASK_SECRET_KEY") or secrets.token_hex(32)

# Store credentials by key (avoids cookie size limits)
CREDENTIALS_DIR = Path(__file__).parent / "data" / "tokens"
CREDENTIALS_DIR.mkdir(parents=True, exist_ok=True)

# In-progress scan state (job_id -> { total, scanned, done, result, phishing_list, error })
_scan_progress = {}
SCANS_DIR = Path(__file__).parent / "data" / "scans"
SCANS_DIR.mkdir(parents=True, exist_ok=True)

# Background monitoring
_monitoring_started = False


def _cred_path(key: str) -> Path:
    return CREDENTIALS_DIR / f"{key}.json"


def save_credentials(key: str, creds_dict: dict) -> None:
    path = _cred_path(key)
    with open(path, "w") as f:
        json.dump(creds_dict, f)


def load_credentials(key: str) -> Optional[dict]:
    path = _cred_path(key)
    if not path.exists():
        return None
    with open(path) as f:
        return json.load(f)


def get_gmail_service_for_session():
    """Return Gmail service if current session has connected Gmail, else None."""
    key = session.get("credentials_key")
    if not key:
        return None
    data = load_credentials(key)
    if not data:
        return None
    creds = credentials_from_dict(data)
    # Refresh if expired and persist updated tokens so future requests work
    from google.auth.transport.requests import Request
    if creds.expired and creds.refresh_token:
        creds.refresh(Request())
        save_credentials(key, credentials_to_dict(creds))
    return get_gmail_service_from_credentials(creds)


def _run_agent_for_credentials_key(key: str, max_emails: int = 200) -> None:
    """Run phishing agent for one stored credential key. Used by background monitor."""
    try:
        data = load_credentials(key)
        if not data:
            return
        creds = credentials_from_dict(data)
        if creds.expired and creds.refresh_token:
            creds.refresh(Request())
            save_credentials(key, credentials_to_dict(creds))
        service = get_gmail_service_from_credentials(creds)
        run_agent(service=service, max_emails=max_emails)
    except Exception:
        pass  # Skip this account on error, keep monitoring others


def _monitoring_loop() -> None:
    """Background loop: every N minutes, run the agent for all connected accounts."""
    time.sleep(30)  # Let the app start before first scan
    while True:
        try:
            config = load_config()
            mon = config.get("background_monitoring") or {}
            if not mon.get("enabled", False):
                time.sleep(60)
                continue
            interval_minutes = max(1, int(mon.get("interval_minutes", 5)))
            max_emails = max(10, min(500, int(mon.get("max_emails_per_run", 200))))
        except Exception:
            interval_minutes = 5
            max_emails = 200
        time.sleep(interval_minutes * 60)
        try:
            for path in CREDENTIALS_DIR.glob("*.json"):
                key = path.stem
                _run_agent_for_credentials_key(key, max_emails=max_emails)
        except Exception:
            pass


def _start_background_monitoring() -> None:
    """Start the background monitoring thread if not already started."""
    global _monitoring_started
    if _monitoring_started:
        return
    try:
        config = load_config()
        if (config.get("background_monitoring") or {}).get("enabled", False):
            t = threading.Thread(target=_monitoring_loop, daemon=True)
            t.start()
            _monitoring_started = True
    except Exception:
        pass


def redirect_uri():
    base = request.url_root.rstrip("/")
    return f"{base}{url_for('oauth2callback')}"


INDEX_HTML = """
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Gmail Phishing Agent</title>
  <style>
    * { box-sizing: border-box; }
    body {
      font-family: system-ui, -apple-system, sans-serif;
      max-width: 480px;
      margin: 0 auto;
      padding: 2rem;
      min-height: 100vh;
      display: flex;
      flex-direction: column;
      justify-content: center;
      background: #0f0f12;
      color: #e4e4e7;
    }
    h1 { font-size: 1.5rem; font-weight: 600; margin-bottom: 0.5rem; }
    p { color: #a1a1aa; margin-bottom: 1.5rem; }
    a { color: #818cf8; text-decoration: none; }
    a:hover { text-decoration: underline; }
    .btn {
      display: inline-flex;
      align-items: center;
      gap: 0.5rem;
      padding: 0.75rem 1.25rem;
      font-size: 1rem;
      font-weight: 500;
      border-radius: 0.5rem;
      border: none;
      cursor: pointer;
      text-decoration: none;
      transition: background 0.15s;
    }
    .btn-primary {
      background: #6366f1;
      color: white;
    }
    .btn-primary:hover { background: #4f46e5; }
    .btn-secondary {
      background: #27272a;
      color: #e4e4e7;
      border: 1px solid #3f3f46;
    }
    .btn-secondary:hover { background: #3f3f46; }
    .card {
      background: #18181b;
      border: 1px solid #27272a;
      border-radius: 0.75rem;
      padding: 1.5rem;
      margin-bottom: 1rem;
    }
    .success { color: #22c55e; }
    .error { color: #ef4444; }
    .muted { font-size: 0.875rem; color: #71717a; margin-top: 0.5rem; }
  </style>
</head>
<body>
  <h1>Gmail Phishing Agent</h1>
  <p>Connect your Gmail to scan your inbox and move phishing emails to spam.</p>

  {% if connected %}
  <div class="card">
    <p class="success">Gmail connected</p>
    <p class="muted">You can run a scan from the dashboard or disconnect below.</p>
    <p style="margin-top: 1rem;">
      <a href="{{ url_for('dashboard') }}" class="btn btn-primary">Dashboard</a>
      <a href="{{ url_for('disconnect') }}" class="btn btn-secondary" style="margin-left: 0.5rem;">Disconnect</a>
    </p>
  </div>
  {% else %}
  <div class="card">
    <p>Sign in with Google to give this app access to your Gmail (read and modify labels only).</p>
    <a href="{{ url_for('connect') }}" class="btn btn-primary">Connect Gmail</a>
  </div>
  {% endif %}
</body>
</html>
"""

DASHBOARD_HTML = """
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Dashboard – Gmail Phishing Agent</title>
  <style>
    * { box-sizing: border-box; }
    body {
      font-family: system-ui, -apple-system, sans-serif;
      max-width: 900px;
      margin: 0 auto;
      padding: 2rem;
      background: #0f0f12;
      color: #e4e4e7;
    }
    h1 { font-size: 1.5rem; font-weight: 600; margin-bottom: 1rem; }
    a { color: #818cf8; text-decoration: none; }
    a:hover { text-decoration: underline; }
    .btn {
      display: inline-flex;
      align-items: center;
      gap: 0.5rem;
      padding: 0.75rem 1.25rem;
      font-size: 1rem;
      font-weight: 500;
      border-radius: 0.5rem;
      border: none;
      cursor: pointer;
      text-decoration: none;
      background: #6366f1;
      color: white;
      margin-right: 0.5rem;
      margin-bottom: 0.5rem;
    }
    .btn:hover { background: #4f46e5; }
    .btn-secondary { background: #27272a; color: #e4e4e7; border: 1px solid #3f3f46; }
    .btn-secondary:hover { background: #3f3f46; }
    .card {
      background: #18181b;
      border: 1px solid #27272a;
      border-radius: 0.75rem;
      padding: 1.5rem;
      margin-bottom: 1rem;
    }
    pre { background: #27272a; padding: 1rem; border-radius: 0.5rem; overflow-x: auto; font-size: 0.875rem; }
    .error { color: #ef4444; }
    .success { color: #22c55e; }
    table { width: 100%; border-collapse: collapse; font-size: 0.875rem; }
    th, td { text-align: left; padding: 0.5rem 0.75rem; border-bottom: 1px solid #27272a; }
    th { color: #71717a; font-weight: 500; }
    td { vertical-align: top; }
    .phishing-reasons { color: #a1a1aa; font-size: 0.8125rem; }
    .phishing-table-wrap { overflow-x: auto; }
    .progress-wrap { background: #27272a; border-radius: 0.5rem; height: 1.25rem; overflow: hidden; margin: 0.75rem 0; }
    .progress-bar { background: #6366f1; height: 100%; transition: width 0.2s ease; }
    .progress-text { font-size: 0.875rem; color: #a1a1aa; margin-top: 0.25rem; }
  </style>
</head>
<body>
  <h1>Dashboard</h1>
  <p><a href="{{ url_for('index') }}">← Back</a></p>

  <div id="progress-card" class="card" style="display: none;">
    <p><strong>Scanning inbox…</strong></p>
    <div class="progress-wrap">
      <div class="progress-bar" id="progress-bar" style="width: 0%;"></div>
    </div>
    <p class="progress-text" id="progress-text">0%</p>
  </div>

  <div class="card">
    <p><strong>Scan {{ scan_label }}</strong></p>
    <p style="color: #a1a1aa; font-size: 0.875rem; margin-bottom: 1rem;">
      Run the phishing agent on your {{ scan_label }} folder. {% if scan_label == 'INBOX' %}Detected phishing emails will be moved to spam and logged.{% else %}Emails are already in spam; results are shown for demonstration.{% endif %}
    </p>
    <p style="color: #71717a; font-size: 0.8125rem; margin-bottom: 0.75rem;">After clicking, wait for the page to reload. Do not close the tab.</p>
    <form action="{{ url_for('scan') }}" method="post" id="scan-form">
      <button type="submit" class="btn" id="scan-btn">Scan {{ scan_label }}</button>
    </form>
    {% if monitoring_enabled %}
    <p style="color: #22c55e; font-size: 0.8125rem; margin-top: 0.5rem;">Background monitoring is on: inbox is scanned every {{ monitoring_interval }} minute(s) for new phishing emails.</p>
    {% endif %}
    <script>
      document.getElementById('scan-form').onsubmit = function() {
        var btn = document.getElementById('scan-btn');
        btn.disabled = true;
        btn.textContent = 'Starting…';
      };
      var scanJobId = {{ 'true' if scan_job_id else 'false' }};
      if (scanJobId) {
        document.getElementById('progress-card').style.display = 'block';
        document.getElementById('scan-btn').disabled = true;
        document.getElementById('scan-btn').textContent = 'Scanning…';
        var poll = function() {
          fetch('{{ url_for("scan_status") }}', { credentials: 'same-origin' })
            .then(function(r) { return r.json(); })
            .then(function(d) {
              var total = d.total || 1;
              var scanned = d.scanned || 0;
              var pct = total ? Math.round(100 * scanned / total) : 0;
              document.getElementById('progress-bar').style.width = pct + '%';
              document.getElementById('progress-text').textContent = pct + '% (' + scanned + ' / ' + total + ' emails)';
              if (d.done) {
                window.location.reload();
              } else {
                setTimeout(poll, 800);
              }
            });
        };
        poll();
      }
    </script>
  </div>

  {% if scan_result or last_scan_job_id or last_scan_totals %}
  <div class="card">
    <p><strong>Last scan result</strong></p>
    {% if scan_result %}
    <p class="success" style="margin-bottom: 0.5rem;">{{ scan_result }}</p>
    {% endif %}
    {% if last_scan_totals %}
    {% set t = last_scan_totals %}
    {% set not_phishing = t.scanned - t.phishing %}
    <p style="margin-bottom: 0.25rem;"><strong>All emails scanned:</strong> {{ t.scanned }}</p>
    <p style="margin-bottom: 0.25rem;"><strong>Not marked as phishing:</strong> {{ not_phishing }}</p>
    <p style="margin-bottom: 0.5rem;">
      <strong>Phishing detected:</strong>
      {% if t.phishing > 0 %}
      <a href="#" id="phishing-toggle" style="color: #818cf8; font-weight: 600;">{{ t.phishing }}</a>
      <span style="color: #71717a; font-size: 0.8125rem;"> (click to show details)</span>
      {% else %}
      {{ t.phishing }}
      {% endif %}
    </p>
    {% if t.phishing > 0 %}
    <div id="phishing-detail" style="display: none; margin-top: 1rem;">
      <p style="color: #a1a1aa; font-size: 0.875rem; margin-bottom: 0.75rem;">Date received, sender, subject, preview, and reason for each detected phishing email.</p>
      <div class="phishing-table-wrap">
        <table>
          <thead>
            <tr>
              <th>Date received</th>
              <th>Sender</th>
              <th>Subject</th>
              <th>Preview</th>
              <th>Reason marked as phishing</th>
            </tr>
          </thead>
          <tbody>
            {% for item in last_phishing_list %}
            <tr>
              <td>{{ item.date or '—' }}</td>
              <td>{{ item.sender or '—' }}</td>
              <td>{{ item.subject or '—' }}</td>
              <td class="phishing-reasons" style="max-width: 12rem; overflow: hidden; text-overflow: ellipsis; white-space: nowrap;" title="{{ (item.snippet or '') | e }}">{{ (item.snippet or '—') | e }}</td>
              <td class="phishing-reasons">{{ item.reasons | join(', ') if item.reasons else '—' }}</td>
            </tr>
            {% endfor %}
          </tbody>
        </table>
      </div>
    </div>
    <script>
      (function() {
        var toggle = document.getElementById('phishing-toggle');
        var detail = document.getElementById('phishing-detail');
        if (toggle && detail) {
          toggle.addEventListener('click', function(e) {
            e.preventDefault();
            detail.style.display = detail.style.display === 'none' ? 'block' : 'none';
          });
        }
      })();
    </script>
    {% endif %}
    {% endif %}
    {% if last_scan_job_id %}
    <p style="margin-top: 1rem;"><a href="{{ url_for('scan_emails') }}" class="btn btn-secondary">View all scanned emails</a></p>
    <p style="color: #71717a; font-size: 0.8125rem; margin-top: 0.5rem;">Sender, subject, and likelihood for every email from the last scan.</p>
    {% endif %}
  </div>
  {% endif %}
</body>
</html>
"""

SCAN_EMAILS_HTML = """
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Scanned emails – Gmail Phishing Agent</title>
  <style>
    * { box-sizing: border-box; }
    body {
      font-family: system-ui, -apple-system, sans-serif;
      max-width: 900px;
      margin: 0 auto;
      padding: 2rem;
      background: #0f0f12;
      color: #e4e4e7;
    }
    h1 { font-size: 1.5rem; font-weight: 600; margin-bottom: 1rem; }
    a { color: #818cf8; text-decoration: none; }
    a:hover { text-decoration: underline; }
    .btn { display: inline-block; padding: 0.5rem 1rem; font-size: 0.875rem; border-radius: 0.5rem; background: #27272a; color: #e4e4e7; border: 1px solid #3f3f46; margin-bottom: 1rem; }
    .btn:hover { background: #3f3f46; }
    table { width: 100%; border-collapse: collapse; font-size: 0.875rem; }
    th, td { text-align: left; padding: 0.5rem 0.75rem; border-bottom: 1px solid #27272a; }
    th { color: #71717a; font-weight: 500; }
    .likelihood-high { color: #ef4444; }
    .likelihood-mid { color: #f59e0b; }
    .likelihood-low { color: #22c55e; }
    .table-wrap { overflow-x: auto; }
  </style>
</head>
<body>
  <h1>All scanned emails (last scan)</h1>
  <p><a href="{{ url_for('dashboard') }}" class="btn">← Back to dashboard</a></p>
  <p style="color: #a1a1aa; font-size: 0.875rem; margin-bottom: 1rem;">Date, sender, subject, and likelihood of being a phishing email (0 = safe, 1 = high confidence phishing).</p>
  <div class="table-wrap">
    <table>
      <thead>
        <tr>
          <th>Date</th>
          <th>Sender</th>
          <th>Subject</th>
          <th>Likelihood of phishing</th>
        </tr>
      </thead>
      <tbody>
        {% for item in scanned_emails %}
        <tr>
          <td>{{ item.date or '—' }}</td>
          <td>{{ item.sender or '—' }}</td>
          <td>{{ item.subject or '—' }}</td>
          <td class="{% if item.likelihood >= 0.5 %}likelihood-high{% elif item.likelihood >= 0.3 %}likelihood-mid{% else %}likelihood-low{% endif %}">{{ item.likelihood }}</td>
        </tr>
        {% endfor %}
      </tbody>
    </table>
  </div>
</body>
</html>
"""


@app.route("/")
def index():
    connected = bool(session.get("credentials_key") and load_credentials(session.get("credentials_key")))
    return render_template_string(INDEX_HTML, connected=connected)


@app.route("/connect")
def connect():
    credentials_path = Path(__file__).parent / "credentials.json"
    if not credentials_path.exists():
        return (
            "<p class='error'>credentials.json not found.</p>"
            "<p>Put your OAuth 2.0 Web application credentials file here:</p>"
            f"<p><code>{credentials_path.resolve()}</code></p>"
            "<p>Steps: Google Cloud Console → APIs &amp; Services → Credentials → "
            "Create Credentials → OAuth client ID → Application type: <strong>Web application</strong> → "
            "Add redirect URI: <code>http://localhost:5000/oauth2callback</code> → Create → Download JSON → "
            "Save as <code>credentials.json</code> in the project folder.</p>",
            500,
        )
    try:
        flow = get_flow_for_web(redirect_uri=redirect_uri(), credentials_path=credentials_path)
        auth_url, _ = flow.authorization_url(prompt="consent", access_type="offline", include_granted_scopes="true")
        return redirect(auth_url)
    except Exception as e:
        return f"<p class='error'>Error starting sign-in: {e}</p>", 500


@app.route("/oauth2callback")
def oauth2callback():
    code = request.args.get("code")
    if not code:
        return redirect(url_for("index"))
    credentials_path = Path(__file__).parent / "credentials.json"
    flow = get_flow_for_web(redirect_uri=redirect_uri(), credentials_path=credentials_path)
    try:
        creds = credentials_from_token_response(flow, code)
    except Exception as e:
        return f"<p class='error'>Could not complete sign-in: {e}</p>", 400
    key = secrets.token_urlsafe(24)
    session["credentials_key"] = key
    save_credentials(key, credentials_to_dict(creds))
    return redirect(url_for("index"))


@app.route("/disconnect")
def disconnect():
    key = session.pop("credentials_key", None)
    if key:
        path = _cred_path(key)
        if path.exists():
            path.unlink(missing_ok=True)
    return redirect(url_for("index"))


@app.route("/dashboard")
def dashboard():
    if not get_gmail_service_for_session():
        return redirect(url_for("index"))
    try:
        config = load_config()
        mon = (config.get("background_monitoring") or {})
        monitoring_enabled = mon.get("enabled", False)
        monitoring_interval = mon.get("interval_minutes", 5)
        scan_label = (config.get("scan_label") or "INBOX").strip().upper()
        if scan_label not in ("INBOX", "SPAM"):
            scan_label = "INBOX"
    except Exception:
        monitoring_enabled = False
        monitoring_interval = 5
        scan_label = "INBOX"
    return render_template_string(
        DASHBOARD_HTML,
        scan_result=session.pop("scan_result", None),
        phishing_list=session.pop("phishing_list", None) or [],
        scan_job_id=session.get("scan_job_id"),
        last_scan_job_id=session.get("last_scan_job_id"),
        last_scan_totals=session.get("last_scan_totals"),
        last_phishing_list=session.get("last_phishing_list") or [],
        monitoring_enabled=monitoring_enabled,
        monitoring_interval=monitoring_interval,
        scan_label=scan_label,
    )


def _run_scan_thread(job_id: str, service, max_emails: int) -> None:
    progress = _scan_progress[job_id]
    try:
        stats = run_agent(service=service, max_emails=max_emails, progress=progress)
        progress["done"] = True
        label = stats.get("scan_label", "INBOX")
        progress["result"] = "Scanned %s: %s | Phishing found: %s | Moved to spam: %s" % (
            label,
            stats.get("scanned", 0),
            stats.get("phishing_found", 0),
            stats.get("moved_to_spam", 0),
        )
        progress["phishing_list"] = stats.get("phishing_emails") or []
        scanned = stats.get("scanned_emails") or []
        progress["scanned_emails"] = scanned
        scan_file = SCANS_DIR / f"{job_id}.json"
        with open(scan_file, "w") as f:
            json.dump(scanned, f, indent=2)
    except Exception as e:
        import traceback
        progress["done"] = True
        progress["error"] = str(e) + "\n\n" + traceback.format_exc()
        progress["phishing_list"] = []
        progress["scanned_emails"] = []
    finally:
        progress["scanned"] = progress.get("total") or progress["scanned"]


@app.route("/scan", methods=["POST"])
def scan():
    service = get_gmail_service_for_session()
    if not service:
        session["scan_result"] = "Error: Not signed in. Please connect Gmail again."
        return redirect(url_for("dashboard"))
    try:
        config = load_config()
        raw_max = request.form.get("max_emails") or config.get("max_emails") or 500
        max_emails = int(raw_max) if str(raw_max).isdigit() else 500
        max_emails = min(max(1, max_emails), 500)
        session.pop("last_scan_job_id", None)
        session.pop("last_scan_totals", None)
        session.pop("last_phishing_list", None)
        job_id = str(uuid.uuid4())
        _scan_progress[job_id] = {"total": 0, "scanned": 0, "done": False, "result": None, "phishing_list": [], "error": None}
        thread = threading.Thread(target=_run_scan_thread, args=(job_id, service, max_emails))
        thread.daemon = True
        thread.start()
        session["scan_job_id"] = job_id
    except Exception as e:
        import traceback
        session["scan_result"] = "Error: " + str(e) + "\n\n" + traceback.format_exc()
        session["phishing_list"] = []
    return redirect(url_for("dashboard"))


@app.route("/scan/status")
def scan_status():
    job_id = session.get("scan_job_id")
    if not job_id or job_id not in _scan_progress:
        return jsonify({"done": True, "result": None, "phishing_list": []})
    progress = _scan_progress[job_id]
    out = {
        "total": progress.get("total", 0),
        "scanned": progress.get("scanned", 0),
        "done": progress.get("done", False),
        "result": progress.get("result"),
        "phishing_list": progress.get("phishing_list", []),
        "error": progress.get("error"),
    }
    if progress.get("done"):
        session["scan_result"] = progress.get("result")
        plist = progress.get("phishing_list") or []
        session["phishing_list"] = plist
        session["last_scan_job_id"] = job_id
        session["last_scan_totals"] = {
            "scanned": progress.get("total", 0),
            "phishing": len(plist),
        }
        session["last_phishing_list"] = plist
        if progress.get("error"):
            session["scan_result"] = "Error: " + (progress.get("error") or "")
        session.pop("scan_job_id", None)
        del _scan_progress[job_id]
    return jsonify(out)


@app.route("/scan/emails")
def scan_emails():
    if not get_gmail_service_for_session():
        return redirect(url_for("index"))
    job_id = session.get("last_scan_job_id")
    if not job_id:
        return redirect(url_for("dashboard"))
    scan_file = SCANS_DIR / f"{job_id}.json"
    if not scan_file.exists():
        return redirect(url_for("dashboard"))
    with open(scan_file) as f:
        scanned_emails = json.load(f)
    return render_template_string(SCAN_EMAILS_HTML, scanned_emails=scanned_emails)


@app.before_request
def _ensure_monitoring_started():
    _start_background_monitoring()


if __name__ == "__main__":
    _start_background_monitoring()
    app.run(host="127.0.0.1", port=5000, debug=True)
