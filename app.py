"""
PhishGuard v3.1 - Gmail-integrated app
Emith Sudusinghe / E194040

Run locally:  python app.py   ->  http://127.0.0.1:5000
Env vars:     GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET, SECRET_KEY
              (optional) REDIRECT_URI, SCAN_INTERVAL (seconds, default 120)

Features
  * Sign in with Google, scan the last 20 inbox emails
  * "Scan & label": adds Gmail labels PhishGuard/Phishing and PhishGuard/Suspicious
    so flagged emails are visible when you open Gmail normally
  * Auto-protect: a background thread re-scans the inbox every few minutes while
    this app is running (local use; not available on serverless hosting)
"""

import os
import base64
import threading
import time
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor

from flask import Flask, render_template, request, jsonify, redirect, url_for, session
from google.oauth2.credentials import Credentials
from google_auth_oauthlib.flow import Flow
from googleapiclient.discovery import build
from googleapiclient.errors import HttpError

from detector import analyze_email

app = Flask(__name__)
DEFAULT_KEY = "change-me-in-production"
app.secret_key = os.environ.get("SECRET_KEY", DEFAULT_KEY)

GOOGLE_CLIENT_ID     = os.environ.get("GOOGLE_CLIENT_ID", "")
GOOGLE_CLIENT_SECRET = os.environ.get("GOOGLE_CLIENT_SECRET", "")
REDIRECT_URI         = os.environ.get("REDIRECT_URI", "http://127.0.0.1:5000/callback")
SCAN_INTERVAL        = int(os.environ.get("SCAN_INTERVAL", "120"))

IS_HTTPS = REDIRECT_URI.startswith("https://")
IS_SERVERLESS = bool(os.environ.get("VERCEL"))
AUTOPROTECT_AVAILABLE = not IS_SERVERLESS   # needs an always-running process

app.config.update(SESSION_COOKIE_SAMESITE="Lax", SESSION_COOKIE_SECURE=IS_HTTPS,
                  SESSION_COOKIE_HTTPONLY=True)

SCOPES = [
    "openid",
    "https://www.googleapis.com/auth/userinfo.email",
    "https://www.googleapis.com/auth/userinfo.profile",
    # gmail.modify = read emails + add labels. Google's scope is broader than this app's
    # behaviour (it technically also allows sending), but this code only reads and labels.
    "https://www.googleapis.com/auth/gmail.modify",
]

LABELS = {
    "Phishing":   ("PhishGuard/Phishing",   "#cc3a21", "#ffffff"),
    "Suspicious": ("PhishGuard/Suspicious", "#eaa041", "#000000"),
}

if REDIRECT_URI.startswith("http://"):
    os.environ["OAUTHLIB_INSECURE_TRANSPORT"] = "1"
os.environ["OAUTHLIB_RELAX_TOKEN_SCOPE"] = "1"

# In-memory state for the background scanner (single local user)
STATE = {"token": None, "auto": False, "last_run": None, "last_result": None, "last_error": None}
SCANNED = set()
SCAN_LOCK = threading.Lock()


# ---------------------------------------------------------------------------
# GOOGLE / GMAIL HELPERS
# ---------------------------------------------------------------------------

def build_flow(state=None):
    return Flow.from_client_config(
        {"web": {
            "client_id": GOOGLE_CLIENT_ID,
            "client_secret": GOOGLE_CLIENT_SECRET,
            "auth_uri": "https://accounts.google.com/o/oauth2/auth",
            "token_uri": "https://oauth2.googleapis.com/token",
            "redirect_uris": [REDIRECT_URI],
        }},
        scopes=SCOPES, state=state, redirect_uri=REDIRECT_URI,
    )


def make_credentials(token):
    return Credentials(
        token=token["access_token"],
        refresh_token=token.get("refresh_token"),
        token_uri="https://oauth2.googleapis.com/token",
        client_id=GOOGLE_CLIENT_ID,
        client_secret=GOOGLE_CLIENT_SECRET,
        scopes=SCOPES,
    )


def gmail_service(token):
    return build("gmail", "v1", credentials=make_credentials(token), cache_discovery=False)


def decode_body(payload):
    body = ""
    data = payload.get("body", {}).get("data")
    if data and payload.get("mimeType", "") in ("text/plain", "text/html", ""):
        body += base64.urlsafe_b64decode(data + "==").decode("utf-8", errors="replace")
    for part in payload.get("parts", []) or []:
        body += decode_body(part)
    return body


def collect_attachments(payload):
    names = []
    def walk(p):
        if p.get("filename"):
            names.append(p["filename"])
        for c in p.get("parts", []) or []:
            walk(c)
    walk(payload)
    return names


def get_header(headers, name):
    for h in headers:
        if h["name"].lower() == name.lower():
            return h["value"]
    return ""


def analyse_message(service, msg_id):
    msg = service.users().messages().get(userId="me", id=msg_id, format="full").execute()
    payload = msg.get("payload", {})
    headers = payload.get("headers", [])
    subject = get_header(headers, "Subject") or "(No subject)"
    sender = get_header(headers, "From")
    attachments = collect_attachments(payload)
    analysis = analyze_email(
        subject, decode_body(payload), sender,
        get_header(headers, "Authentication-Results"), attachments,
    )
    return {
        "id": msg_id, "subject": subject, "sender": sender,
        "date": get_header(headers, "Date"), "snippet": msg.get("snippet", ""),
        "attachments": attachments, "label_ids": msg.get("labelIds", []),
        **analysis,
    }


def analyse_many(token, ids, workers=6):
    """Fetch + analyse several messages in parallel (one Gmail client per thread)."""
    def work(msg_id):
        try:
            return analyse_message(gmail_service(token), msg_id)
        except Exception as e:
            print(f"Skipped {msg_id}: {e}")
            return None
    with ThreadPoolExecutor(max_workers=workers) as ex:
        return [m for m in ex.map(work, ids) if m]


def fetch_emails(token, max_results=20):
    service = gmail_service(token)
    refs = service.users().messages().list(
        userId="me", labelIds=["INBOX"], maxResults=max_results
    ).execute().get("messages", [])
    out = analyse_many(token, [r["id"] for r in refs])
    out.sort(key=lambda x: x["score"], reverse=True)
    return out


def ensure_labels(service):
    existing = {l["name"]: l["id"] for l in
                service.users().labels().list(userId="me").execute().get("labels", [])}
    ids = {}
    for key, (name, bg, fg) in LABELS.items():
        if name in existing:
            ids[key] = existing[name]
            continue
        body = {"name": name, "labelListVisibility": "labelShow", "messageListVisibility": "show"}
        try:
            lab = service.users().labels().create(
                userId="me", body={**body, "color": {"backgroundColor": bg, "textColor": fg}}
            ).execute()
        except HttpError:  # colour not accepted -> create without it
            lab = service.users().labels().create(userId="me", body=body).execute()
        ids[key] = lab["id"]
    return ids


def scan_and_label(token, force=False, max_results=25):
    service = gmail_service(token)
    label_ids = ensure_labels(service)
    refs = service.users().messages().list(
        userId="me", labelIds=["INBOX"], maxResults=max_results
    ).execute().get("messages", [])
    todo = [r["id"] for r in refs if force or r["id"] not in SCANNED]
    result = {"scanned": 0, "phishing": 0, "suspicious": 0, "newly_labelled": []}
    for m in analyse_many(token, todo):
        SCANNED.add(m["id"])
        result["scanned"] += 1
        cls = m["classification"]
        if cls in ("Phishing", "Suspicious"):
            result[cls.lower()] += 1
            if label_ids[cls] not in m["label_ids"]:
                service.users().messages().modify(
                    userId="me", id=m["id"], body={"addLabelIds": [label_ids[cls]]}
                ).execute()
                result["newly_labelled"].append(
                    {"subject": m["subject"], "classification": cls, "score": m["score"]})
    return result


def run_background_scan(force=False):
    token = STATE["token"]
    if not token:
        return None
    with SCAN_LOCK:
        try:
            res = scan_and_label(token, force=force)
            STATE.update(last_run=datetime.now().strftime("%H:%M:%S"), last_result=res, last_error=None)
            return res
        except Exception as e:
            STATE["last_error"] = str(e)
            raise


def background_loop():
    while True:
        time.sleep(SCAN_INTERVAL)
        if STATE["auto"] and STATE["token"]:
            try:
                run_background_scan()
            except Exception as e:
                print("Auto-protect scan failed:", e)


def reauth_response(e):
    if isinstance(e, HttpError) and e.resp.status in (401, 403):
        return jsonify({"error": "needs_reauth",
                        "message": "PhishGuard needs permission to add labels. Sign out and sign in again."}), 403
    return jsonify({"error": "scan_failed", "message": str(e)}), 500


# ---------------------------------------------------------------------------
# ROUTES
# ---------------------------------------------------------------------------

@app.route("/")
def index():
    return render_template("index.html", user=session.get("user"))


@app.route("/login")
def login():
    if IS_HTTPS and app.secret_key == DEFAULT_KEY:
        return "SECRET_KEY is not set. Add it as an environment variable on your host.", 500
    if not GOOGLE_CLIENT_ID or not GOOGLE_CLIENT_SECRET:
        return "Google credentials not set. Add GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET as environment variables.", 500
    flow = build_flow()
    auth_url, state = flow.authorization_url(
        access_type="offline", include_granted_scopes="true", prompt="consent")
    session["state"] = state
    session["code_verifier"] = flow.code_verifier
    return redirect(auth_url)


@app.route("/callback")
def callback():
    flow = build_flow(state=session.get("state"))
    flow.code_verifier = session.get("code_verifier")
    auth_response = request.url
    if REDIRECT_URI.startswith("https://"):
        auth_response = auth_response.replace("http://", "https://", 1)
    flow.fetch_token(authorization_response=auth_response)
    creds = flow.credentials
    token = {"access_token": creds.token, "refresh_token": creds.refresh_token}
    session["token"] = token
    STATE["token"] = token
    info = build("oauth2", "v2", credentials=creds, cache_discovery=False).userinfo().get().execute()
    session["user"] = {"name": info.get("name", ""), "email": info.get("email", ""),
                       "picture": info.get("picture", "")}
    return redirect(url_for("inbox"))


@app.route("/logout")
def logout():
    STATE.update(token=None, auto=False)
    session.clear()
    return redirect(url_for("index"))


@app.route("/inbox")
def inbox():
    if not session.get("token"):
        return redirect(url_for("index"))
    return render_template("inbox.html", user=session.get("user", {}), interval=SCAN_INTERVAL,
                           autoprotect=AUTOPROTECT_AVAILABLE)


@app.route("/api/inbox")
def api_inbox():
    token = session.get("token")
    if not token:
        return jsonify({"error": "Not authenticated"}), 401
    try:
        return jsonify(fetch_emails(token, 20))
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/scan-label", methods=["POST"])
def api_scan_label():
    if not session.get("token"):
        return jsonify({"error": "Not authenticated"}), 401
    STATE["token"] = session["token"]
    try:
        res = run_background_scan(force=True)
        return jsonify(res)
    except Exception as e:
        return reauth_response(e)


@app.route("/api/autoprotect", methods=["GET", "POST"])
def api_autoprotect():
    if not session.get("token"):
        return jsonify({"error": "Not authenticated"}), 401
    if request.method == "POST":
        if not AUTOPROTECT_AVAILABLE:
            return jsonify({"error": "unavailable",
                            "message": "Auto-protect needs an always-running server."}), 400
        STATE["token"] = session["token"]
        STATE["auto"] = bool((request.get_json() or {}).get("enabled"))
        if STATE["auto"]:
            def first_scan():
                try:
                    run_background_scan(force=True)
                except Exception as e:
                    print("Auto-protect first scan failed:", e)
            threading.Thread(target=first_scan, daemon=True).start()
    return jsonify({"enabled": STATE["auto"], "last_run": STATE["last_run"],
                    "last_result": STATE["last_result"], "last_error": STATE["last_error"],
                    "interval": SCAN_INTERVAL, "available": AUTOPROTECT_AVAILABLE})


@app.route("/analyse", methods=["POST"])
def analyse():
    data = request.get_json() or {}
    raw = data.get("attachments", "")
    if isinstance(raw, str):
        raw = [a.strip() for a in raw.replace("\n", ",").split(",") if a.strip()]
    return jsonify(analyze_email(
        subject=data.get("subject", ""), body=data.get("body", ""),
        sender=data.get("sender", ""), attachments=raw))


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    if AUTOPROTECT_AVAILABLE:
        threading.Thread(target=background_loop, daemon=True).start()
    print(f"\n  PhishGuard (Gmail) - http://127.0.0.1:{port}\n")
    app.run(host="127.0.0.1", port=port, debug=False)
